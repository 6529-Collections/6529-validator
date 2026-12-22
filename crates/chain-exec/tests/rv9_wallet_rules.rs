//! Rules on any wallet (rule version 9, proposed: DESIGN B4, B5 and B12's
//! devnet case), from signed bytes to state: admission (steps 1 to 8, the
//! wallet's AccountPolicy read at step 8), step 9 and the handlers, under
//! the shared accounts row with `passkeys::open` and `wallet_rules::open`.
//!
//! The default personal wallet: P the everyday passkey (keyType 6), B the
//! backup, a recovery code (keyType 5), R the recovery contact (a HELPER,
//! keyType 1). EVERYDAY P with a limit of 100; MONEY ALL [P, B]; POLICY
//! ALL [P, ANY [B, R]]; RECOVERY ANY [B, R] with recoveryDelayDays 7; STOP
//! ANY [B, ALL [P, R]].

use std::collections::BTreeMap;

use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, IdentityImport, Principal};
use chain_exec::wallet::{self, WalletRecord};
use chain_exec::{membership, money, tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::state::StateView;
use chain_state::{records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_JOINER};
use chain_tx::ops::code as codes_op;
use chain_tx::ops::{
    BalanceTransfer, CapabilityRevoke, IdentityJoin, Op, PendingClaim, PolicyCancel, CANCEL_RECOVERY, CANCEL_WEAKENING,
    RECIPIENT_ADDRESS,
};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::{P256Wallet, Passkey, Wallet};
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::{
    self as wr, RecoveryStart2, WalletLock, WalletPolicy, LOCK, LOCK_REFUSED, OVER_DAILY_LIMIT, ROLE_NEW_SIGNER,
    UNLOCK, WALLET_LOCKED,
};

const NET: B32 = [0x7a; 32];
const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;
const ONE: u128 = 1_000_000_000_000_000_000;
const X: B32 = [0xa9; 32];
const TO: [u8; 20] = [0x99; 20];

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

fn p() -> Key {
    Key::Pass(Passkey::new(b"wallet rules: the phone", "6529.io"))
}
fn b() -> Key {
    Key::Raw(P256Wallet::from_seed(b"wallet rules: the recovery code"))
}
fn r() -> Key {
    Key::Eth(Wallet::from_seed(b"wallet rules: the contact"))
}
/// A new phone, for a recovery.
fn q() -> Key {
    Key::Pass(Passkey::new(b"wallet rules: the new phone", "6529.io"))
}
/// An Ethereum key whose wallet is then protected.
fn e() -> Key {
    Key::Eth(Wallet::from_seed(b"wallet rules: a metamask key"))
}

fn rules() -> Rules {
    let mut r = Rules::multisig_preview(NET);
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    wr::open(&mut d);
    r.define(&d);
    r
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}
fn all(inputs: &[u8]) -> PolicyNode {
    PolicyNode::new(node::ALL, inputs.to_vec(), vec![])
}
fn any(inputs: &[u8]) -> PolicyNode {
    PolicyNode::new(node::ANY, inputs.to_vec(), vec![])
}
fn member(k: &Key, kind: u8) -> PolicyMember {
    PolicyMember { kind, id: address_word(&k.address()) }
}

/// The default wallet over everyday key `phone`, with `limit`.
fn default_policy(phone: &Key, limit: u128) -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![member(phone, MEMBER_WALLET), member(&b(), MEMBER_WALLET), member(&r(), MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), m(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, vec![m(1), m(0), m(2), all(&[1, 2]), any(&[0, 3])]),
        ],
        limit,
        7,
    )
}

/// Before the contact: EVERYDAY P; MONEY, POLICY and STOP ALL [P, B];
/// RECOVERY B; `soloStop` P (safety row E13).
fn two_signer_policy() -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![member(&p(), MEMBER_WALLET), member(&b(), MEMBER_WALLET)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), all(&[0, 1])]),
            (class::RECOVERY, vec![m(1)]),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, vec![m(0), m(1), all(&[0, 1])]),
        ],
        100 * ONE,
        7,
    )
    .with_solo_stop(0)
}

/// A transaction to build: the operation, entry 0, its co-signers and
/// NEW_SIGNER entries, its lane, tip and principal.
#[derive(Clone)]
struct Send {
    op: Op,
    by: Key,
    cos: Vec<Key>,
    news: Vec<Key>,
    lane: u32,
    tip: u128,
    principal: B32,
    /// Fee mode 1's allowance, when an allowance pays the fee.
    allowance: Option<B32>,
    /// Fee mode 2's sponsor, an Ethereum wallet that signs the approval.
    approver: Option<Wallet>,
}

fn send(op: Op, by: &Key) -> Send {
    Send {
        op,
        by: by.clone(),
        cos: vec![],
        news: vec![],
        lane: 0,
        tip: 0,
        principal: ZERO32,
        allowance: None,
        approver: None,
    }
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
    fn lane(mut self, lane: u32) -> Send {
        self.lane = lane;
        self
    }
    fn tip(mut self, tip: u128) -> Send {
        self.tip = tip;
        self
    }
    fn for_principal(mut self, p: B32) -> Send {
        self.principal = p;
        self
    }
    fn sponsored(mut self, id: B32) -> Send {
        self.allowance = Some(id);
        self
    }
    fn approved_by(mut self, s: &Wallet) -> Send {
        self.approver = Some(s.clone());
        self
    }
}

fn pay(amount: u128) -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id: rules().currency_asset,
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    })
}

fn lock(action: u8) -> Op {
    Op::WalletLock(WalletLock { action })
}

fn cancel(kind: u8) -> Op {
    Op::PolicyCancel(PolicyCancel { kind, proposal_id: ZERO32 })
}

fn recovery(policy: WalletPolicy, starters: &[usize]) -> Op {
    Op::RecoveryStart2(RecoveryStart2 { policy, starters: starters.iter().fold(0, |s, &i| s | 1 << i) })
}

/// What step 9 and the handler made of a transaction.
#[derive(Debug, PartialEq, Eq)]
enum Out {
    /// Executed: code, detail, and whether the fee allowance counts it.
    Ran(u16, u32, bool),
    Refused(Reject),
}

/// Wallet W's chain: the state, W's nonces by (principal, lane), and the
/// `maxWork` its transactions carry.
struct World {
    s: State,
    rules: Rules,
    w: [u8; 20],
    nonces: BTreeMap<(B32, u32), u64>,
    max_work: u64,
}

impl World {
    /// W funded with 1,000 of the currency, the identity import done.
    fn new(w: [u8; 20]) -> World {
        let rules = rules();
        let mut s = State::new();
        let done = IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        money::credit(&mut s, HolderKind::Address, &address_word(&w), &rules.currency_asset, 1_000 * ONE).unwrap();
        World { s, rules, w, nonces: BTreeMap::new(), max_work: 3_000_000 }
    }

    fn bytes(&self, x: &Send, t: u64) -> Vec<u8> {
        let header = TxHeader {
            rule_version: 1,
            principal: x.principal,
            key_type: x.by.key_type(),
            key_id: address_word(&self.w),
            nonce_lane: x.lane,
            nonce: self.nonces.get(&(x.principal, x.lane)).copied().unwrap_or(0),
            not_before: t - 1_000,
            expires_at: t + 60_000,
            fee_mode: match (&x.allowance, &x.approver) {
                (Some(_), _) => 1,
                (None, Some(_)) => 2,
                _ => 3,
            },
            sponsor_ref: match (&x.allowance, &x.approver) {
                (Some(id), _) => *id,
                (None, Some(s)) => s.key_id(),
                _ => ZERO32,
            },
            max_fee: 10 * ONE,
            max_work: self.max_work,
            tip_per_ru: x.tip,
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
        // Fee mode 2's sponsor signs SponsorApproval(txId, maxFee) as entry 1.
        let sponsor = x.approver.as_ref().map(|s| {
            let digest = chain_tx::sponsor::approval_digest(&NET, &id, tx.header.max_fee);
            SigEntry { role: chain_tx::header::ROLE_SPONSOR, key_type: 1, sig: s.sign(&digest).to_vec(), proof: vec![] }
        });
        tx.signatures = std::iter::once(x.by.entry(&id, 0))
            .chain(sponsor)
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
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        match tx::execute_signed(&self.s, &env, &a, &signers.cosigners).unwrap() {
            TxOutcome::Executed(e) => {
                self.s.apply(&e.diff).unwrap();
                *self.nonces.entry((x.principal, x.lane)).or_insert(0) += 1;
                Out::Ran(e.code, e.detail, signers.fee_allowance)
            }
            TxOutcome::Inadmissible(r) => Out::Refused(r),
        }
    }

    /// One that must run and succeed: whether the allowance counts it.
    fn ok(&mut self, x: &Send, t: u64) -> bool {
        match self.go(x, t) {
            Out::Ran(0, 0, counts) => counts,
            other => panic!("not a success: {other:?}"),
        }
    }

    fn refused(&mut self, x: &Send, t: u64) -> Reject {
        match self.go(x, t) {
            Out::Refused(r) => r,
            other => panic!("not refused: {other:?}"),
        }
    }

    /// As `go`, through section 6's fee step (`tx::execute_charged`): the
    /// daily fee allowance checked and charged at W's address word.
    fn go_charged(&mut self, x: &Send, t: u64) -> Out {
        use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
        let bytes = self.bytes(x, t);
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = match tx::admit_signed_at(&self.s, &bytes, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => return Out::Refused(r),
            Err(Fail::Stop(e)) => panic!("{e}"),
        };
        let fee_rules = FeeRules::v1();
        let fees = BlockFees {
            fee_rules: &fee_rules,
            base_fees: vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)],
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let step = FeeStep::new(&fees, signers.fee_allowance, &self.rules);
        let params = Params::new(self.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        match tx::execute_charged(&self.s, &env, &a, &signers.cosigners, &step).unwrap() {
            TxOutcome::Executed(e) => {
                self.s.apply(&e.diff).unwrap();
                *self.nonces.entry((x.principal, x.lane)).or_insert(0) += 1;
                Out::Ran(e.code, e.detail, signers.fee_allowance)
            }
            TxOutcome::Inadmissible(r) => Out::Refused(r),
        }
    }

    fn rec(&self) -> WalletRecord {
        wallet::record(&self.s, &self.w).unwrap().expect("W has a policy")
    }

    fn balance(&self, a: &[u8; 20]) -> u128 {
        money::balance(&self.s, HolderKind::Address, &address_word(a), &self.rules.currency_asset).unwrap()
    }

    fn proven(&self, k: &Key) -> bool {
        records::exists(&self.s, &keys::receivable(&k.address())).unwrap()
    }
}

/// A passkey-born wallet at P's key address, signed up with the default
/// policy: P signs as W's own key, B and R prove themselves.
fn signed_up() -> World {
    let mut w = World::new(p().address());
    let first = send(Op::PolicySet2(default_policy(&p(), 100 * ONE)), &p()).new_signer(&b()).new_signer(&r());
    assert!(!w.ok(&first, T0), "no policy, nothing counted");
    w
}

fn threshold() -> Reject {
    Reject::signatures(codes::SIGNER_THRESHOLD, 0)
}

#[test]
fn a_passkey_wallet_signs_up_with_its_recovery_code_and_contact() {
    let mut w = World::new(p().address());
    let pol = default_policy(&p(), 100 * ONE);
    let first = || send(Op::PolicySet2(pol.clone()), &p());
    // Co-signers on a wallet with no policy: 0x010F, item 2.
    assert_eq!(w.refused(&first().co(&b()), T0), Reject::signatures(codes::SIGNATURE_LIST, 2));
    // A key that is not W's own, alone: step 8, 0x0201.
    assert_eq!(w.refused(&send(Op::PolicySet2(pol.clone()), &b()), T0).code, codes::BAD_SIGNATURE);
    // B's NEW_SIGNER entry missing: the handler's 0x2206 naming member 2.
    assert_eq!(w.go(&first().new_signer(&r()), T0), Out::Ran(codes::MEMBER_UNPROVEN, (2 << 16) | 2, false));
    assert!(wallet::record(&w.s, &w.w).unwrap().is_none(), "a failed handler writes nothing");
    // A NEW_SIGNER entry for no member of the body's policy: step 8.
    let stray = first().new_signer(&b()).new_signer(&r()).new_signer(&q());
    assert_eq!(w.refused(&stray, T0).code, codes::SIGNATURE_LIST);
    // Every new member proven: in force at once, seq 0, and every key's
    // Receivable written.
    assert!(!w.ok(&first().new_signer(&b()).new_signer(&r()), T0));
    assert_eq!(w.rec(), WalletRecord::first(pol.clone()));
    assert!(w.proven(&p()) && w.proven(&b()) && w.proven(&r()));
    // A NEW_SIGNER entry for a member in force: 0x010F naming it (entry 0
    // P, co-signer B, then R's entry, item 3).
    let again = send(Op::PolicySet2(pol), &p()).co(&b()).new_signer(&r());
    assert_eq!(w.refused(&again, T0 + 1), Reject::signatures(codes::SIGNATURE_LIST, 3));
}

#[test]
fn everyday_payments_the_bucket_and_the_reserve() {
    let mut w = signed_up();
    let t = T0 + 10;
    // P alone within the limit: EVERYDAY, counted against the allowance,
    // the bucket at 40.
    assert!(w.ok(&send(pay(40 * ONE), &p()), t));
    assert_eq!(wallet::bucket(&w.s, &w.w).unwrap(), wr::Bucket { used: 40 * ONE, at_ms: t });
    assert_eq!(w.balance(&TO), 40 * ONE);
    // 70 more is over the 60 left: 0x0217 naming the amount, free.
    assert_eq!(w.refused(&send(pay(70 * ONE), &p()), t), Reject::field(OVER_DAILY_LIMIT, 2, 0));
    // P and B: MONEY, any amount, the bucket untouched, not counted.
    assert!(!w.ok(&send(pay(500 * ONE), &p()).co(&b()), t));
    assert_eq!(wallet::bucket(&w.s, &w.w).unwrap(), wr::Bucket { used: 40 * ONE, at_ms: t });
    // Twelve hours refill 50: 70 now passes.
    let later = t + DAY / 2;
    assert!(w.ok(&send(pay(70 * ONE), &p()), later));
    assert_eq!(wallet::bucket(&w.s, &w.w).unwrap(), wr::Bucket { used: 70 * ONE, at_ms: later });
    // The reserve: W keeps 1 after the payment and its maxFee (10). W has
    // 390; P and B leave it 20; P may send 9, then nothing.
    assert_eq!(w.balance(&w.w), 390 * ONE);
    assert!(!w.ok(&send(pay(370 * ONE), &p()).co(&b()), later));
    assert_eq!(w.refused(&send(pay(10 * ONE), &p()), later), Reject::field(OVER_DAILY_LIMIT, 2, 0));
    assert!(w.ok(&send(pay(9 * ONE), &p()), later));
    assert_eq!(w.refused(&send(pay(1), &p()), later), Reject::field(OVER_DAILY_LIMIT, 2, 0));
    // A helper never pays, alone or beside the owner's two: 0x0205.
    assert_eq!(w.refused(&send(pay(ONE), &r()), later), Reject::signatures(codes::KEY_NOT_BOUND, 1));
    assert_eq!(w.refused(&send(pay(ONE), &p()).co(&b()).co(&r()), later).code, codes::KEY_NOT_BOUND);
    // B alone meets neither MONEY nor EVERYDAY.
    assert_eq!(w.refused(&send(pay(ONE), &b()), later), threshold());
}

#[test]
fn lanes_8_to_15_and_tips_need_more_than_the_phone() {
    let mut w = signed_up();
    let t = T0 + 10;
    // A tip needs MONEY.
    assert_eq!(w.refused(&send(pay(ONE), &p()).tip(1), t), Reject::header(codes::TIP_NEEDS_MONEY, 15));
    // P alone on lane 8: 0x0212 naming header field 6.
    assert_eq!(w.refused(&send(pay(ONE), &p()).lane(8), t), Reject::header(codes::SIGNER_THRESHOLD, 6));
    // B's lock on lane 8, the app's lane for safety transactions.
    assert!(!w.ok(&send(lock(LOCK), &b()).lane(8), t));
    // Lanes 8 to 15 admit any WALLET_LOCK, the phone's included (draft 3).
    assert!(!w.ok(&send(lock(LOCK), &p()).lane(10), t));
    // P and B pay on lane 9, with a tip.
    assert!(!w.ok(&send(pay(ONE), &p()).co(&b()).lane(9).tip(1), t));
}

#[test]
fn lock_unlock_lapse_and_cooldown() {
    let mut w = signed_up();
    let t1 = T0 + 10;
    // B locks alone, at once, not counted: the phone is refused, free.
    assert!(!w.ok(&send(lock(LOCK), &b()), t1));
    let l = w.rec().locks.lock.unwrap();
    assert_eq!((l.locker, l.confirmed, l.since_ms, l.lapse_at_ms), (b().address(), false, t1, t1 + 7 * DAY));
    assert_eq!(w.refused(&send(pay(ONE), &p()), t1), Reject::new(WALLET_LOCKED));
    // P and B still pay, locked or not.
    assert!(!w.ok(&send(pay(ONE), &p()).co(&b()), t1));
    // B again: nothing would change, LOCK_REFUSED.
    assert_eq!(w.refused(&send(lock(LOCK), &b()), t1), Reject::field(LOCK_REFUSED, 1, 0));
    // UNLOCK needs MONEY: B alone 0x0212; P and B unlock.
    assert_eq!(w.refused(&send(lock(UNLOCK), &b()), t1), threshold());
    assert!(!w.ok(&send(lock(UNLOCK), &p()).co(&b()), t1));
    assert_eq!(w.rec().locks.lock, None);
    // Ended by UNLOCK, B's one-member lock puts B on cooldown (draft 3).
    assert_eq!(w.rec().locks.cooldown, vec![(b().address(), t1 + 7 * DAY)]);
    assert_eq!(w.refused(&send(lock(LOCK), &b()), t1), Reject::field(LOCK_REFUSED, 1, 0));
    assert_eq!(w.refused(&send(lock(UNLOCK), &p()).co(&b()), t1), Reject::field(LOCK_REFUSED, 1, 0));
    assert!(w.ok(&send(pay(ONE), &p()), t1));
    // R, a helper, locks; the lock lapses by itself after 7 days.
    let t2 = t1 + DAY;
    assert!(!w.ok(&send(lock(LOCK), &r()), t2));
    assert_eq!(w.refused(&send(pay(ONE), &p()), t2 + 7 * DAY - 1), Reject::new(WALLET_LOCKED));
    assert!(w.ok(&send(pay(ONE), &p()), t2 + 7 * DAY));
    // R cannot lock again for 7 more days; B can, and R's lapsed lock moves
    // to the cooldown list.
    let t3 = t2 + 7 * DAY + 1;
    assert_eq!(w.refused(&send(lock(LOCK), &r()), t3), Reject::field(LOCK_REFUSED, 1, 0));
    assert!(!w.ok(&send(lock(LOCK), &b()), t3));
    let rec = w.rec();
    assert_eq!(rec.locks.cooldown, vec![(r().address(), t2 + 14 * DAY)]);
    assert_eq!(rec.locks.lock.unwrap().locker, b().address());
    // At the cooldown's end R moves B's lock to itself.
    assert!(!w.ok(&send(lock(LOCK), &r()), t2 + 14 * DAY));
    assert_eq!(w.rec().locks.lock.unwrap().locker, r().address());
    // P and B confirm it: it never lapses, and one member cannot move it.
    assert!(!w.ok(&send(lock(LOCK), &p()).co(&b()), t2 + 14 * DAY));
    let l = w.rec().locks.lock.unwrap();
    assert_eq!((l.locker, l.confirmed, l.since_ms, l.lapse_at_ms), (p().address(), true, t2 + 14 * DAY, 0));
    // R's lock it replaced: R on cooldown.
    assert!(w.rec().locks.cooldown.contains(&(r().address(), t2 + 21 * DAY)));
    assert_eq!(w.refused(&send(lock(LOCK), &b()), t2 + 30 * DAY), Reject::field(LOCK_REFUSED, 1, 0));
    assert_eq!(w.refused(&send(pay(ONE), &p()), t2 + 30 * DAY), Reject::new(WALLET_LOCKED));
}

#[test]
fn changes_strengthen_at_once_ease_after_two_days_and_b_stops_them() {
    let mut w = signed_up();
    let t = T0 + 10;
    let delay = w.rules.policy_delay_ms;
    assert_eq!(delay, 2 * DAY);
    // P and B lower the limit: stricter, at once (seq 1).
    assert!(!w.ok(&send(Op::PolicySet2(default_policy(&p(), 50 * ONE)), &p()).co(&b()), t));
    let rec = w.rec();
    assert_eq!((rec.policy.daily_limit, rec.seq, rec.pending), (50 * ONE, 1, None));
    // Raising it eases: it waits 2 days as WEAKENING.
    assert!(!w.ok(&send(Op::PolicySet2(default_policy(&p(), 200 * ONE)), &p()).co(&b()), t));
    let pending = w.rec().pending.unwrap();
    assert_eq!((pending.kind, pending.applies_at_ms), (1, t + delay));
    // P alone cannot stop it; B alone does.
    assert_eq!(w.refused(&send(cancel(CANCEL_WEAKENING), &p()), t), threshold());
    assert!(!w.ok(&send(cancel(CANCEL_WEAKENING), &b()), t));
    assert_eq!(w.rec().pending, None);
    // P and R, the contact's pair: even a stricter change waits, since a
    // helper signed it; B stops it again.
    let stricter = default_policy(&p(), 40 * ONE);
    assert!(!w.ok(&send(Op::PolicySet2(stricter.clone()), &p()).co(&r()), t));
    assert_eq!(w.rec().pending.unwrap().applies_at_ms, t + delay);
    assert!(!w.ok(&send(cancel(CANCEL_WEAKENING), &b()), t + 1));
    // Unstopped, it is in force from its appliesAtMs, read lazily.
    assert!(!w.ok(&send(Op::PolicySet2(stricter.clone()), &p()).co(&r()), t + 2));
    let before = wallet::in_force(&w.s, &w.w, t + 2 + delay - 1).unwrap().unwrap();
    assert_eq!(before.policy.daily_limit, 50 * ONE);
    let after = wallet::in_force(&w.s, &w.w, t + 2 + delay).unwrap().unwrap();
    assert_eq!((after.policy, after.seq), (stricter, 2));
    // B and R are no POLICY quorum; a contact never changes the identity.
    assert_eq!(w.refused(&send(Op::PolicySet2(default_policy(&p(), ONE)), &b()).co(&r()), t + 3), threshold());
}

#[test]
fn recoveries_by_the_contact_the_backup_and_both() {
    // R alone: twice recoveryDelayDays, 14 days, with the new phone Q.
    let mut w = signed_up();
    let t = T0 + 10;
    let to_q = default_policy(&q(), 100 * ONE);
    // Q never signed: its NEW_SIGNER entry is needed.
    assert_eq!(
        w.go(&send(recovery(to_q.clone(), &[2]), &r()), t),
        Out::Ran(codes::MEMBER_UNPROVEN, (2 << 16) | 1, false)
    );
    assert!(!w.ok(&send(recovery(to_q.clone(), &[2]), &r()).new_signer(&q()), t));
    let pending = w.rec().pending.unwrap();
    assert_eq!((pending.kind, pending.applies_at_ms), (2, t + 14 * DAY));
    // Still the old phone's wallet a millisecond before.
    assert!(w.ok(&send(pay(ONE), &p()), t + 14 * DAY - 1));
    // In force at the date: Q pays, P is no member.
    let at = t + 14 * DAY;
    assert!(w.ok(&send(pay(ONE), &q()), at));
    assert_eq!(w.refused(&send(pay(ONE), &p()), at), Reject::signatures(codes::KEY_NOT_BOUND, 1));
    // B alone: recoveryDelayDays, 7 days.
    let mut w = signed_up();
    assert!(!w.ok(&send(recovery(to_q.clone(), &[1]), &b()).new_signer(&q()), t));
    assert_eq!(w.rec().pending.unwrap().applies_at_ms, t + 7 * DAY);
    // B and R together: policyDelayMs, 2 days.
    let mut w = signed_up();
    assert!(!w.ok(&send(recovery(to_q.clone(), &[1, 2]), &b()).co(&r()).new_signer(&q()), t));
    assert_eq!(w.rec().pending.unwrap().applies_at_ms, t + 2 * DAY);
    // The starters are the signers: R's signature dropped, refused.
    let mut w = signed_up();
    assert_eq!(w.refused(&send(recovery(to_q.clone(), &[1, 2]), &b()).new_signer(&q()), t), threshold());
    // The phone is never a starter.
    assert_eq!(w.refused(&send(recovery(to_q.clone(), &[0]), &p()).new_signer(&q()), t), threshold());
    // R's recovery, and B stops it.
    assert!(!w.ok(&send(recovery(to_q.clone(), &[2]), &r()).new_signer(&q()), t));
    assert_eq!(w.refused(&send(cancel(CANCEL_RECOVERY), &p()), t), threshold());
    assert!(!w.ok(&send(cancel(CANCEL_RECOVERY), &b()), t + 1));
    assert_eq!(w.rec().pending, None);
    // Against a waiting change a RECOVERY_START also meets STOP: R alone
    // does not, B does.
    assert!(!w.ok(&send(Op::PolicySet2(default_policy(&p(), 200 * ONE)), &p()).co(&b()), t + 2));
    assert_eq!(w.refused(&send(recovery(to_q.clone(), &[2]), &r()).new_signer(&q()), t + 3), threshold());
    // Q proved itself in R's recovery and has its Receivable: another
    // NEW_SIGNER entry for it is not needed, 0x010F naming it.
    let unneeded = send(recovery(to_q.clone(), &[1]), &b()).new_signer(&q());
    assert_eq!(w.refused(&unneeded, t + 3), Reject::signatures(codes::SIGNATURE_LIST, 2));
    assert!(!w.ok(&send(recovery(to_q, &[1]), &b()), t + 3));
    assert_eq!(w.rec().pending.unwrap().kind, 2, "the recovery replaced the weakening");
}

#[test]
fn a_lock_holds_while_a_recovery_waits() {
    let mut w = signed_up();
    let t = T0 + 10;
    let to_q = || default_policy(&q(), 100 * ONE);
    assert!(!w.ok(&send(lock(LOCK), &b()), t));
    // R's recovery, started before the lock's lapse, holds it: past the
    // lapse, still locked.
    assert!(!w.ok(&send(recovery(to_q(), &[2]), &r()).new_signer(&q()), t + DAY));
    assert_eq!(w.refused(&send(pay(ONE), &p()), t + 8 * DAY), Reject::new(WALLET_LOCKED));
    // B stops it after the lapse: the lock ends at once (draft 3), and B
    // waits 7 days from the stop.
    assert!(!w.ok(&send(cancel(CANCEL_RECOVERY), &b()), t + 8 * DAY));
    assert!(w.ok(&send(pay(ONE), &p()), t + 8 * DAY));
    assert_eq!(w.rec().locks.cooldown, vec![(b().address(), t + 15 * DAY)]);
    assert_eq!(w.refused(&send(lock(LOCK), &b()), t + 15 * DAY - 1), Reject::field(LOCK_REFUSED, 1, 0));
    // A recovery started at the lapse, or after, never holds the lock.
    let mut w = signed_up();
    assert!(!w.ok(&send(lock(LOCK), &b()), t));
    assert!(!w.ok(&send(recovery(to_q(), &[2]), &r()).new_signer(&q()), t + 7 * DAY));
    assert!(w.ok(&send(pay(ONE), &p()), t + 7 * DAY));
    // Replaced after the lapse, the holding recovery ends without applying:
    // the lock ends at once. Replaced before it, the new one holds it.
    let mut w = signed_up();
    assert!(!w.ok(&send(lock(LOCK), &b()), t));
    assert!(!w.ok(&send(recovery(to_q(), &[2]), &r()).new_signer(&q()), t + DAY));
    assert!(!w.ok(&send(recovery(to_q(), &[1]), &b()), t + 2 * DAY));
    assert_eq!(w.refused(&send(pay(ONE), &p()), t + 8 * DAY), Reject::new(WALLET_LOCKED));
    assert!(!w.ok(&send(recovery(to_q(), &[1, 2]), &b()).co(&r()), t + 8 * DAY));
    assert!(w.ok(&send(pay(ONE), &p()), t + 8 * DAY));
    // A recovery that comes into force ends any lock.
    let mut w = signed_up();
    assert!(!w.ok(&send(lock(LOCK), &p()).co(&b()), t));
    assert!(!w.ok(&send(recovery(default_policy(&q(), 100 * ONE), &[1, 2]), &b()).co(&r()).new_signer(&q()), t));
    assert!(w.ok(&send(pay(ONE), &q()), t + 2 * DAY));
}

/// The two-signer wallet, signed up, and a recovery's policy to a new
/// phone Q with the same rules.
fn two_signer_world() -> (World, WalletPolicy) {
    let mut w = World::new(p().address());
    assert!(!w.ok(&send(Op::PolicySet2(two_signer_policy()), &p()).new_signer(&b()), T0));
    let to_q = WalletPolicy::from_rules(
        vec![member(&q(), MEMBER_WALLET), member(&b(), MEMBER_WALLET)],
        two_signer_policy().policy.rules().iter().map(|r| (r.class, r.nodes.to_vec())).collect(),
        100 * ONE,
        7,
    );
    (w, to_q)
}

#[test]
fn the_two_signer_state_and_its_solo_stop() {
    let (mut w, to_q) = two_signer_world();
    let t = T0 + 10;
    // P pays up to the limit; P and B any amount.
    assert!(w.ok(&send(pay(ONE), &p()), t));
    assert!(!w.ok(&send(pay(300 * ONE), &p()).co(&b()), t));
    // A code-finder (B) starts a recovery, 7 days; the phone, the soloStop
    // member, stops it alone once, a safety transaction (safety row E13).
    assert!(!w.ok(&send(recovery(to_q.clone(), &[1]), &b()).new_signer(&q()), t));
    assert_eq!(w.rec().pending.unwrap().applies_at_ms, t + 7 * DAY);
    assert!(!w.ok(&send(cancel(CANCEL_RECOVERY), &p()), t + DAY));
    let rec = w.rec();
    assert_eq!((rec.pending, rec.last_solo_stop_ms), (None, t + DAY));
    // A second within 30 days: the phone alone cannot stop it, and it
    // applies 7 days later.
    assert!(!w.ok(&send(recovery(to_q.clone(), &[1]), &b()), t + 2 * DAY));
    assert_eq!(w.refused(&send(cancel(CANCEL_RECOVERY), &p()), t + 3 * DAY), threshold());
    assert!(w.ok(&send(pay(ONE), &q()), t + 9 * DAY));
    // 30 days after the first, the soloStop member may again.
    let (mut w, to_q) = two_signer_world();
    assert!(!w.ok(&send(recovery(to_q.clone(), &[1]), &b()).new_signer(&q()), t));
    assert!(!w.ok(&send(cancel(CANCEL_RECOVERY), &p()), t + DAY));
    assert!(!w.ok(&send(recovery(to_q.clone(), &[1]), &b()), t + 31 * DAY - 1));
    assert_eq!(w.refused(&send(cancel(CANCEL_RECOVERY), &p()), t + 31 * DAY - 1), threshold());
    assert!(!w.ok(&send(cancel(CANCEL_RECOVERY), &p()), t + 31 * DAY));
    // A WEAKENING is never stopped alone.
    assert!(!w.ok(&send(Op::PolicySet2(two_signer_policy().with_solo_stop(1)), &p()).co(&b()), t + 32 * DAY));
    assert_eq!(w.rec().pending.unwrap().kind, 1, "naming another soloStop member eases");
    assert_eq!(w.refused(&send(cancel(CANCEL_WEAKENING), &p()), t + 32 * DAY), threshold());
}

#[test]
fn a_thiefs_solo_stop_and_the_owners_restart_holding_the_lock() {
    // The phone is stolen. B locks and starts a recovery to a new phone Q;
    // the thief stops it once with P; the owner restarts at once, before
    // the lock's lapse, so the new recovery holds the lock until it
    // applies.
    let (mut w, to_q) = two_signer_world();
    let t = T0 + 10;
    assert!(!w.ok(&send(lock(LOCK), &b()), t));
    assert!(!w.ok(&send(recovery(to_q.clone(), &[1]), &b()).new_signer(&q()), t));
    assert!(!w.ok(&send(cancel(CANCEL_RECOVERY), &p()), t + DAY));
    assert!(!w.ok(&send(recovery(to_q, &[1]), &b()), t + DAY));
    let after_lapse = t + 7 * DAY + 1;
    assert_eq!(w.refused(&send(pay(ONE), &p()), after_lapse), Reject::new(WALLET_LOCKED));
    assert_eq!(w.refused(&send(cancel(CANCEL_RECOVERY), &p()), after_lapse), threshold());
    // At its date the recovery applies and ends the lock: Q pays, P is out.
    assert!(w.ok(&send(pay(ONE), &q()), t + 8 * DAY));
    assert_eq!(w.refused(&send(pay(ONE), &p()), t + 8 * DAY), Reject::signatures(codes::KEY_NOT_BOUND, 1));
}

#[test]
fn protect_this_wallet_leaves_the_ethereum_key_out() {
    let mut w = World::new(e().address());
    // Before: the key alone pays any amount, as every address account.
    assert!(!w.ok(&send(pay(200 * ONE), &e()), T0));
    // "Protect this wallet": E signs the first policy, which names P, B and
    // R, not E; each new member proves itself.
    let pol = default_policy(&p(), 100 * ONE);
    assert!(!w.ok(&send(Op::PolicySet2(pol), &e()).new_signer(&p()).new_signer(&b()).new_signer(&r()), T0 + 1));
    // E alone is refused now: step 8 no longer compares it with keyId, and
    // it is no member (0x0205, entry 0).
    assert_eq!(w.refused(&send(pay(ONE), &e()), T0 + 2), Reject::signatures(codes::KEY_NOT_BOUND, 1));
    // P pays for W within the limit; the money stays at W's address.
    assert!(w.ok(&send(pay(10 * ONE), &p()), T0 + 2));
    assert_eq!(w.balance(&w.w), 790 * ONE);
}

#[test]
fn revokes_by_any_one_owner_signer_while_locked() {
    let mut w = signed_up();
    // W bound to identity X.
    let pr = Principal { kind: 1, status: 1, anchor: w.w, ..Principal::default() };
    typed::put(&mut w.s, &keys::principal(&X), &pr).unwrap();
    membership::bind(&mut w.s, &X, &w.w, membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
    let t = T0 + 10;
    assert!(!w.ok(&send(lock(LOCK), &b()), t));
    let revoke = Op::CapabilityRevoke(CapabilityRevoke { grant_id: [5; 32], expected_version: 1, p2p_seq_cutoff: 0 });
    // B alone, locked: admitted (the grant is none, so its handler fails).
    for k in [b(), p()] {
        match w.go(&send(revoke.clone(), &k).for_principal(X), t) {
            Out::Ran(code, _, _) => assert_ne!(code, 0, "no such grant"),
            Out::Refused(r) => panic!("refused at step 9: {r}"),
        }
    }
    // A helper never revokes.
    assert_eq!(w.refused(&send(revoke, &r()).for_principal(X), t), Reject::signatures(codes::KEY_NOT_BOUND, 1));
    // The phone's rename alone is refused: POLICY.
    let rename = Op::HandleClaim(chain_tx::ops::HandleClaim { handle: "civ".into(), expected_current: "old".into() });
    assert_eq!(w.refused(&send(rename, &p()).for_principal(X), t), threshold());
}

/// From rule version 12 (`ptdh_classes`) PTDH_REVOKE is a revoke for a
/// wallet with its own rules: W locked, B alone or P alone takes a loan
/// back for X (admitted; the grant is none, so its handler fails). Below
/// 12 it is POLICY, and B alone is refused at step 9. A helper never
/// revokes.
#[test]
fn a_locked_wallets_one_owner_signer_takes_a_loan_back_from_rule_version_12() {
    let mut w = signed_up();
    let pr = Principal { kind: 1, status: 1, anchor: w.w, ..Principal::default() };
    typed::put(&mut w.s, &keys::principal(&X), &pr).unwrap();
    membership::bind(&mut w.s, &X, &w.w, membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
    let t = T0 + 10;
    assert!(!w.ok(&send(lock(LOCK), &b()), t));
    assert!(w.rec().locked(t));
    let revoke = Op::PtdhRevoke(chain_tx::ptdh_ops::PtdhRevoke { grant_ids: vec![[5; 32]] });
    assert!(!w.rules.ptdh_classes());
    assert_eq!(w.refused(&send(revoke.clone(), &b()).for_principal(X), t), threshold(), "POLICY before 12");
    w.rules = w.rules.clone().with_ptdh_classes();
    for k in [b(), p()] {
        match w.go(&send(revoke.clone(), &k).for_principal(X), t) {
            Out::Ran(code, _, _) => assert_ne!(code, 0, "no such grant"),
            Out::Refused(r) => panic!("refused at step 9: {r}"),
        }
    }
    assert_eq!(w.refused(&send(revoke, &r()).for_principal(X), t), Reject::signatures(codes::KEY_NOT_BOUND, 1));
}

#[test]
fn identity_policies_and_wallet_policies_stay_apart() {
    let mut w = signed_up();
    let a = Key::Eth(Wallet::from_seed(b"wallet rules: an identity's wallet"));
    let pr = Principal { kind: 1, status: 1, anchor: a.address(), ..Principal::default() };
    typed::put(&mut w.s, &keys::principal(&X), &pr).unwrap();
    membership::bind(&mut w.s, &X, &a.address(), membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
    records::write(&mut w.s, &keys::receivable(&a.address()), vec![]).unwrap();
    // W, a wallet with its own policy, cannot join X: 0x2212 naming field 1.
    let join = Op::IdentityJoin(IdentityJoin { wallet: w.w });
    let t = T0 + 10;
    let bytes = {
        let header = TxHeader {
            rule_version: 1,
            principal: X,
            key_type: 1,
            key_id: address_word(&a.address()),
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
            op_type: join.code(),
            op_version: 1,
            body: join.to_value(),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures = vec![a.entry(&id, 0), p().entry(&id, ROLE_JOINER)];
        tx.encode().unwrap()
    };
    let block = Block { height: 9, time_ms: t };
    let (adm, signers) = tx::admit_signed_at(&w.s, &bytes, &w.rules, &block, &Native).unwrap();
    let params = Params::new(w.rules.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match tx::execute_signed(&w.s, &env, &adm, &signers.cosigners).unwrap() {
        TxOutcome::Executed(e) => assert_eq!((e.code, e.detail), (wr::POLICY_ON_MEMBER, 1 << 16)),
        other => panic!("{other:?}"),
    }
    // A first wallet policy on a wallet an identity's policy names: 0x2212.
    let mut v = World::new(a.address());
    let pr = Principal { kind: 1, status: 1, anchor: a.address(), ..Principal::default() };
    typed::put(&mut v.s, &keys::principal(&X), &pr).unwrap();
    membership::bind(&mut v.s, &X, &a.address(), membership::VIA_JOINED, 0, 1, v.rules.ptdh()).unwrap();
    let one = Policy::from_rules(
        vec![PolicyMember { kind: 1, id: address_word(&a.address()) }],
        vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)])],
    );
    let rec = chain_exec::typed::AccountPolicy { policy: one, pending: None, seq: 0 };
    chain_exec::policy::put(&mut v.s, &X, &rec).unwrap();
    let first = send(Op::PolicySet2(default_policy(&p(), ONE)), &a).new_signer(&p()).new_signer(&b()).new_signer(&r());
    assert_eq!(v.go(&first, t), Out::Ran(wr::POLICY_ON_MEMBER, 0, false));
}

#[test]
fn the_wallet_rule_function() {
    let w = signed_up();
    let t = T0 + 10;
    let met = |signers: &[Key], class| {
        let s: Vec<[u8; 20]> = signers.iter().map(Key::address).collect();
        wallet::wallet_rule_met(&w.s, &w.w, &s, class, t).unwrap()
    };
    assert!(met(&[p()], class::EVERYDAY));
    assert!(!met(&[b()], class::EVERYDAY));
    assert!(met(&[p(), b()], class::MONEY));
    assert!(met(&[p(), r()], class::POLICY));
    assert!(met(&[b()], class::STOP) && met(&[r()], class::RECOVERY));
    assert!(!met(&[r()], class::MONEY), "a helper never meets MONEY");
    // A wallet with no policy: its own key.
    let none = World::new(e().address());
    assert!(wallet::wallet_rule_met(&none.s, &none.w, &[e().address()], class::POLICY, t).unwrap());
    assert!(!wallet::wallet_rule_met(&none.s, &none.w, &[p().address()], class::POLICY, t).unwrap());
}

#[test]
fn the_record_round_trips_at_schema_version_2() {
    let w = signed_up();
    let bytes = w.s.get(&wallet::key(&w.w)).unwrap().unwrap();
    assert_eq!(records::schema_version_of(&bytes), Some(2));
    // Identities' and shared accounts' readers refuse it: another schema.
    assert!(records::decode_value(keys::family::ACCOUNT_POLICY, &bytes).is_err());
    let rec = w.rec();
    assert_eq!(rec.policy, default_policy(&p(), 100 * ONE));
}

#[test]
fn the_fee_allowance_stops_the_phone_never_a_safety_transaction() {
    use chain_exec::typed::FeeSpend;
    let mut w = signed_up();
    let t = T0 + DAY;
    let day = u32::try_from(t / DAY).unwrap();
    let account = address_word(&w.w);
    // P's everyday payment counts: its charge lands in FeeSpend at W's
    // address word.
    assert_eq!(w.go_charged(&send(pay(ONE), &p()), t), Out::Ran(0, 0, true));
    let spent = typed::get::<FeeSpend, _>(&w.s, &keys::fee_spend(&account)).unwrap();
    assert!(spent.day == day && spent.spent > 0, "{spent:?}");
    // A thief who has spent the day's allowance with the phone: the next
    // one is refused, 0x0214.
    typed::put(&mut w.s, &keys::fee_spend(&account), &FeeSpend { day, spent: 10 * ONE }).unwrap();
    assert_eq!(w.go_charged(&send(pay(ONE), &p()), t), Out::Refused(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
    // The backup's lock, a recovery and a stop are never starved, nor are P
    // and B together.
    assert_eq!(w.go_charged(&send(lock(LOCK), &b()).lane(8), t), Out::Ran(0, 0, false));
    let to_q = default_policy(&q(), 100 * ONE);
    assert_eq!(w.go_charged(&send(recovery(to_q, &[1]), &b()).lane(9).new_signer(&q()), t), Out::Ran(0, 0, false));
    assert_eq!(w.go_charged(&send(cancel(CANCEL_RECOVERY), &b()).lane(10), t), Out::Ran(0, 0, false));
    assert_eq!(w.go_charged(&send(pay(ONE), &p()).co(&b()), t), Out::Ran(0, 0, false));
    // None of them added to the day's spent.
    assert_eq!(typed::get::<FeeSpend, _>(&w.s, &keys::fee_spend(&account)).unwrap().spent, 10 * ONE);
    // A wallet with no policy is never counted.
    let mut free = World::new(e().address());
    assert_eq!(free.go_charged(&send(pay(ONE), &e()), t), Out::Ran(0, 0, false));
    assert!(!records::exists(&free.s, &keys::fee_spend(&address_word(&free.w))).unwrap());
}

#[test]
fn an_identity_is_created_and_bound_at_w_under_its_policy_rule() {
    let mut w = signed_up();
    let t = T0 + 10;
    let create = Op::IdentityCreate(chain_tx::ops::IdentityCreate {
        legacy_id: [0; 16],
        handle: String::new(),
        profile_doc_cid: vec![],
    });
    // POLICY: the phone alone cannot create the identity.
    assert_eq!(w.refused(&send(create.clone(), &p()), t), threshold());
    // P and B: created, and W, the wallet, is bound, never a signer's key.
    assert!(!w.ok(&send(create, &p()).co(&b()), t));
    let bound = chain_exec::policy::bound_to(&w.s, &w.w).unwrap();
    assert!(bound.is_some());
    assert_eq!(chain_exec::policy::bound_to(&w.s, &b().address()).unwrap(), None);
}

#[test]
fn new_signer_entries_only_where_a_policy_changes() {
    let mut w = signed_up();
    let t = T0 + 10;
    // On a payment a NEW_SIGNER entry is no entry step 5 takes: 0x010F at
    // its place.
    assert_eq!(w.refused(&send(pay(ONE), &p()).new_signer(&q()), t), Reject::signatures(codes::SIGNATURE_LIST, 2));
    // A wallet's first transaction proves its own key: a passkey-born
    // wallet's Receivable is written by its sign-up (`signed_up`).
    assert!(w.proven(&p()));
    // Without the row (the shared accounts row alone) co-signers with
    // principal zero are refused at step 5, as before.
    let mut before = World::new(e().address());
    before.rules = Rules::multisig_preview(NET);
    let mut d = Definition::of(&before.rules);
    chain_tx::passkeys::open(&mut d);
    before.rules.define(&d);
    assert_eq!(before.refused(&send(pay(ONE), &e()).co(&b()), t), Reject::signatures(codes::SIGNATURE_LIST, 2));
}

#[test]
fn a_wallet_with_no_policy_has_no_recovery_lock_or_waiting_change() {
    let mut w = World::new(e().address());
    let t = T0 + 10;
    assert_eq!(w.refused(&send(recovery(default_policy(&p(), ONE), &[0]), &e()), t), threshold());
    assert_eq!(w.refused(&send(lock(LOCK), &e()), t), threshold());
    // POLICY_CANCEL finds nothing waiting: the handler's 0x1002, field 1.
    assert_eq!(w.go(&send(cancel(CANCEL_WEAKENING), &e()), t), Out::Ran(codes::NOT_FOUND, 1 << 16, false));
}

#[test]
fn an_identity_with_a_policy_wallet_sets_no_first_policy() {
    let mut w = signed_up();
    let a = Key::Eth(Wallet::from_seed(b"wallet rules: an identity's wallet"));
    let pr = Principal { kind: 1, status: 1, anchor: a.address(), ..Principal::default() };
    typed::put(&mut w.s, &keys::principal(&X), &pr).unwrap();
    for k in [a.address(), w.w] {
        membership::bind(&mut w.s, &X, &k, membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
    }
    records::write(&mut w.s, &keys::receivable(&a.address()), vec![]).unwrap();
    // X's first policy names A alone; A and W's own key (P, W's key
    // address) sign it as every bound wallet: refused in the handler,
    // since W signs only through its own rule.
    let only_a = Policy::from_rules(
        vec![PolicyMember { kind: 1, id: address_word(&a.address()) }],
        vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)])],
    );
    let t = T0 + 10;
    let header = TxHeader {
        rule_version: 1,
        principal: X,
        key_type: 1,
        key_id: address_word(&a.address()),
        not_before: t - 1_000,
        expires_at: t + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 3_000_000,
        ..TxHeader::default()
    };
    let op = Op::PolicySet(only_a);
    let mut tx = SignedTx {
        network_id: NET,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![a.entry(&id, 0), p().entry(&id, ROLE_COSIGNER)];
    let bytes = tx.encode().unwrap();
    let block = Block { height: 9, time_ms: t };
    let (adm, signers) = tx::admit_signed_at(&w.s, &bytes, &w.rules, &block, &Native).unwrap();
    let params = Params::new(w.rules.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match tx::execute_signed(&w.s, &env, &adm, &signers.cosigners).unwrap() {
        TxOutcome::Executed(e) => assert_eq!((e.code, e.detail), (wr::POLICY_ON_MEMBER, 0)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_policy_wallet_paying_its_identitys_fee_keeps_its_own_allowance() {
    use chain_exec::typed::FeeSpend;
    let mut w = signed_up();
    // W bound to X, whose leftover is nothing: W pays X's fees.
    let pr = Principal { kind: 1, status: 1, anchor: w.w, ..Principal::default() };
    typed::put(&mut w.s, &keys::principal(&X), &pr).unwrap();
    membership::bind(&mut w.s, &X, &w.w, membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
    let t = T0 + DAY;
    let day = u32::try_from(t / DAY).unwrap();
    let profile = |v: u32, b: u8| {
        Op::ProfileReplace(chain_tx::ops::ProfileReplace {
            expected_version: v,
            doc_cid: [vec![0x01, 0x55, 0x12, 0x20], vec![b; 32]].concat(),
        })
    };
    // The phone's profile edit counts, at W's address word.
    assert_eq!(w.go_charged(&send(profile(0, 1), &p()).for_principal(X), t), Out::Ran(0, 0, false));
    let account = address_word(&w.w);
    let spent = typed::get::<FeeSpend, _>(&w.s, &keys::fee_spend(&account)).unwrap();
    assert!(spent.day == day && spent.spent > 0, "{spent:?}");
    // Spent out: the phone is refused; P and B are not counted.
    typed::put(&mut w.s, &keys::fee_spend(&account), &FeeSpend { day, spent: 10 * ONE }).unwrap();
    let refused = w.go_charged(&send(profile(1, 2), &p()).for_principal(X), t);
    assert_eq!(refused, Out::Refused(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
    assert_eq!(w.go_charged(&send(profile(1, 2), &p()).co(&b()).for_principal(X), t), Out::Ran(0, 0, false));
}

/// W bound to identity X, X's leftover nothing: W's transactions for X use
/// (X, W, lane), and W pays X's fees.
fn joined() -> World {
    let mut w = signed_up();
    let pr = Principal { kind: 1, status: 1, anchor: w.w, ..Principal::default() };
    typed::put(&mut w.s, &keys::principal(&X), &pr).unwrap();
    membership::bind(&mut w.s, &X, &w.w, membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
    w
}

fn profile_op(version: u32, b: u8) -> Op {
    Op::ProfileReplace(chain_tx::ops::ProfileReplace {
        expected_version: version,
        doc_cid: [vec![0x01, 0x55, 0x12, 0x20], vec![b; 32]].concat(),
    })
}

/// W's balance set to `amount`.
fn set_balance(w: &mut World, amount: u128) {
    let k = keys::balance(HolderKind::Address, &address_word(&w.w), &w.rules.currency_asset);
    typed::put(&mut w.s, &k, &chain_exec::typed::Balance { amount }).unwrap();
}

#[test]
fn lanes_8_to_15_hold_in_the_identitys_namespace_too() {
    let mut w = joined();
    let t = T0 + 10;
    // (X, W, 8): the phone alone is refused there as in (zero, W, 8).
    let x8 = send(profile_op(0, 1), &p()).for_principal(X).lane(8);
    assert_eq!(w.refused(&x8, t), Reject::header(codes::SIGNER_THRESHOLD, 6));
    assert!(!w.ok(&send(profile_op(0, 1), &p()).co(&b()).for_principal(X).lane(8), t));
    // Lane 1 is the phone's (X has no policy, so nothing counts).
    assert!(!w.ok(&send(profile_op(1, 2), &p()).for_principal(X).lane(1), t));
}

#[test]
fn nonce_skip_for_an_identity_is_policy_class() {
    let mut w = joined();
    let t = T0 + 10;
    let skip = Op::NonceSkip(chain_tx::ops::NonceSkip { key_id: address_word(&w.w), lane: 3, new_next: 5 });
    assert_eq!(w.refused(&send(skip.clone(), &p()).for_principal(X), t), threshold());
    assert_eq!(w.refused(&send(skip.clone(), &p()).co(&r()).for_principal(X), t).code, codes::KEY_NOT_BOUND);
    assert!(!w.ok(&send(skip, &p()).co(&b()).for_principal(X), t));
}

#[test]
fn every_counted_charge_leaves_the_reserve() {
    let mut w = joined();
    let t = T0 + DAY;
    // About 4.9 of worst() at these base fees: 5.5 leaves less than the
    // reserve. The phone's edit counts and is refused, 0x0217 naming
    // maxFee, though it is the day's first counted transaction.
    set_balance(&mut w, 55 * ONE / 10);
    let refused = w.go_charged(&send(profile_op(0, 1), &p()).for_principal(X), t);
    assert_eq!(refused, Out::Refused(Reject::header(OVER_DAILY_LIMIT, 13)));
    // P and B are not counted: no reserve asked.
    assert_eq!(w.go_charged(&send(profile_op(0, 1), &p()).co(&b()).for_principal(X), t), Out::Ran(0, 0, false));
    // With enough, the phone's edit passes.
    set_balance(&mut w, 7 * ONE);
    assert_eq!(w.go_charged(&send(profile_op(1, 2), &p()).for_principal(X), t), Out::Ran(0, 0, false));
}

/// X's auto-approve key, granted PROFILE_REPLACE with a FEE budget of 100
/// until `t` + a day: the key and its grant's id.
fn auto_approve_key(w: &mut World, t: u64) -> (chain_tx::testing::SessionKey, B32) {
    use chain_exec::typed::{Capability, GrantBudget, SessionKey};
    let key = chain_tx::testing::SessionKey::from_seed(b"wallet rules: an auto-approve key");
    let grant: B32 = [0x6a; 32];
    let sk = SessionKey {
        key_type: 2,
        public_key: key.public_key().to_vec(),
        grant_id: grant,
        status: SessionKey::ACTIVE,
        ..SessionKey::default()
    };
    typed::put(&mut w.s, &keys::session_key(&X, &key.key_id()), &sk).unwrap();
    let cap = Capability {
        version: 1,
        grantor: X,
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
        expires_at: t + DAY,
        accept_mode: 1,
        status: Capability::ACTIVE,
        ..Capability::default()
    };
    typed::put(&mut w.s, &keys::capability(&grant), &cap).unwrap();
    (key, grant)
}

/// X's PROFILE_REPLACE at `version`, signed at `t` by `key` under `grant`.
fn key_signed(key: &chain_tx::testing::SessionKey, grant: B32, version: u32, nonce: u64, t: u64) -> Vec<u8> {
    // A new document at each version: the same one again is NO_CHANGE.
    key_signed_op(key, grant, &profile_op(version, 3 + version as u8), nonce, t)
}

/// X's `op`, signed at `t` by `key` under `grant`.
fn key_signed_op(key: &chain_tx::testing::SessionKey, grant: B32, op: &Op, nonce: u64, t: u64) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal: X,
        key_type: 2,
        key_id: key.key_id(),
        auth_ref: grant,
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
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![key.entry(&id)];
    tx.encode().unwrap()
}

/// Steps 1 to 10 of a session key's `bytes` at `t`, charged.
fn key_charged(w: &mut World, bytes: &[u8], t: u64) -> Out {
    use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
    let block = Block { height: 9, time_ms: t };
    let (a, signers) = match tx::admit_signed_at(&w.s, bytes, &w.rules, &block, &Native) {
        Ok(v) => v,
        Err(Fail::Rule(r)) => return Out::Refused(r),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let fee_rules = FeeRules::v1();
    let fees = BlockFees {
        fee_rules: &fee_rules,
        base_fees: vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)],
        ru_so_far: 0,
        proposer: ([0xb0; 32], [0xb1; 32]),
    };
    let step = FeeStep::new(&fees, signers.fee_allowance, &w.rules);
    let params = Params::new(w.rules.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match tx::execute_charged(&w.s, &env, &a, &signers.cosigners, &step).unwrap() {
        TxOutcome::Executed(e) => {
            w.s.apply(&e.diff).unwrap();
            Out::Ran(e.code, e.detail, signers.fee_allowance)
        }
        TxOutcome::Inadmissible(r) => Out::Refused(r),
    }
}

#[test]
fn a_session_keys_charge_counts_against_its_anchor_wallet() {
    use chain_exec::typed::FeeSpend;
    let mut w = joined();
    let t = T0 + DAY;
    let (key, grant) = auto_approve_key(&mut w, t);
    // W, the anchor, pays and is short of the reserve after worst():
    // refused, 0x0217.
    set_balance(&mut w, 55 * ONE / 10);
    let bytes = key_signed(&key, grant, 0, 0, t);
    assert_eq!(key_charged(&mut w, &bytes, t), Out::Refused(Reject::header(OVER_DAILY_LIMIT, 13)));
    // Funded, the key's charge lands in W's FeeSpend. X has no policy, so
    // X's allowance is not read or written.
    set_balance(&mut w, 100 * ONE);
    assert_eq!(key_charged(&mut w, &bytes, t), Out::Ran(0, 0, false));
    let spent = typed::get::<FeeSpend, _>(&w.s, &keys::fee_spend(&address_word(&w.w))).unwrap();
    assert!(spent.spent > 0, "{spent:?}");
    assert!(!records::exists(&w.s, &keys::fee_spend(&X)).unwrap());
}

#[test]
fn a_session_keys_charge_counts_against_both_allowances() {
    // Where the shared accounts and identity policies section meets the
    // wallet rules: X has a policy in force, so its session key's charge
    // counts against X's allowance (the anchor pays it, rule version 9);
    // X's anchor W has a wallet policy, so it counts against W's too. Each
    // is checked (0x0214 if either is spent), the charge is added to both,
    // and it must leave everydayReserve in W.
    use chain_exec::typed::FeeSpend;
    let mut w = joined();
    let t = T0 + DAY;
    let day = u32::try_from(t / DAY).unwrap();
    // X's policy names E alone: a wallet with its own policy may not be
    // named.
    let only_e = Policy::from_rules(
        vec![PolicyMember { kind: 1, id: address_word(&e().address()) }],
        vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)])],
    );
    let rec = chain_exec::typed::AccountPolicy { policy: only_e, pending: None, seq: 0 };
    chain_exec::policy::put(&mut w.s, &X, &rec).unwrap();
    let (key, grant) = auto_approve_key(&mut w, t);
    set_balance(&mut w, 100 * ONE);
    let at_w = address_word(&w.w);
    let spent = |w: &World, account: &B32| typed::get::<FeeSpend, _>(&w.s, &keys::fee_spend(account)).unwrap();
    // The charge lands in both, the same amount.
    let first = key_signed(&key, grant, 0, 0, t);
    assert_eq!(key_charged(&mut w, &first, t), Out::Ran(0, 0, true));
    let (x, wallet) = (spent(&w, &X), spent(&w, &at_w));
    assert!(x.day == day && x.spent > 0 && (x.day, x.spent) == (wallet.day, wallet.spent), "{x:?} {wallet:?}");
    // X's allowance spent: refused 0x0214, though W's is not.
    typed::put(&mut w.s, &keys::fee_spend(&X), &FeeSpend { day, spent: 10 * ONE }).unwrap();
    let next = key_signed(&key, grant, 1, 1, t);
    let refused = Out::Refused(Reject::new(codes::FEE_ALLOWANCE_SPENT));
    assert_eq!(key_charged(&mut w, &next, t), refused);
    // W's spent and X's not: refused the same.
    typed::put(&mut w.s, &keys::fee_spend(&X), &FeeSpend { day, spent: 0 }).unwrap();
    typed::put(&mut w.s, &keys::fee_spend(&at_w), &FeeSpend { day, spent: 10 * ONE }).unwrap();
    assert_eq!(key_charged(&mut w, &next, t), refused);
    // Neither spent, W short of the reserve: 0x0217.
    typed::put(&mut w.s, &keys::fee_spend(&at_w), &FeeSpend { day, spent: 0 }).unwrap();
    set_balance(&mut w, 55 * ONE / 10);
    assert_eq!(key_charged(&mut w, &next, t), Out::Refused(Reject::header(OVER_DAILY_LIMIT, 13)));
    set_balance(&mut w, 100 * ONE);
    assert_eq!(key_charged(&mut w, &next, t), Out::Ran(0, 0, true));
    assert_eq!(spent(&w, &X).spent, spent(&w, &at_w).spent);
    // W signing X's transaction and paying from its own address: X's
    // allowance is not counted (rule version 9), W's by W's judgement:
    // the phone alone counts there.
    let before = (spent(&w, &X).spent, spent(&w, &at_w).spent);
    let phone = w.go_charged(&send(profile_op(2, 9), &p()).for_principal(X), t);
    assert!(matches!(phone, Out::Ran(0, 0, _)), "{phone:?}");
    assert_eq!(spent(&w, &X).spent, before.0, "X's allowance untouched");
    assert!(spent(&w, &at_w).spent > before.1, "W's allowance counted");
}

#[test]
fn the_spec_first_claim_vectors() {
    // vectors-passkeys.json's `firstClaims` (P61 1.29, from the network
    // draft A on; the copy from draft B has no such group): an identity
    // with no name claims one, EVERYDAY, and it executes; a second claim
    // with expectedCurrent empty fails P40's check 1, 0x1001 naming field
    // 2. Each claim's class is the wallet's (`wallet_op`), its outcome
    // P40's checks (`handle::claim_checks`), before row 8's limits.
    let path = format!("{}/../chain-tx/vectors/spec/vectors-passkeys.json", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let Some(g) = v.get("firstClaims") else {
        return;
    };
    let cur = rules().currency_asset;
    let handle_of = |s: &State| typed::get::<Principal, _>(s, &keys::principal(&X)).unwrap().handle;
    let mut s = State::new();
    let pr = Principal { kind: 1, status: 1, handle: g["current"].as_str().unwrap().into(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&X), &pr).unwrap();
    for c in g["claims"].as_array().unwrap() {
        let o = chain_tx::ops::HandleClaim {
            handle: c["handle"].as_str().unwrap().into(),
            expected_current: c["expectedCurrent"].as_str().unwrap().into(),
        };
        let class = match wr::wallet_op(&Op::HandleClaim(o.clone()), T0, &cur) {
            Some(wr::WalletOp::Everyday) => "EVERYDAY",
            Some(wr::WalletOp::Policy) => "POLICY",
            other => panic!("{}: {other:?}", o.handle),
        };
        assert_eq!(class, c["class"].as_str().unwrap(), "{}: the class", o.handle);
        let got = chain_exec::handlers::handle::claim_checks(&s, &X, &o, T0);
        match &c["expect"] {
            serde_json::Value::String(e) if e == "executed" => {
                let p = got.unwrap_or_else(|e| panic!("{}: {e:?}", o.handle));
                typed::put(&mut s, &keys::principal(&X), &Principal { handle: o.handle.clone(), ..p }).unwrap();
            }
            e => {
                let r = match got {
                    Err(Fail::Rule(r)) => r,
                    other => panic!("{}: {other:?}", o.handle),
                };
                let want = (e["code"].as_str().unwrap().to_lowercase(), e["detail"].as_str().unwrap().to_lowercase());
                assert_eq!((format!("0x{:04x}", r.code), format!("0x{:08x}", r.detail)), want, "{}", o.handle);
            }
        }
    }
    assert_eq!(handle_of(&s), g["after"].as_str().unwrap());
}

#[test]
fn a_first_handle_claim_is_everyday() {
    // A first HANDLE_CLAIM, expectedCurrent
    // empty, is EVERYDAY, the phone alone; a rename stays POLICY; no grant
    // claims (HANDLE_CLAIM is not among EVERYDAY_GRANT_OPS).
    use chain_exec::typed::Balance;
    let claim = |handle: &str, current: &str| {
        Op::HandleClaim(chain_tx::ops::HandleClaim { handle: handle.into(), expected_current: current.into() })
    };
    let t = T0 + 10;
    // The phone alone, a first claim: step 9 admits it and the handler runs.
    // Under row 8's limits the TDH bar refuses X, whose one wallet is new
    // (0x2132); without them the name is X's.
    let mut w = joined();
    let first = w.go(&send(claim("civilian", ""), &p()).for_principal(X), t);
    if w.rules.handle_limits() {
        assert!(matches!(first, Out::Ran(codes::HANDLE_TDH_LOW, _, _)), "{first:?}");
    } else {
        assert!(matches!(first, Out::Ran(0, 0, _)), "{first:?}");
        assert_eq!(typed::get::<Principal, _>(&w.s, &keys::principal(&X)).unwrap().handle, "civilian");
    }
    // A rename, the phone alone: POLICY, refused 0x0212 at step 9 whatever
    // X's name is.
    assert_eq!(w.refused(&send(claim("civilian2", "civilian"), &p()).for_principal(X), t), threshold());
    // No grant claims: no rule set lets a grant name HANDLE_CLAIM, so step 6
    // refuses such a grant (0x010D naming field 5, its operations, item 1)
    // before step 9 reads its class (POLICY, outside an EVERYDAY grant's
    // bounds) ...
    let key = chain_tx::testing::SessionKey::from_seed(b"wallet rules: a handle-claiming key");
    let grant = Op::CapabilityGrant(chain_tx::ops::CapabilityGrant {
        grantee_kind: chain_tx::ops::GRANTEE_KEY,
        grantee: key.key_id(),
        grantee_key_type: 2,
        grantee_public_key: key.public_key().to_vec(),
        ops: vec![codes_op::HANDLE_CLAIM],
        flags: 0,
        scopes: vec![],
        budgets: vec![],
        not_before: 0,
        expires_at: t + DAY,
        accept_mode: 0,
    });
    assert!(!w.rules.grant_ops.contains(&codes_op::HANDLE_CLAIM));
    assert_eq!(w.refused(&send(grant, &p()).for_principal(X), t), Reject::field(codes::FIELD_RULE, 5, 1));
    // ... and no key sends one: HANDLE_CLAIM is wallet-only, so an everyday
    // grant's key is refused it before its grant is read (0x020D).
    let mut g = joined();
    set_balance(&mut g, 100 * ONE);
    let (auto, gid) = auto_approve_key(&mut g, t);
    let bytes = key_signed_op(&auto, gid, &claim("civilian", ""), 0, t);
    match key_charged(&mut g, &bytes, t) {
        Out::Refused(r) => assert_eq!(r.code, codes::WALLET_ONLY_OP, "{r}"),
        other => panic!("{other:?}"),
    }
    // A first claim while X shows a name: P40's check 1 (expectedCurrent
    // against Principal[X].handle) fails it in the handler, 0x1001 naming
    // field 2, charged, before row 8's limits: the class split lets
    // nothing through.
    let mut v = joined();
    let pr = typed::get::<Principal, _>(&v.s, &keys::principal(&X)).unwrap();
    typed::put(&mut v.s, &keys::principal(&X), &Principal { handle: "taken".into(), ..pr }).unwrap();
    set_balance(&mut v, 100 * ONE);
    let held = |v: &World| {
        let k = keys::balance(HolderKind::Address, &address_word(&v.w), &v.rules.currency_asset);
        typed::get::<Balance, _>(&v.s, &k).unwrap().amount
    };
    let before = held(&v);
    let stale = v.go_charged(&send(claim("civilian", ""), &p()).for_principal(X), t);
    assert!(matches!(stale, Out::Ran(codes::STALE_VERSION, d, _) if d == 2 << 16), "{stale:?}");
    assert!(held(&v) < before, "charged");
    assert_eq!(typed::get::<Principal, _>(&v.s, &keys::principal(&X)).unwrap().handle, "taken");
    // Locked, the phone's first claim is refused 0x0216.
    let mut l = joined();
    assert!(!l.ok(&send(lock(LOCK), &b()), t));
    assert_eq!(l.refused(&send(claim("civilian", ""), &p()).for_principal(X), t + 1), Reject::new(WALLET_LOCKED));
}

#[test]
fn the_three_transaction_sign_up() {
    // The first policy, IDENTITY_CREATE and HANDLE_CLAIM on lane 1, signed
    // together at sign-up: the identity transactions are POLICY class and
    // carry the recovery code as a co-signer.
    let mut w = World::new(p().address());
    let t = T0 + 10;
    let create = Op::IdentityCreate(chain_tx::ops::IdentityCreate {
        legacy_id: [0; 16],
        handle: String::new(),
        profile_doc_cid: vec![],
    });
    let first = send(Op::PolicySet2(default_policy(&p(), 100 * ONE)), &p()).new_signer(&b()).new_signer(&r());
    // Dropped by a relay, the policy leaves the co-signed identity
    // transaction refused, 0x010F naming the co-signer.
    let mut dropped = World::new(p().address());
    assert_eq!(
        dropped.refused(&send(create.clone(), &p()).co(&b()).lane(1), t),
        Reject::signatures(codes::SIGNATURE_LIST, 2)
    );
    assert!(!w.ok(&first.lane(1), t));
    assert!(!w.ok(&send(create, &p()).co(&b()).lane(1), t));
    let x = chain_exec::policy::bound_to(&w.s, &w.w).unwrap().expect("W bound to its new identity");
    // The handle: a first claim is EVERYDAY, so the
    // phone alone sends it and step 9 admits it. Under row 8's limits the
    // handler then holds the new identity to the TDH bar (0x2132), which its
    // one new wallet does not reach; without them the name is X's.
    let claim =
        Op::HandleClaim(chain_tx::ops::HandleClaim { handle: "civilian".into(), expected_current: String::new() });
    let out = w.go(&send(claim, &p()).for_principal(x).lane(1), t);
    if w.rules.handle_limits() {
        assert!(matches!(out, Out::Ran(codes::HANDLE_TDH_LOW, _, _)), "{out:?}");
    } else {
        assert!(matches!(out, Out::Ran(0, 0, _)), "{out:?}");
    }
}

#[test]
fn a_lock_by_more_than_one_signer_meets_money_by_the_minimal_set() {
    // A LOCK whose signers do not meet MONEY by the
    // minimal-set rule has exactly one signer, else 0x0212; UNLOCK by the
    // minimal-set rule on MONEY.
    let mut w = signed_up();
    let t = T0 + 10;
    // B and R together: neither one member nor MONEY.
    assert_eq!(w.refused(&send(lock(LOCK), &b()).co(&r()), t), threshold());
    // P, B and R meet MONEY with R not needed.
    assert_eq!(w.refused(&send(lock(LOCK), &p()).co(&b()).co(&r()), t), threshold());
    assert_eq!(w.rec().locks.lock, None);
    assert!(!w.ok(&send(lock(LOCK), &p()).co(&b()), t));
    assert!(w.rec().locks.lock.unwrap().confirmed);
    assert_eq!(w.refused(&send(lock(UNLOCK), &p()).co(&b()).co(&r()), t), threshold());
    assert!(!w.ok(&send(lock(UNLOCK), &p()).co(&b()), t));
    assert_eq!(w.rec().locks.lock, None);
}

/// The wallet rules with PENDING_CLAIM open, as a later row opens it: the
/// first chain's row 6 keeps it closed, and no row through 9 opens it.
fn rules_with_claims() -> Rules {
    let mut r = rules();
    let mut d = Definition::of(&r);
    d.ops.push((codes_op::PENDING_CLAIM, 1));
    d.pending_credits = true;
    for list in [&mut d.principal_zero_ops, &mut d.wallet_only_ops] {
        if !list.contains(&codes_op::PENDING_CLAIM) {
            list.push(codes_op::PENDING_CLAIM);
        }
    }
    r.define(&d);
    r
}

#[test]
fn a_locked_wallet_still_claims_held_credits() {
    // PENDING_CLAIM is EVERYDAY class but only brings
    // money in, so the lock does not stop it (under a row that opens it).
    let mut w = signed_up();
    w.rules = rules_with_claims();
    let t = T0 + 10;
    let id = [0x5c; 32];
    let held = typed::Pending { recipient: w.w, sender: [0x5e; 32], expires_ms: u64::MAX };
    typed::put(&mut w.s, &keys::pending(&id), &held).unwrap();
    let counts = [(typed::PendingCount::SENDER, [0x5e; 32]), (typed::PendingCount::RECIPIENT, address_word(&w.w))];
    for (side, party) in counts {
        let k = keys::pending_count(side, &party);
        typed::put(&mut w.s, &k, &typed::PendingCount { open: 1, next_seq: 1 }).unwrap();
    }
    let currency = w.rules.currency_asset;
    money::credit(&mut w.s, HolderKind::Pending, &id, &currency, 5 * ONE).unwrap();
    assert!(!w.ok(&send(lock(LOCK), &b()), t));
    assert_eq!(w.refused(&send(pay(ONE), &p()), t), Reject::new(WALLET_LOCKED));
    let before = w.balance(&w.w);
    let claim = Op::PendingClaim(PendingClaim { pending_ids: vec![id] });
    w.ok(&send(claim, &p()), t);
    assert_eq!(w.balance(&w.w), before + 5 * ONE);
    assert!(!records::exists(&w.s, &keys::pending(&id)).unwrap());
    // Still locked: the phone's payment is still refused.
    assert_eq!(w.refused(&send(pay(ONE), &p()), t), Reject::new(WALLET_LOCKED));
}

/// PENDING_CLAIM at principal zero takes co-signers where W has rules, as
/// any of W's operations does (1.29's wallet signer; no rule of the
/// claim's refuses them): the phone (keyType 6) and the recovery code
/// (keyType 5) claim a held credit together, and it lands at W, keyId's
/// wallet. A co-signer that is no member is still 0x0205 naming it.
#[test]
fn a_co_signed_claim_at_principal_zero() {
    let mut w = signed_up();
    w.rules = rules_with_claims();
    let t = T0 + 10;
    let id = [0x5d; 32];
    let held = typed::Pending { recipient: w.w, sender: [0x5e; 32], expires_ms: u64::MAX };
    typed::put(&mut w.s, &keys::pending(&id), &held).unwrap();
    let counts = [(typed::PendingCount::SENDER, [0x5e; 32]), (typed::PendingCount::RECIPIENT, address_word(&w.w))];
    for (side, party) in counts {
        let k = keys::pending_count(side, &party);
        typed::put(&mut w.s, &k, &typed::PendingCount { open: 1, next_seq: 1 }).unwrap();
    }
    let currency = w.rules.currency_asset;
    money::credit(&mut w.s, HolderKind::Pending, &id, &currency, 5 * ONE).unwrap();
    let claim = || send(Op::PendingClaim(PendingClaim { pending_ids: vec![id] }), &p());
    assert_eq!(w.refused(&claim().co(&q()), t), Reject::signatures(codes::KEY_NOT_BOUND, 2), "no member");
    let before = w.balance(&w.w);
    w.ok(&claim().co(&b()), t);
    assert_eq!(w.balance(&w.w), before + 5 * ONE);
    assert!(!records::exists(&w.s, &keys::pending(&id)).unwrap());
}

/// Sixteen Ethereum keys, each with a Receivable so none needs a
/// NEW_SIGNER entry.
fn sixteen_keys(w: &mut World, name: &str) -> Vec<Key> {
    let ks: Vec<Key> =
        (0..16).map(|i| Key::Eth(Wallet::from_seed(format!("wallet rules: {name} {i}").as_bytes()))).collect();
    for k in &ks {
        records::write(&mut w.s, &keys::receivable(&k.address()), vec![]).unwrap();
    }
    ks
}

/// Sixteen members: MONEY and POLICY ALL [0, 1], RECOVERY ANY [0, 1], so
/// 0 and 1 together start a recovery on the fast path.
fn sixteen_members(ks: &[Key]) -> WalletPolicy {
    WalletPolicy::from_rules(
        ks.iter().map(|k| member(k, MEMBER_WALLET)).collect(),
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), all(&[0, 1])]),
            (class::RECOVERY, vec![m(0), m(1), any(&[0, 1])]),
        ],
        0,
        7,
    )
}

/// Each of `ks` locks in turn from `t`, each taking over the lock before.
/// The record stays within its bound at every write.
fn take_over_in_turn(w: &mut World, ks: &[Key], t: u64) {
    for (i, k) in ks.iter().enumerate() {
        assert!(!w.ok(&send(lock(LOCK), k), t + i as u64));
        assert!(wallet::record_bytes(&w.s, &w.w).unwrap().unwrap() <= 4_020);
    }
}

/// `ks[0]` and `ks[1]` (MONEY) unlock at `t`: all sixteen of `ks` are then
/// on `lockCooldown`, and no one else.
fn unlock_all_cooling(w: &mut World, ks: &[Key], t: u64) {
    assert!(!w.ok(&send(lock(UNLOCK), &ks[0]).co(&ks[1]), t));
    assert!(wallet::record_bytes(&w.s, &w.w).unwrap().unwrap() <= 4_020);
    let rec = w.rec();
    assert_eq!(rec.locks.lock, None);
    let mut on: Vec<[u8; 20]> = rec.locks.cooldown.iter().map(|(m, _)| *m).collect();
    let mut want: Vec<[u8; 20]> = ks.iter().map(Key::address).collect();
    on.sort_unstable();
    want.sort_unstable();
    assert_eq!(on, want);
}

#[test]
fn the_cooldown_list_keeps_members_only() {
    // Every write drops `lockCooldown` entries whose
    // address the policy in force does not name, so at most 16 remain and
    // the record stays within 4,020 bytes (lockCooldown's CE bound is 16:
    // a 17th entry would not encode at all).
    let mut w = World::new([0; 20]);
    w.max_work = w.rules.max_tx_work;
    let olds = sixteen_keys(&mut w, "an old member");
    let news = sixteen_keys(&mut w, "a new member");
    w.w = olds[0].address();
    let k = keys::balance(HolderKind::Address, &address_word(&w.w), &w.rules.currency_asset);
    typed::put(&mut w.s, &k, &chain_exec::typed::Balance { amount: 1_000 * ONE }).unwrap();
    let t = T0 + 10;
    assert!(!w.ok(&send(Op::PolicySet2(sixteen_members(&olds)), &olds[0]), t));
    // Old member 0 locks, the other fifteen take it over in turn, and 0 and
    // 1 unlock: sixteen on the cooldown list.
    take_over_in_turn(&mut w, &olds, t + 1);
    unlock_all_cooling(&mut w, &olds, t + 20);
    // 0 and 1 start a recovery on the fast path, installing sixteen new
    // members after policyDelayMs (2 days).
    let start = t + 100;
    assert!(!w.ok(&send(recovery(sixteen_members(&news), &[0, 1]), &olds[0]).co(&olds[1]), start));
    assert!(wallet::record_bytes(&w.s, &w.w).unwrap().unwrap() <= 4_020);
    assert_eq!(w.rec().locks.cooldown.len(), 16);
    // In force: the first new member's lock is the record's next write,
    // which drops every old member's entry.
    let due = start + 2 * DAY;
    assert!(!w.ok(&send(lock(LOCK), &news[0]), due));
    let rec = w.rec();
    assert_eq!(rec.policy, sixteen_members(&news));
    assert_eq!(rec.locks.cooldown, vec![]);
    assert_eq!(rec.locks.lock.unwrap().locker, news[0].address());
    // The other fifteen new members take it over and 0 and 1 unlock:
    // sixteen entries, all theirs (without the cut, 32 would not encode).
    take_over_in_turn(&mut w, &news[1..], due + 1);
    unlock_all_cooling(&mut w, &news, due + 20);
}

/// IDENTITY_JOIN of `joiner` into X, signed by X's wallet `a` (entry 0)
/// and the joiner, at `t`.
fn join_bytes(a: &Key, joiner: &Key, t: u64) -> Vec<u8> {
    let join = Op::IdentityJoin(IdentityJoin { wallet: joiner.address() });
    let header = TxHeader {
        rule_version: 1,
        principal: X,
        key_type: a.key_type(),
        key_id: address_word(&a.address()),
        not_before: t - 1_000,
        expires_at: t + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 3_000_000,
        ..TxHeader::default()
    };
    let body = join.to_value();
    let mut tx = SignedTx { network_id: NET, header, op_type: join.code(), op_version: 1, body, signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![a.entry(&id, 0), joiner.entry(&id, ROLE_JOINER)];
    tx.encode().unwrap()
}

#[test]
fn a_wallet_joins_first_then_sets_its_first_policy() {
    // A joiner with its own policy is refused 0x2212
    // (`identity_policies_and_wallet_policies_stay_apart`), and joining is
    // no POLICY-class act of the joiner: the order that works is join
    // first, then the wallet's first policy.
    let z = Key::Pass(Passkey::new(b"wallet rules: a joining phone", "6529.io"));
    let mut v = World::new(z.address());
    let a = Key::Eth(Wallet::from_seed(b"wallet rules: an identity's wallet"));
    let pr = Principal { kind: 1, status: 1, anchor: a.address(), ..Principal::default() };
    typed::put(&mut v.s, &keys::principal(&X), &pr).unwrap();
    membership::bind(&mut v.s, &X, &a.address(), membership::VIA_JOINED, 0, 1, v.rules.ptdh()).unwrap();
    records::write(&mut v.s, &keys::receivable(&a.address()), vec![]).unwrap();
    let t = T0 + 10;
    let bytes = join_bytes(&a, &z, t);
    let block = Block { height: 9, time_ms: t };
    let (adm, signers) = tx::admit_signed_at(&v.s, &bytes, &v.rules, &block, &Native).unwrap();
    let params = Params::new(v.rules.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match tx::execute_signed(&v.s, &env, &adm, &signers.cosigners).unwrap() {
        TxOutcome::Executed(e) => {
            assert_eq!((e.code, e.detail), (0, 0));
            v.s.apply(&e.diff).unwrap();
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(chain_exec::policy::bound_to(&v.s, &z.address()).unwrap(), Some(X));
    let first = send(Op::PolicySet2(default_policy(&z, ONE)), &z).new_signer(&b()).new_signer(&r());
    assert!(!v.ok(&first, t + 1));
    assert_eq!(v.rec().policy, default_policy(&z, ONE));
}

#[test]
fn a_lowered_limit_waits_a_day_at_most() {
    // The spec writer's fix of 30 Nov: usedNow is 0 once a day has passed
    // since the bucket's last payment. 100 used, the limit lowered to 10:
    // 5 is refused at +12 h and passes at +24 h.
    let mut w = signed_up();
    let t = T0 + 10;
    assert!(w.ok(&send(pay(100 * ONE), &p()), t));
    let lower = send(Op::PolicySet2(default_policy(&p(), 10 * ONE)), &p()).co(&b());
    assert!(!w.ok(&lower, t + 1));
    assert_eq!(w.rec().policy.daily_limit, 10 * ONE, "a lower limit strengthens: at once");
    assert_eq!(w.refused(&send(pay(5 * ONE), &p()), t + DAY / 2), Reject::field(OVER_DAILY_LIMIT, 2, 0));
    assert!(w.ok(&send(pay(5 * ONE), &p()), t + DAY));
    assert_eq!(wallet::bucket(&w.s, &w.w).unwrap(), wr::Bucket { used: 5 * ONE, at_ms: t + DAY });
}

#[test]
fn an_identity_policy_takes_no_new_signer_entry() {
    // At opVersion 1, an identity's POLICY_SET (1.9's,
    // new members proven before) carries no NEW_SIGNER entry: 0x010F at step
    // 5, naming the entry, before any state is read.
    let mut w = World::new(e().address());
    let one = Policy::from_rules(
        vec![PolicyMember { kind: 1, id: address_word(&e().address()) }],
        vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)])],
    );
    let set = send(Op::PolicySet(one), &e()).for_principal(X).new_signer(&q());
    assert_eq!(w.refused(&set, T0 + 10), Reject::signatures(codes::SIGNATURE_LIST, 2));
}

/// Steps 1 to 10 of signed bytes at `t` on `s` under `rules`: the outcome
/// executed, its writes not applied.
fn exec_bytes(s: &State, rules: &Rules, bytes: &[u8], t: u64) -> chain_exec::tx::Executed {
    let block = Block { height: 9, time_ms: t };
    let (adm, signers) = tx::admit_signed_at(s, bytes, rules, &block, &Native).unwrap();
    let params = Params::new(rules.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match tx::execute_signed(s, &env, &adm, &signers.cosigners).unwrap() {
        TxOutcome::Executed(e) => e,
        other => panic!("{other:?}"),
    }
}

/// The shared accounts row with the passkeys row's key types, and no
/// wallet rules: the rule set before them.
fn without_wallet_rules() -> Rules {
    let mut r = Rules::multisig_preview(NET);
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    r.define(&d);
    r
}

/// X, an identity of `a` alone, with no policy, on a world of `w`.
fn identity_of(w: &mut World, a: &Key) {
    let pr = Principal { kind: 1, status: 1, anchor: a.address(), ..Principal::default() };
    typed::put(&mut w.s, &keys::principal(&X), &pr).unwrap();
    membership::bind(&mut w.s, &X, &a.address(), membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
    records::write(&mut w.s, &keys::receivable(&a.address()), vec![]).unwrap();
}

#[test]
fn the_wallet_checks_charge_each_read_at_the_read_price() {
    // Every AccountPolicy, AddressBinding and BoundAt
    // read the wallet rules' identity checks make is charged at the rule
    // set's read price, before it is made. Each difference below is the
    // same transaction's opWork with and without the wallet rules, or with
    // and without one more record to read.
    let read = rules().prices().read();
    let a = Key::Eth(Wallet::from_seed(b"wallet rules: an identity's wallet"));
    let z = Key::Pass(Passkey::new(b"wallet rules: a joining phone", "6529.io"));
    let t = T0 + 10;
    // IDENTITY_JOIN: the joiner's AccountPolicy, one read.
    let join = |r: Rules| {
        let mut v = World::new(z.address());
        v.rules = r;
        identity_of(&mut v, &a);
        let e = exec_bytes(&v.s, &v.rules, &join_bytes(&a, &z, t), t);
        assert_eq!((e.code, e.detail), (0, 0));
        e.op_work
    };
    assert_eq!(join(rules()) - join(without_wallet_rules()), read, "check_joiner: one read");
    // An identity's first POLICY_SET over its one wallet A: A's
    // AccountPolicy as a member (check_identity_members), then A's BoundAt
    // entry and AccountPolicy as a bound wallet (check_first_identity_policy):
    // three reads.
    let first = |r: Rules| {
        let mut v = World::new(a.address());
        v.rules = r;
        identity_of(&mut v, &a);
        let one = Policy::from_rules(
            vec![PolicyMember { kind: 1, id: address_word(&a.address()) }],
            vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)])],
        );
        let e = exec_bytes(&v.s, &v.rules, &v.bytes(&send(Op::PolicySet(one), &a).for_principal(X), t), t);
        assert_eq!((e.code, e.detail), (0, 0));
        e.op_work
    };
    assert_eq!(first(rules()) - first(without_wallet_rules()), 3 * read, "one member, one bound wallet");
    // A wallet's first POLICY_SET: its AddressBinding, and when it is
    // bound, its identity's AccountPolicy too: one read more.
    let wallet_first = |bound: bool| {
        let mut v = World::new(z.address());
        if bound {
            identity_of(&mut v, &a);
            membership::bind(&mut v.s, &X, &z.address(), membership::VIA_JOINED, 0, 1, v.rules.ptdh()).unwrap();
        }
        let set = send(Op::PolicySet2(default_policy(&z, ONE)), &z).new_signer(&b()).new_signer(&r());
        let e = exec_bytes(&v.s, &v.rules, &v.bytes(&set, t), t);
        assert_eq!((e.code, e.detail), (0, 0));
        e.op_work
    };
    assert_eq!(wallet_first(true) - wallet_first(false), read, "the identity's AccountPolicy");
}

#[test]
fn the_payer_decides_whose_allowance_and_reserve_apply() {
    // The pool judges a transaction as a block does,
    // `admit_signed_at` then `execute_charged` (chain-block's frame and
    // judge), the two calls `go_charged` makes. W, bound to X, with W's
    // day's allowance spent and W holding less than everydayReserve after a
    // charge: P alone, for X.
    use chain_exec::typed::FeeSpend;
    let mut w = joined();
    let t = T0 + DAY;
    let day = u32::try_from(t / DAY).unwrap();
    let account = address_word(&w.w);
    typed::put(&mut w.s, &keys::fee_spend(&account), &FeeSpend { day, spent: 10 * ONE }).unwrap();
    // W pays (X's leftover is nothing): W's allowance refuses it.
    let refused = w.go_charged(&send(profile_op(0, 1), &p()).for_principal(X), t);
    assert_eq!(refused, Out::Refused(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
    // With W's allowance unspent but W short of the reserve: 0x0217.
    typed::put(&mut w.s, &keys::fee_spend(&account), &FeeSpend { day, spent: 0 }).unwrap();
    set_balance(&mut w, 55 * ONE / 10);
    let refused = w.go_charged(&send(profile_op(0, 1), &p()).for_principal(X), t);
    assert_eq!(refused, Out::Refused(Reject::header(OVER_DAILY_LIMIT, 13)));
    // X's leftover covers the reservation: X pays, by the identity's rule
    // (no policy, nothing counted). W's allowance and reserve are not asked.
    typed::put(&mut w.s, &keys::fee_spend(&account), &FeeSpend { day, spent: 10 * ONE }).unwrap();
    let currency = w.rules.currency_asset;
    money::credit(&mut w.s, HolderKind::Principal, &X, &currency, 50 * ONE).unwrap();
    let w_before = w.balance(&w.w);
    let x_before = money::balance(&w.s, HolderKind::Principal, &X, &currency).unwrap();
    assert_eq!(w.go_charged(&send(profile_op(0, 1), &p()).for_principal(X), t), Out::Ran(0, 0, false));
    assert_eq!(w.balance(&w.w), w_before, "W paid nothing");
    assert!(money::balance(&w.s, HolderKind::Principal, &X, &currency).unwrap() < x_before, "X paid");
    let spent = typed::get::<FeeSpend, _>(&w.s, &keys::fee_spend(&account)).unwrap();
    assert_eq!(spent.spent, 10 * ONE, "W's FeeSpend untouched");
}

impl World {
    /// Signed bytes of `op` for W at `t`, its entries exactly as listed:
    /// (role, key), entry 0 first.
    fn bytes_in_order(&self, op: &Op, entries: &[(u8, Key)], t: u64) -> Vec<u8> {
        let header = TxHeader {
            rule_version: 1,
            key_type: entries[0].1.key_type(),
            key_id: address_word(&self.w),
            nonce: self.nonces.get(&(ZERO32, 0)).copied().unwrap_or(0),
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
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures = entries.iter().map(|(role, k)| k.entry(&id, *role)).collect();
        tx.encode().unwrap()
    }

    /// Steps 1 to 10 of signed bytes at `t`, applied when executed.
    fn go_bytes(&mut self, bytes: &[u8], t: u64) -> Out {
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = match tx::admit_signed_at(&self.s, bytes, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => return Out::Refused(r),
            Err(Fail::Stop(e)) => panic!("{e}"),
        };
        let params = Params::new(self.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        match tx::execute_signed(&self.s, &env, &a, &signers.cosigners).unwrap() {
            TxOutcome::Executed(e) => {
                self.s.apply(&e.diff).unwrap();
                *self.nonces.entry((ZERO32, 0)).or_insert(0) += 1;
                Out::Ran(e.code, e.detail, signers.fee_allowance)
            }
            TxOutcome::Inadmissible(r) => Out::Refused(r),
        }
    }
}

#[test]
fn the_spec_new_signer_vectors() {
    // vectors-passkeys.json's `newSigners` (the spec reference's
    // `new_signer_check`), each at its step: the two-signer policy in force
    // (P, B) and a new one adding R, a helper, and X. Here X is a key whose
    // address sorts before R's, as the spec's X does.
    let path = format!("{}/../chain-tx/vectors/spec/vectors-passkeys.json", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let r_key = Key::Eth(Wallet::from_seed(b"wallet rules: a new helper R"));
    let x_key = (0u32..)
        .map(|i| Key::Eth(Wallet::from_seed(format!("wallet rules: a new member X {i}").as_bytes())))
        .find(|k| k.address() < r_key.address())
        .unwrap();
    let key = |n: &str| match n {
        "P" => p(),
        "B" => b(),
        "R" => r_key.clone(),
        "X" => x_key.clone(),
        o => panic!("{o}"),
    };
    let body = |full: bool| {
        let rules = vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), all(&[0, 1])]),
            (class::RECOVERY, if full { vec![m(1), m(2), m(3), any(&[0, 1, 2])] } else { vec![m(1)] }),
            (class::EVERYDAY, vec![m(0)]),
        ];
        let mut members = vec![member(&p(), MEMBER_WALLET), member(&b(), MEMBER_WALLET)];
        if full {
            members.push(member(&r_key, MEMBER_HELPER));
            members.push(member(&x_key, MEMBER_WALLET));
        }
        WalletPolicy::from_rules(members, rules, 100 * ONE, 7)
    };
    // At opVersion 1, POLICY_SET and RECOVERY_START carry 1.9's policy:
    // here P and B, either one.
    let v1 = || {
        let members = [p(), b()].iter().map(|k| PolicyMember { kind: 1, id: address_word(&k.address()) }).collect();
        Policy::from_rules(members, vec![(class::MONEY, vec![m(0), m(1)]), (class::POLICY, vec![m(0), m(1)])])
    };
    let cases = v["newSigners"].as_array().unwrap();
    assert_eq!(cases.len(), 13);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let (mut w, _) = two_signer_world();
        for n in c["receivable"].as_array().unwrap() {
            let a = key(n.as_str().unwrap()).address();
            records::write(&mut w.s, &keys::receivable(&a), vec![]).unwrap();
        }
        let entries: Vec<(u8, Key)> = c["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e[0].as_u64().unwrap() as u8, key(e[1].as_str().unwrap())))
            .collect();
        let op = match (c["opType"].as_str().unwrap(), c["opVersion"].as_u64().unwrap()) {
            ("0x0105", 2) => Op::PolicySet2(body(!id.contains("not in the body's policy"))),
            ("0x0105", 1) => Op::PolicySet(v1()),
            ("0x0106", 1) => Op::RecoveryStart(v1()),
            ("0x0901", 1) => pay(ONE),
            o => panic!("{id}: {o:?}"),
        };
        assert_eq!(u64::from(op.version()), c["opVersion"].as_u64().unwrap(), "{id}");
        let t = T0 + 10;
        let got = w.go_bytes(&w.bytes_in_order(&op, &entries, t), t);
        let hex4 = |s: &str| u32::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
        match &c["expect"] {
            serde_json::Value::String(s) if s == "admitted" => {
                assert!(matches!(got, Out::Ran(0, 0, _)), "{id}: {got:?}")
            }
            e => {
                let code = hex4(e["code"].as_str().unwrap()) as u16;
                let detail = hex4(e["detail"].as_str().unwrap());
                match e["step"].as_str() {
                    Some("handler") => {
                        assert!(matches!(got, Out::Ran(c, d, _) if c == code && d == detail), "{id}: {got:?}")
                    }
                    _ => assert_eq!(got, Out::Refused(Reject { code, detail }), "{id}: step {}", e["step"]),
                }
            }
        }
    }
}

#[test]
fn a_money_lock_over_a_confirmed_one_and_a_solo_stop_after_the_lapse() {
    // P and B lock: confirmed. P and B again: nothing
    // would change, LOCK_REFUSED.
    let mut w = signed_up();
    let t = T0 + 10;
    assert!(!w.ok(&send(lock(LOCK), &p()).co(&b()), t));
    assert!(w.rec().locks.lock.unwrap().confirmed);
    assert_eq!(w.refused(&send(lock(LOCK), &p()).co(&b()), t + 1), Reject::field(LOCK_REFUSED, 1, 0));
    // Two signers, soloStop P: B locks alone and, a day later, starts a
    // recovery (7 days) before the lock's lapse, which holds it; after the
    // lapse P stops it alone. The lock ends at once and B waits 7 days from
    // then.
    let (mut v, to_q) = two_signer_world();
    assert!(!v.ok(&send(lock(LOCK), &b()), t));
    assert!(!v.ok(&send(recovery(to_q, &[1]), &b()).new_signer(&q()), t + DAY));
    let after = t + 7 * DAY + 5;
    assert_eq!(v.refused(&send(pay(ONE), &p()), after), Reject::new(WALLET_LOCKED), "held past its lapse");
    assert!(!v.ok(&send(cancel(CANCEL_RECOVERY), &p()), after));
    let rec = v.rec();
    assert_eq!((rec.locks.lock, rec.pending.is_none()), (None, true));
    assert_eq!(rec.locks.cooldown, vec![(b().address(), after + 7 * DAY)]);
    assert_eq!(rec.last_solo_stop_ms, after);
    assert!(v.ok(&send(pay(ONE), &p()), after));
}

#[test]
fn the_reserve_is_the_rule_sets_everyday_reserve() {
    // Step 9 reads everydayReserve (0x0690) from the
    // rule set, for an EVERYDAY payment and for a counted charge.
    let mut w = signed_up();
    let t = T0 + 10;
    assert!(w.ok(&send(pay(ONE), &p()), t));
    // W holds 999 less the fee and maxFee is 10: a reserve of 990 leaves
    // nothing for P alone to pay.
    w.rules.everyday_reserve = 990 * ONE;
    assert_eq!(w.refused(&send(pay(ONE), &p()), t + 1), Reject::field(OVER_DAILY_LIMIT, 2, 0));
    // A counted charge: 7 is enough under the entry's 1 (above), not under 7.
    let mut j = joined();
    set_balance(&mut j, 7 * ONE);
    j.rules.everyday_reserve = 7 * ONE;
    let refused = j.go_charged(&send(profile_op(0, 1), &p()).for_principal(X), T0 + DAY);
    assert_eq!(refused, Out::Refused(Reject::header(OVER_DAILY_LIMIT, 13)));
}

// ---- Fee sponsors and the wallet rules (P61 1.34) ----------------------

/// The fee sponsors' row over the wallet rules: both modes open, with the
/// row's entry values.
fn sponsored_rules() -> Rules {
    chain_tx::sponsor::opened(rules(), true)
}

/// The sponsor, an Ethereum wallet with no policy.
fn sponsor_key() -> Wallet {
    Wallet::from_seed(b"wallet rules: a fee sponsor")
}

/// Section 6's block fees at the floors, as `go_charged` runs them.
fn block_fees(fee_rules: &chain_exec::fees::FeeRules) -> chain_exec::fees::BlockFees<'_> {
    chain_exec::fees::BlockFees {
        fee_rules,
        base_fees: vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)],
        ru_so_far: 0,
        proposer: ([0xb0; 32], [0xb1; 32]),
    }
}

/// The signed-up wallet under the sponsors' row, W holding `holds`.
fn sponsored_world(holds: u128) -> World {
    sponsored_from(signed_up(), holds)
}

/// `w` under the sponsors' row, W holding `holds` and the sponsor funded.
fn sponsored_from(mut w: World, holds: u128) -> World {
    w.rules = sponsored_rules();
    let cur = w.rules.currency_asset;
    let have = w.balance(&w.w);
    money::debit(&mut w.s, HolderKind::Address, &address_word(&w.w), &cur, have).unwrap();
    money::credit(&mut w.s, HolderKind::Address, &address_word(&w.w), &cur, holds).unwrap();
    money::credit(&mut w.s, HolderKind::Address, &address_word(&sponsor_key().address()), &cur, 100 * ONE).unwrap();
    w
}

/// Wallet `w` with no policy, holding 1,000, under the sponsors' row with
/// the sponsor funded.
fn sponsored_at(w: [u8; 20]) -> World {
    let mut v = World::new(w);
    v.rules = sponsored_rules();
    let cur = v.rules.currency_asset;
    money::credit(&mut v.s, HolderKind::Address, &address_word(&sponsor_key().address()), &cur, 100 * ONE).unwrap();
    v
}

/// An ADDRESS beneficiary: the wallet at `a`.
fn address_member(a: &[u8; 20]) -> chain_tx::wave_ops::Member {
    chain_tx::wave_ops::Member { kind: chain_tx::sponsor::member::ADDRESS, value: address_word(a) }
}

impl World {
    /// An allowance the sponsor sets for W's transfers, `total` in it,
    /// paying failures when `covers`. Returns its id.
    fn allowance(&mut self, total: u128, covers: bool) -> B32 {
        self.allowance_for(address_member(&self.w), total, covers)
    }

    /// `allowance` for beneficiary `who`, an address or an identity, for
    /// transfers, POLICY_SET and PROFILE_REPLACE.
    fn allowance_for(&mut self, who: chain_tx::wave_ops::Member, total: u128, covers: bool) -> B32 {
        self.allowance_list(vec![who], total, covers)
    }

    /// `allowance_for` with the beneficiaries `who`, in their order (sorted,
    /// as step 1 asks). The id returned is the last allowance row's, so a
    /// world sets one.
    fn allowance_list(&mut self, who: Vec<chain_tx::wave_ops::Member>, total: u128, covers: bool) -> B32 {
        use chain_tx::sponsor::{flags, FeeSponsorSet};
        self.set_allowance(FeeSponsorSet {
            beneficiaries: who,
            ops: {
                let mut o = vec![codes_op::BALANCE_TRANSFER, codes_op::POLICY_SET, codes_op::PROFILE_REPLACE];
                o.sort_unstable();
                o
            },
            per_action_cap: total,
            per_beneficiary_cap: 0,
            total_cap: total,
            per_beneficiary_day_cap: 0,
            per_beneficiary_day_fail_cap: if covers { total } else { 0 },
            flags: if covers { flags::COVERS_FAILURES } else { 0 },
            expires_at: T0 + 30 * DAY,
        })
    }

    /// The sponsor's FEE_SPONSOR_SET of `body`, run: the id of the last
    /// allowance row.
    fn set_allowance(&mut self, body: chain_tx::sponsor::FeeSponsorSet) -> B32 {
        use chain_state::state::StateScan;
        let op = Op::FeeSponsorSet(Box::new(body));
        let s = sponsor_key();
        let t = T0 + 5;
        let header = TxHeader {
            rule_version: 1,
            key_type: 1,
            key_id: s.key_id(),
            nonce: chain_exec::nonce::expected(&self.s, &ZERO32, &s.key_id(), 0).unwrap(),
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
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures = vec![s.entry(&id)];
        let bytes = tx.encode().unwrap();
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = tx::admit_signed_at(&self.s, &bytes, &self.rules, &block, &Native).unwrap();
        let fee_rules = chain_exec::fees::FeeRules::v1();
        let fees = block_fees(&fee_rules);
        let step = chain_exec::fees::FeeStep::new(&fees, signers.fee_allowance, &self.rules);
        let params = Params::new(self.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        match tx::execute_charged(&self.s, &env, &a, &signers.cosigners, &step).unwrap() {
            TxOutcome::Executed(e) => {
                assert_eq!(e.code, 0, "the allowance is set");
                self.s.apply(&e.diff).unwrap();
            }
            other => panic!("{other:?}"),
        }
        let rows = self.s.range(&keys::family::SPONSOR_ALLOWANCE.to_be_bytes(), None, usize::MAX).unwrap();
        rows.last().map(|(k, _)| k[2..34].try_into().unwrap()).expect("an allowance")
    }

    /// What an API draft's step 9 says of the transaction
    /// (`fees::sponsor::draft_checks`, over the key addresses it names),
    /// in the outcome's terms: admitted, or refused with its code.
    fn drafted(&self, x: &Send, t: u64) -> Result<(), Reject> {
        let bytes = self.bytes(x, t);
        let a = chain_tx::envelope::admit(&bytes, &self.rules).unwrap();
        let fee_rules = chain_exec::fees::FeeRules::v1();
        let fees = block_fees(&fee_rules);
        let signed: Vec<[u8; 20]> = std::iter::once(x.by.address()).chain(x.cos.iter().map(Key::address)).collect();
        let news: Vec<[u8; 20]> = x.news.iter().map(Key::address).collect();
        match chain_exec::fees::sponsor::draft_checks(&self.s, &a, &fees, &self.rules, self.max_work, &signed, &news, t)
        {
            Ok(_) => Ok(()),
            Err(Fail::Rule(r)) => Err(r),
            Err(Fail::Stop(e)) => panic!("{e}"),
        }
    }

    /// `go_charged`, and the draft agreeing with it.
    fn go_drafted(&mut self, x: &Send, t: u64) -> Out {
        let draft = self.drafted(x, t);
        let out = self.go_charged(x, t);
        match (&out, draft) {
            (Out::Ran(..), Ok(())) => {}
            (Out::Refused(r), Err(d)) => assert_eq!(*r, d, "the draft refuses as the block does"),
            (o, d) => panic!("the draft and the block disagree: {o:?} against {d:?}"),
        }
        out
    }

    fn held(&self, id: &B32) -> u128 {
        money::balance(&self.s, HolderKind::Escrow, id, &self.rules.currency_asset).unwrap()
    }

    fn fee_spent(&self) -> u128 {
        chain_exec::fees::spent_today(&self.s, &address_word(&self.w), T0 + 10).unwrap()
    }
}

/// A policy wallet's EVERYDAY payment in fee mode
/// 1, whose small allowance pays even its failure, is the allowance's to
/// pay: step 9 holds no reserve of W's to it and counts nothing in W's
/// daily fee allowance, and W's own money moves by the amount alone.
#[test]
fn a_sponsor_paid_fee_is_checked_against_the_sponsor_alone() {
    let mut w = sponsored_world(500 * ONE);
    // Less than the fee's worst (about 4.9 at maxWork 3,000,000) plus
    // everydayReserve, more than its reservation.
    let id = w.allowance(54 * ONE / 10, true);
    let t = T0 + 10;
    let before = w.held(&id);
    match w.go_drafted(&send(pay(40 * ONE), &p()).sponsored(id), t) {
        Out::Ran(0, 0, counts) => assert!(counts, "W's judgement counts an EVERYDAY payment"),
        other => panic!("{other:?}"),
    }
    assert_eq!(w.balance(&w.w), 460 * ONE, "W pays the amount alone");
    assert!(w.held(&id) < before, "the allowance pays the fee");
    assert_eq!(w.fee_spent(), 0, "nothing counted against W's daily fee allowance");
}

/// The civilian-accounts lead's precisions 2 and 4: a sponsored EVERYDAY
/// payment of exactly what the bucket has left, from a wallet that keeps
/// exactly everydayReserve after it, is admitted when the allowance pays
/// whatever the outcome: no maxFee comes off W's spendable. Without the
/// failures paid W may pay a failure, so maxFee comes off: 0x0217 naming
/// the amount.
#[test]
fn spendable_takes_max_fee_off_only_when_the_wallet_may_pay() {
    let t = T0 + 10;
    let reserve = wr::EVERYDAY_RESERVE;
    let mut w = sponsored_world(100 * ONE + reserve);
    let id = w.allowance(10 * ONE, true);
    assert_eq!(w.go_drafted(&send(pay(100 * ONE), &p()).sponsored(id), t), Out::Ran(0, 0, true));
    assert_eq!((w.balance(&w.w), w.fee_spent()), (reserve, 0));
    assert_eq!(wallet::bucket(&w.s, &w.w).unwrap(), wr::Bucket { used: 100 * ONE, at_ms: t });
    let mut v = sponsored_world(100 * ONE + reserve);
    let id = v.allowance(10 * ONE, false);
    assert_eq!(
        v.go_drafted(&send(pay(100 * ONE), &p()).sponsored(id), t),
        Out::Refused(Reject::field(OVER_DAILY_LIMIT, 2, 0))
    );
    // With maxFee to spare, W is the second payer and is admitted.
    let mut u = sponsored_world(110 * ONE + reserve);
    let id = u.allowance(10 * ONE, false);
    assert_eq!(u.go_drafted(&send(pay(100 * ONE), &p()).sponsored(id), t), Out::Ran(0, 0, true));
}

/// Precision 1: only the money checks move. The phone alone, sponsored,
/// still can't sign a POLICY-class operation (0x0212), and a locked W's
/// sponsored EVERYDAY payment is still 0x0216.
#[test]
fn a_sponsor_moves_no_signer_rule() {
    let t = T0 + 10;
    let mut w = sponsored_world(500 * ONE);
    let id = w.allowance(10 * ONE, true);
    let change = send(Op::PolicySet2(default_policy(&p(), 50 * ONE)), &p()).sponsored(id);
    assert_eq!(w.go_drafted(&change, t), Out::Refused(threshold()));
    assert!(!w.ok(&send(lock(LOCK), &b()), t));
    assert_eq!(w.go_drafted(&send(pay(ONE), &p()).sponsored(id), t), Out::Refused(Reject::new(WALLET_LOCKED)));
}

/// A fee mode 2 sponsor that is a member of W's policy never counts toward
/// its quorum: its entry, index 1, signs SponsorApproval and no rule of
/// W's. Here W's MONEY and POLICY need P and the Ethereum key E, and E
/// sponsors P's transaction. P alone, E's signature as the sponsor's: a
/// POLICY change is 0x0212, and a payment past the bucket stays EVERYDAY,
/// 0x0217, where E as a co-signer makes it MONEY.
#[test]
fn a_mode_2_sponsor_that_is_a_member_never_counts_toward_the_quorum() {
    let t = T0 + 10;
    let mut w = World::new(p().address());
    w.rules = sponsored_rules();
    let two = |limit: u128| {
        WalletPolicy::from_rules(
            vec![member(&p(), MEMBER_WALLET), member(&e(), MEMBER_WALLET)],
            vec![
                (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
                (class::POLICY, vec![m(0), m(1), all(&[0, 1])]),
                (class::RECOVERY, vec![m(1)]),
                (class::EVERYDAY, vec![m(0)]),
                (class::STOP, vec![m(0), m(1), all(&[0, 1])]),
            ],
            limit,
            7,
        )
    };
    assert!(!w.ok(&send(Op::PolicySet2(two(100 * ONE)), &p()).new_signer(&e()), T0));
    let cur = w.rules.currency_asset;
    let Key::Eth(sponsor) = e() else { unreachable!() };
    money::credit(&mut w.s, HolderKind::Address, &address_word(&sponsor.address()), &cur, 100 * ONE).unwrap();
    let change = send(Op::PolicySet2(two(50 * ONE)), &p()).approved_by(&sponsor);
    assert_eq!(w.go_charged(&change, t), Out::Refused(threshold()));
    let past = send(pay(150 * ONE), &p()).approved_by(&sponsor);
    assert_eq!(w.go_charged(&past, t), Out::Refused(Reject::field(OVER_DAILY_LIMIT, 2, 0)));
    // E as a co-signer, the same payment, fee mode 3: MONEY, admitted.
    assert!(!w.ok(&send(pay(150 * ONE), &p()).co(&e()), t));
}

impl World {
    /// `go_charged`'s outcome for the signed bytes `raw`, nothing applied: a
    /// refusal at steps 1 to 8 as `Err`.
    fn charged_raw(&self, raw: &[u8], t: u64) -> Result<TxOutcome, Reject> {
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = match tx::admit_signed_at(&self.s, raw, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => return Err(r),
            Err(Fail::Stop(e)) => panic!("{e}"),
        };
        let fee_rules = chain_exec::fees::FeeRules::v1();
        let fees = block_fees(&fee_rules);
        let step = chain_exec::fees::FeeStep::new(&fees, signers.fee_allowance, &self.rules);
        let params = Params::new(self.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        Ok(tx::execute_charged(&self.s, &env, &a, &signers.cosigners, &step).unwrap())
    }

    /// The least maxWork step 9 admits for `x` at `t` through the fee step,
    /// by bisection over 1 to 3,000,000; below it 0x1009 naming maxWork and
    /// nothing else. Nothing is written.
    fn least_charged(&mut self, x: &Send, t: u64) -> u64 {
        let (mut lo, mut hi) = (1u64, 3_000_000u64);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            self.max_work = mid;
            match self.charged_raw(&self.bytes(x, t), t) {
                Ok(TxOutcome::Executed(_)) => hi = mid,
                Ok(TxOutcome::Inadmissible(r)) => {
                    assert_eq!(r, Reject::header(codes::WORK_EXHAUSTED, 14), "maxWork {mid}");
                    lo = mid + 1;
                }
                Err(r) => panic!("refused before step 9 at maxWork {mid}: {r:?}"),
            }
        }
        self.max_work = 3_000_000;
        lo
    }
}

/// Fee mode 2 takes co-signer entries after the sponsor's (P61 1.34), and
/// the sponsor still pays no more than it signed for. Its approval signs
/// txId and maxFee, and txId hashes the header, maxWork with it, but not
/// the signature list: a co-signer's entry added after the sponsor signed
/// leaves the approval good and adds its sigWork and reads to the least
/// maxWork step 9 admits. Past the maxWork the sponsor signed, the
/// transaction is 0x1009 naming maxWork, inadmissible before any charge
/// and any write. Signed again for the co-signer's work, it runs, and the
/// sponsor pays more than for the payment without the entry, at most its
/// maxFee.
#[test]
fn a_co_signer_added_after_the_sponsor_signed_stays_within_its_max_work() {
    let t = T0 + 10;
    let mut w = sponsored_world(500 * ONE);
    let s = sponsor_key();
    let alone = send(pay(5 * ONE), &p()).approved_by(&s);
    let with_b = alone.clone().co(&b());
    let least = w.least_charged(&alone, t);
    let more = w.least_charged(&with_b, t);
    let entry_work = chain_tx::work::sig_work(b().key_type()).unwrap() + w.rules.prices().cosigner();
    assert_eq!(more - least, entry_work, "B's entry: its sigWork and its reads");
    // The sponsor signs P's payment at the maxWork P alone needs; then B's
    // entry is added after the sponsor's, the approval unchanged.
    w.max_work = least;
    let signed = chain_tx::envelope::admit(&w.bytes(&alone, t), &w.rules).unwrap();
    assert!(matches!(w.charged_raw(&w.bytes(&alone, t), t), Ok(TxOutcome::Executed(_))), "P alone fits");
    let mut tx = signed.tx.clone();
    tx.signatures.push(b().entry(&signed.tx_id, ROLE_COSIGNER));
    assert_eq!(tx.tx_id().unwrap(), signed.tx_id, "txId covers the header, not the signature list");
    let added = tx.encode().unwrap();
    match w.charged_raw(&added, t) {
        Ok(TxOutcome::Inadmissible(r)) => assert_eq!(r, Reject::header(codes::WORK_EXHAUSTED, 14)),
        other => panic!("B's added entry past maxWork: {other:?}"),
    }
    // Nothing moved: the refusal carries no charge and no write, and the
    // sponsor is not yet proven.
    assert_eq!((w.balance(&s.address()), w.balance(&w.w), w.fee_spent()), (100 * ONE, 500 * ONE, 0));
    assert!(!records::exists(&w.s, &keys::receivable(&s.address())).unwrap());
    // Signed again at the maxWork B's entry needs, it runs: W pays the
    // amount, the sponsor the fee, more than P alone's, since B's entry
    // adds its bytes and its work, and at most the maxFee it signed.
    let fee = |w: &World, x: &Send| match w.charged_raw(&w.bytes(x, t), t) {
        Ok(TxOutcome::Executed(e)) => e.fee.expect("a fee step's charge").charge,
        other => panic!("{other:?}"),
    };
    let without_b = fee(&w, &alone);
    w.max_work = more;
    let with_b_fee = fee(&w, &with_b);
    assert!(with_b_fee > without_b, "{with_b_fee} against P alone's {without_b}");
    assert!(matches!(w.go_charged(&with_b, t), Out::Ran(0, 0, _)), "B's entry signed for");
    let paid = 100 * ONE - w.balance(&s.address());
    assert_eq!(paid, with_b_fee, "the sponsor pays the fee");
    assert!(paid <= 10 * ONE, "within the maxFee it signed");
    assert_eq!(w.balance(&w.w), 495 * ONE);
}

/// Only a member's valid signature adds an entry, in fee mode 2 as in mode
/// 3 (P61 1.34). Added to P's signed payment, a co-signer that is no member
/// of W's policy is 0x0205; one listed twice or out of order 0x010F; one
/// with a high s 0x0202, and one whose signature recovers no key 0x0201;
/// and any co-signer under a rule set that takes none 0x010F. Each names
/// the entry by its place in the list, so after the sponsor's entry in
/// mode 2 the first co-signer is entry 3, and entry 2 in mode 3. Each is
/// refused at admission (`charged_raw`'s `Err`), so no later step runs:
/// no fee step and no write. The non-member's case also runs as a block
/// runs it (`go_charged`, which applies whatever runs): refused, no balance
/// moves, the fee allowance counts nothing and the sponsor stays unproven.
#[test]
fn only_a_members_valid_signature_adds_an_entry_in_either_mode() {
    let t = T0 + 10;
    let s = sponsor_key();
    let stranger = Key::Eth(Wallet::from_seed(b"wallet rules: a stranger"));
    let (lo, hi) = if b().address() < r().address() { (b(), r()) } else { (r(), b()) };
    for mode2 in [false, true] {
        let mut w = sponsored_world(500 * ONE);
        let base = match mode2 {
            true => send(pay(5 * ONE), &p()).approved_by(&s),
            false => send(pay(5 * ONE), &p()),
        };
        // P's payment as signed, then the entries a relay adds after it.
        let signed = chain_tx::envelope::admit(&w.bytes(&base, t), &w.rules).unwrap();
        let with = |entries: Vec<SigEntry>| {
            let mut tx = signed.tx.clone();
            tx.signatures.extend(entries);
            tx.encode().unwrap()
        };
        let co = |k: &Key| k.entry(&signed.tx_id, ROLE_COSIGNER);
        let mut high_s = co(&r());
        high_s.sig[32..64].fill(0xff);
        let mut no_key = co(&r());
        no_key.sig[..32].fill(0);
        // The first co-signer's entry, 1-based.
        let first: u32 = if mode2 { 3 } else { 2 };
        let cases = [
            ("no member", with(vec![co(&stranger)]), Reject::signatures(codes::KEY_NOT_BOUND, first)),
            ("twice", with(vec![co(&b()), co(&b())]), Reject::signatures(codes::SIGNATURE_LIST, first + 1)),
            ("descending", with(vec![co(&hi), co(&lo)]), Reject::signatures(codes::SIGNATURE_LIST, first + 1)),
            ("a high s", with(vec![high_s]), Reject::signatures(codes::NONCANONICAL_SIGNATURE, first)),
            ("no key", with(vec![no_key]), Reject::signatures(codes::BAD_SIGNATURE, first)),
        ];
        for (what, raw, want) in cases {
            assert_eq!(w.charged_raw(&raw, t), Err(want), "{what}, fee mode 2: {mode2}");
        }
        // The non-member's case as a block runs it, applying what runs:
        // refused, and nothing moved.
        let no_member = Out::Refused(Reject::signatures(codes::KEY_NOT_BOUND, first));
        assert_eq!(w.go_charged(&base.clone().co(&stranger), t), no_member, "fee mode 2: {mode2}");
        assert_eq!((w.balance(&s.address()), w.balance(&w.w), w.fee_spent()), (100 * ONE, 500 * ONE, 0));
        assert!(!records::exists(&w.s, &keys::receivable(&s.address())).unwrap());
        // A member's valid entry, but under a rule set that takes no
        // co-signer: step 5's 0x010F naming it.
        let one = with(vec![co(&b())]);
        w.rules.max_cosigners = 0;
        assert_eq!(w.charged_raw(&one, t), Err(Reject::signatures(codes::SIGNATURE_LIST, first)), "mode 2: {mode2}");
    }
}

/// Fee mode 1's refusal when no beneficiary is the transaction's: 0x0308
/// naming `sponsorRef`.
fn not_eligible() -> Out {
    Out::Refused(Reject::header(codes::SPONSOR_NOT_ELIGIBLE, chain_exec::fees::sponsor::SPONSOR_REF_FIELD))
}

/// Fee mode 1's ADDRESS beneficiary is entry 0's wallet whatever its key
/// type: a passkey's wallet (keyType 6) and a recovery code's (keyType 5),
/// with no policy, each signing as its own key, take the slot naming their
/// address word, the header's keyId. The allowance pays the fee and the
/// wallet the amount alone; an allowance naming another address is 0x0308.
#[test]
fn a_passkey_wallet_is_an_address_beneficiary() {
    let t = T0 + 10;
    for k in [p(), b()] {
        let mut w = sponsored_at(k.address());
        let id = w.allowance(10 * ONE, true);
        let before = w.held(&id);
        let x = send(pay(40 * ONE), &k).sponsored(id);
        assert_eq!(w.go_drafted(&x, t), Out::Ran(0, 0, false), "keyType {}", k.key_type());
        assert_eq!(w.balance(&w.w), 960 * ONE, "the wallet pays the amount alone");
        assert!(w.held(&id) < before, "the allowance pays the fee");
        assert!(records::exists(&w.s, &keys::sponsor_use(&id, 0)).unwrap(), "the wallet's slot");
        let mut v = sponsored_at(k.address());
        let other = v.allowance_for(address_member(&TO), 10 * ONE, true);
        assert_eq!(v.go_drafted(&send(pay(40 * ONE), &k).sponsored(other), t), not_eligible());
    }
}

/// The same passkey wallet with an authRef never reaches the ADDRESS match:
/// key types 5 and 6 never name a grant, so step 5 refuses the header,
/// 0x010E naming field 5, `authRef`, with the allowance naming W in place;
/// for an identity's wallet as at principal zero. An authRef's 0x0308 is a
/// session key's (sponsor_tx.rs, `an_address_beneficiary_is_never_a_session_key`).
#[test]
fn a_passkey_wallet_with_an_auth_ref_is_refused_at_step_5() {
    let t = T0 + 10;
    // `x` as signed by `k`, then given an authRef and signed again.
    let with_grant = |w: &World, x: &Send, k: &Key| {
        let mut tx = chain_tx::envelope::admit(&w.bytes(x, t), &w.rules).unwrap().tx;
        tx.header.auth_ref = [0x6a; 32];
        let id = tx.tx_id().unwrap();
        tx.signatures = vec![k.entry(&id, 0)];
        tx.encode().unwrap()
    };
    let field_5 = Err(Reject::header(codes::HEADER_RULE, 5));
    for k in [p(), b()] {
        let mut w = sponsored_at(k.address());
        let id = w.allowance(10 * ONE, true);
        let x = send(pay(ONE), &k).sponsored(id);
        assert_eq!(w.charged_raw(&with_grant(&w, &x, &k), t), field_5, "keyType {}", k.key_type());
    }
    let mut w = sponsored_joined();
    let id = w.allowance(10 * ONE, true);
    let x = send(pay(ONE), &p()).for_principal(X).sponsored(id);
    assert_eq!(w.charged_raw(&with_grant(&w, &x, &p()), t), field_5, "for X");
}

/// A passkey wallet signs the fee sponsors' operations as a wallet (1.29's
/// signer: keyType 5 or 6 with no authRef, its rules judging the class).
/// FEE_SPONSOR_SET is MONEY: the phone (keyType 6) alone is 0x0212; with
/// the recovery code (keyType 5) as co-signer it sets the allowance, whose
/// sponsor is W, keyId's wallet, and W funds it. FEE_SPONSOR_REVOKE is a
/// revoke: the recovery code alone ends it, as the sponsor W.
#[test]
fn a_passkey_wallet_sets_and_revokes_an_allowance() {
    use chain_state::state::StateScan;
    use chain_tx::sponsor::{FeeSponsorRevoke, FeeSponsorSet};
    let t = T0 + 10;
    let mut w = sponsored_world(500 * ONE);
    let set = || {
        let body = FeeSponsorSet {
            beneficiaries: vec![address_member(&TO)],
            ops: vec![codes_op::BALANCE_TRANSFER],
            per_action_cap: ONE,
            per_beneficiary_cap: 0,
            total_cap: 10 * ONE,
            per_beneficiary_day_cap: 0,
            per_beneficiary_day_fail_cap: 0,
            flags: 0,
            expires_at: T0 + 30 * DAY,
        };
        send(Op::FeeSponsorSet(Box::new(body)), &p())
    };
    assert_eq!(w.refused(&set(), t), threshold(), "the phone alone is short of MONEY");
    let before = w.balance(&w.w);
    w.ok(&set().co(&b()), t);
    let rows = w.s.range(&keys::family::SPONSOR_ALLOWANCE.to_be_bytes(), None, usize::MAX).unwrap();
    assert_eq!(rows.len(), 1, "one allowance");
    let id: B32 = rows[0].0[2..34].try_into().unwrap();
    let al = typed::get::<typed::SponsorAllowance, _>(&w.s, &keys::sponsor_allowance(&id)).unwrap();
    assert_eq!(al.sponsor, w.w, "the sponsor is W, not a key");
    assert_eq!(w.balance(&w.w), before - 10 * ONE, "W funds it whole");
    w.ok(&send(Op::FeeSponsorRevoke(FeeSponsorRevoke { allowance_id: id }), &b()), t);
    assert!(!records::exists(&w.s, &keys::sponsor_allowance(&id)).unwrap(), "revoked");
    assert_eq!(w.balance(&w.w), before, "its money back at W");
}

/// 1.29's member signing for its wallet: W is the Ethereum key E's wallet,
/// protected under the default policy, and the phone P signs W's payment
/// as entry 0 (keyType 6, keyId W). The slot is W's, never P's: an
/// allowance naming P alone is 0x0308, and one naming both pays from W's
/// slot.
#[test]
fn a_member_signing_for_a_policy_wallet_takes_the_wallets_slot() {
    let t = T0 + 10;
    let protected = || {
        let mut w = sponsored_at(e().address());
        let pol = default_policy(&p(), 100 * ONE);
        assert!(!w.ok(&send(Op::PolicySet2(pol), &e()).new_signer(&p()).new_signer(&b()).new_signer(&r()), T0 + 1));
        w
    };
    let x = |id| send(pay(ONE), &p()).sponsored(id);
    let mut w = protected();
    let only_p = w.allowance_for(address_member(&p().address()), 10 * ONE, true);
    assert_eq!(w.go_drafted(&x(only_p), t), not_eligible());
    let mut v = protected();
    let mut both = vec![address_member(&p().address()), address_member(&v.w)];
    both.sort_unstable();
    let slot = |a: &[u8; 20]| both.iter().position(|m| *m == address_member(a)).map(|j| j as u8).unwrap();
    let (at_p, at_w) = (slot(&p().address()), slot(&v.w));
    let id = v.allowance_list(both, 10 * ONE, true);
    let before = v.balance(&v.w);
    assert_eq!(v.go_drafted(&x(id), t), Out::Ran(0, 0, true), "EVERYDAY P for W");
    assert_eq!(v.balance(&v.w), before - ONE, "W pays the amount alone");
    assert!(records::exists(&v.s, &keys::sponsor_use(&id, at_w)).unwrap(), "W's slot");
    assert!(!records::exists(&v.s, &keys::sponsor_use(&id, at_p)).unwrap(), "never P's");
}

/// Fee mode 2 asks nothing of entry 0's key type: a passkey's wallet
/// (keyType 6), with no policy and signed up, pays with the sponsor's
/// SponsorApproval as entry 1. The sponsor's address pays the fee, the
/// wallet the amount alone.
#[test]
fn a_passkey_wallet_takes_a_mode_2_sponsor() {
    let t = T0 + 10;
    let s = sponsor_key();
    for (mut w, counts) in [(sponsored_at(p().address()), false), (sponsored_world(500 * ONE), true)] {
        let (had, sponsor_had) = (w.balance(&w.w), w.balance(&s.address()));
        assert_eq!(w.go_drafted(&send(pay(40 * ONE), &p()).approved_by(&s), t), Out::Ran(0, 0, counts));
        assert_eq!(w.balance(&w.w), had - 40 * ONE, "the wallet pays the amount alone");
        assert!(w.balance(&s.address()) < sponsor_had, "the sponsor pays the fee");
    }
}

/// W's FeeSpend spent out: as fee mode 1's second payer W is checked as
/// under fee mode 3, 0x0214; when the allowance pays the failure too, the
/// fee is the sponsor's, W's allowance isn't read, and FeeSpend[W] stays.
#[test]
fn a_second_payers_spent_allowance_refuses_it() {
    use chain_exec::typed::FeeSpend;
    let t = T0 + DAY;
    let day = u32::try_from(t / DAY).unwrap();
    let spent_out = |w: &mut World| {
        let at_w = address_word(&w.w);
        typed::put(&mut w.s, &keys::fee_spend(&at_w), &FeeSpend { day, spent: 10 * ONE }).unwrap();
    };
    let mut w = sponsored_world(500 * ONE);
    let id = w.allowance(10 * ONE, false);
    spent_out(&mut w);
    let refused = Out::Refused(Reject::new(codes::FEE_ALLOWANCE_SPENT));
    assert_eq!(w.go_drafted(&send(pay(ONE), &p()).sponsored(id), t), refused);
    let mut v = sponsored_world(500 * ONE);
    let id = v.allowance(10 * ONE, true);
    spent_out(&mut v);
    assert_eq!(v.go_drafted(&send(pay(ONE), &p()).sponsored(id), t), Out::Ran(0, 0, true));
    let at_v = address_word(&v.w);
    let after = typed::get::<FeeSpend, _>(&v.s, &keys::fee_spend(&at_v)).unwrap();
    assert_eq!((after.day, after.spent), (day, 10 * ONE), "FeeSpend[W] stays");
}

/// The signed-up wallet bound to identity X, whose leftover is nothing,
/// under the sponsors' row, with the sponsor funded.
fn sponsored_joined() -> World {
    let mut w = joined();
    w.rules = sponsored_rules();
    let cur = w.rules.currency_asset;
    money::credit(&mut w.s, HolderKind::Address, &address_word(&sponsor_key().address()), &cur, 100 * ONE).unwrap();
    w
}

/// A counted operation that moves no money: W's phone edits X's profile,
/// W pays X's fees. As fee mode 1's second payer W keeps everydayReserve
/// after its worst() charge (about 4.9 here): with 5.5, 0x0217 naming
/// maxFee. When the allowance pays the failure too, W pays nothing and is
/// held to nothing, and its FeeSpend stays.
#[test]
fn a_bound_wallet_as_second_payer_keeps_its_reserve() {
    let t = T0 + DAY;
    let mut w = sponsored_joined();
    let id = w.allowance(10 * ONE, false);
    set_balance(&mut w, 55 * ONE / 10);
    let edit = |id: B32| send(profile_op(0, 1), &p()).for_principal(X).sponsored(id);
    assert_eq!(w.go_drafted(&edit(id), t), Out::Refused(Reject::header(OVER_DAILY_LIMIT, 13)));
    let mut v = sponsored_joined();
    let id = v.allowance(10 * ONE, true);
    set_balance(&mut v, 55 * ONE / 10);
    assert_eq!(v.go_drafted(&edit(id), t), Out::Ran(0, 0, false));
    assert!(!records::exists(&v.s, &keys::fee_spend(&address_word(&v.w))).unwrap());
}

// ---- The wallet's tip rule before the fee sponsor (P61 1.9, 1.29, 1.34) --

/// The tip fault, 0x0213 naming header field 15, `tipPerRu`.
fn tip_fault() -> Reject {
    Reject::header(codes::TIP_NEEDS_MONEY, chain_exec::fees::TIP_PER_RU_FIELD)
}

/// Fee mode 1's refusal of an allowance that does not exist: 0x0306 naming
/// `sponsorRef`.
fn sponsor_invalid() -> Reject {
    Reject::header(codes::SPONSOR_INVALID, chain_exec::fees::sponsor::SPONSOR_REF_FIELD)
}

impl World {
    /// Admission of `x` at `t`: steps 1 to 8 and the wallet's pre-check
    /// (`tx::admit_signed_at`, which runs `wallet::admit`), the first half
    /// of a block's path and of the pool's, both of which then run step 9
    /// (`go_charged`): `None` when it admits, else the refusal.
    fn admission(&self, x: &Send, t: u64) -> Option<Reject> {
        let block = Block { height: 9, time_ms: t };
        match tx::admit_signed_at(&self.s, &self.bytes(x, t), &self.rules, &block, &Native) {
            Ok(_) => None,
            Err(Fail::Rule(r)) => Some(r),
            Err(Fail::Stop(e)) => panic!("{e}"),
        }
    }

    /// Step 9 inside a block on its own: the transaction admitted by its
    /// bytes alone (`chain_tx::envelope::admit`), then section 6's fee step
    /// (`tx::execute_charged`, whose step 9 is `run_bounded`'s) with no
    /// admission's judgement before it, so step 9's own order decides.
    fn step_9(&self, x: &Send, t: u64) -> Out {
        let a = chain_tx::envelope::admit(&self.bytes(x, t), &self.rules).unwrap();
        let mut cos: Vec<[u8; 20]> = x.cos.iter().map(Key::address).collect();
        cos.sort_unstable();
        let block = Block { height: 9, time_ms: t };
        let fee_rules = chain_exec::fees::FeeRules::v1();
        let fees = block_fees(&fee_rules);
        // The fee-allowance flag admission would hand the fee step
        // (`Signers::fee_allowance`); the refusals here come before the fee
        // step reads it, so `true`, a counted transaction, serves.
        let step = chain_exec::fees::FeeStep::new(&fees, true, &self.rules);
        let params = Params::new(self.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        match tx::execute_charged(&self.s, &env, &a, &cos, &step).unwrap() {
            TxOutcome::Executed(e) => Out::Ran(e.code, e.detail, true),
            TxOutcome::Inadmissible(r) => Out::Refused(r),
        }
    }
}

/// The order of the wallet's tip rule and the fee sponsor's checks, for
/// every operation: 1.9's tip rule (a tip needs the MONEY rule met) is part
/// of the wallet's signer resolution (`wallet_rules::judge`), which runs at
/// admission (`wallet::admit`) and again in step 9, so it runs before the
/// sponsor's part (`fees::sponsor::resolve`, P61 1.34). A transaction with
/// both faults is refused for the tip: 0x0213 naming header field 15.
///
/// Here W's phone alone pays 1 (EVERYDAY, which it meets) with a tip, in
/// fee mode 1 under an allowance that does not exist (0x0306 on its own);
/// MONEY is ALL [P, B], which the phone alone does not meet.
/// - Admission (steps 1 to 8 and the wallet's pre-check) refuses it 0x0213
///   field 15, and so does a block's whole path (admission, then step 9).
/// - Step 9 on its own, with no admission before it, refuses it 0x0213
///   field 15 too: the wallet's signer resolution comes before the sponsor
///   there as well.
/// - With no tip the sponsor's fault shows: 0x0306 naming `sponsorRef`.
/// - With MONEY met (the phone and the recovery code) and an allowance
///   without ALLOWS_TIPS, the tip fault is the sponsor's own, 0x0213 field
///   15 from `fees::sponsor::resolve`, after an admission that passes.
/// - The same order for an operation the allowance does not list: the
///   recovery code alone locks W (WALLET_LOCK, a class of its own, which
///   any one member signs alone; not MONEY) with a tip: 0x0213 field 15;
///   with no tip, 0x0308 naming `sponsorRef`.
#[test]
fn the_wallets_tip_rule_comes_before_the_sponsor() {
    let t = T0 + 10;
    let missing = [0x99; 32];
    let tipped = send(pay(ONE), &p()).sponsored(missing).tip(1);
    let mut w = sponsored_world(500 * ONE);
    assert_eq!(w.admission(&tipped, t), Some(tip_fault()), "both faults: admission");
    assert_eq!(w.step_9(&tipped, t), Out::Refused(tip_fault()), "both faults: step 9 on its own");
    assert_eq!(w.go_charged(&tipped, t), Out::Refused(tip_fault()), "both faults: a block's whole path");
    // The tip gone, the sponsor's fault shows, at step 9.
    let untipped = send(pay(ONE), &p()).sponsored(missing);
    assert_eq!(w.admission(&untipped, t), None, "no tip: admitted");
    assert_eq!(w.step_9(&untipped, t), Out::Refused(sponsor_invalid()), "no tip: step 9 on its own");
    assert_eq!(w.go_charged(&untipped, t), Out::Refused(sponsor_invalid()), "no tip: a block's whole path");
    // MONEY met, an allowance without ALLOWS_TIPS: the sponsor's tip fault.
    let id = w.allowance(10 * ONE, true);
    let both = send(pay(ONE), &p()).co(&b()).sponsored(id).tip(1);
    assert_eq!(w.admission(&both, t), None, "MONEY met: the wallet's tip rule passes");
    assert_eq!(w.step_9(&both, t), Out::Refused(tip_fault()), "MONEY met: the sponsor's tip fault, step 9");
    assert_eq!(w.go_charged(&both, t), Out::Refused(tip_fault()), "MONEY met: the sponsor's tip fault, block");
    // An operation the allowance does not list: the tip fault first, then
    // 0x0308.
    let locked = send(lock(LOCK), &b()).sponsored(id).tip(1);
    assert_eq!(w.admission(&locked, t), Some(tip_fault()), "unlisted, tipped: admission");
    assert_eq!(w.step_9(&locked, t), Out::Refused(tip_fault()), "unlisted, tipped: step 9 on its own");
    assert_eq!(w.go_charged(&locked, t), Out::Refused(tip_fault()), "unlisted, tipped: a block's whole path");
    let unlisted = send(lock(LOCK), &b()).sponsored(id);
    assert_eq!(w.admission(&unlisted, t), None, "unlisted, no tip: admitted");
    assert_eq!(w.step_9(&unlisted, t), not_eligible(), "unlisted, no tip: step 9 on its own");
    assert_eq!(w.go_charged(&unlisted, t), not_eligible(), "unlisted, no tip: a block's whole path");
    assert!(wallet::record(&w.s, &w.w).unwrap().expect("W's policy").locks.lock.is_none(), "nothing locked");
}

/// The same order on an identity's transaction: W's phone signs X's profile
/// edit (principal X, W bound to X and paying X's fees) with a tip, in fee
/// mode 1 under an allowance that does not exist, W's MONEY unmet. W's
/// signer resolution with its tip rule comes before the sponsor's part as
/// it does on W's own transaction: 0x0213 field 15 at admission, in step 9
/// on its own and on a block's whole path. With no tip, the sponsor's
/// 0x0306 naming `sponsorRef`.
#[test]
fn the_wallets_tip_rule_comes_before_the_sponsor_for_an_identity() {
    let t = T0 + 10;
    let missing = [0x99; 32];
    let mut w = sponsored_joined();
    let tipped = send(profile_op(0, 1), &p()).for_principal(X).sponsored(missing).tip(1);
    assert_eq!(w.admission(&tipped, t), Some(tip_fault()), "for X, both faults: admission");
    assert_eq!(w.step_9(&tipped, t), Out::Refused(tip_fault()), "for X, both faults: step 9 on its own");
    assert_eq!(w.go_charged(&tipped, t), Out::Refused(tip_fault()), "for X, both faults: a block's whole path");
    let untipped = send(profile_op(0, 1), &p()).for_principal(X).sponsored(missing);
    assert_eq!(w.admission(&untipped, t), None, "for X, no tip: admitted");
    assert_eq!(w.step_9(&untipped, t), Out::Refused(sponsor_invalid()), "for X, no tip: step 9 on its own");
    assert_eq!(w.go_charged(&untipped, t), Out::Refused(sponsor_invalid()), "for X, no tip: a block's whole path");
}

/// Fee mode 1's second payer at the reserve's edge (P61 1.29, 1.34): W's
/// phone edits X's profile, a counted charge, under an allowance that does
/// not pay a failure, so W, which pays X's fees, may be charged and must
/// keep everydayReserve after its worst charge, `len x b1 + maxWork x b2`
/// (section 6's fee coverage). One base unit short of worst +
/// everydayReserve: 0x0217 naming header field 13; exactly that: it runs.
#[test]
fn the_second_payers_reserve_at_its_edge() {
    let t = T0 + DAY;
    let mut w = sponsored_joined();
    let id = w.allowance(10 * ONE, false);
    let edit = send(profile_op(0, 1), &p()).for_principal(X).sponsored(id);
    let len = w.bytes(&edit, t).len() as u128;
    // b1 and b2, the base fees of resources 1 and 2 the block's fee step
    // charges at.
    let fee_rules = chain_exec::fees::FeeRules::v1();
    let base = block_fees(&fee_rules).base_fees;
    let fee = |id: u8| base.iter().find(|(r, _)| *r == id).map(|(_, b)| *b).expect("a base fee");
    let worst = len * fee(1) + u128::from(w.max_work) * fee(2);
    let edge = worst + w.rules.everyday_reserve;
    set_balance(&mut w, edge - 1);
    assert_eq!(w.go_drafted(&edit, t), Out::Refused(Reject::header(OVER_DAILY_LIMIT, 13)));
    set_balance(&mut w, edge);
    assert!(matches!(w.go_drafted(&edit, t), Out::Ran(0, 0, _)), "worst + everydayReserve is enough");
}

/// X's `op`, signed at `t` by `key` under `grant`, in fee mode 1 under
/// allowance `id`.
fn key_signed_sponsored(
    key: &chain_tx::testing::SessionKey,
    grant: B32,
    op: &Op,
    nonce: u64,
    t: u64,
    id: B32,
) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal: X,
        key_type: 2,
        key_id: key.key_id(),
        auth_ref: grant,
        nonce,
        not_before: t - 1_000,
        expires_at: t + 60_000,
        fee_mode: 1,
        sponsor_ref: id,
        max_fee: 10 * ONE,
        max_work: 3_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NET,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![key.entry(&id)];
    tx.encode().unwrap()
}

/// A session key's sponsored failure that the allowance doesn't pay: its
/// anchor W pays it as under fee mode 3, and it counts against both X's
/// allowance (X has a policy in force) and W's, the same amount. When the
/// allowance pays the failure too, neither counts.
#[test]
fn a_session_keys_sponsored_failure_paid_by_its_anchor_counts_twice() {
    use chain_exec::typed::FeeSpend;
    let t = T0 + DAY;
    let x_only = || chain_tx::wave_ops::Member { kind: chain_tx::sponsor::member::PRINCIPAL, value: X };
    let setup = |covers: bool| {
        let mut w = sponsored_joined();
        let only_e = Policy::from_rules(
            vec![PolicyMember { kind: 1, id: address_word(&e().address()) }],
            vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)])],
        );
        let rec = chain_exec::typed::AccountPolicy { policy: only_e, pending: None, seq: 0 };
        chain_exec::policy::put(&mut w.s, &X, &rec).unwrap();
        let id = w.allowance_for(x_only(), 10 * ONE, covers);
        let (key, grant) = auto_approve_key(&mut w, t);
        set_balance(&mut w, 100 * ONE);
        (w, id, key, grant)
    };
    let spent = |w: &World, account: &B32| typed::get::<FeeSpend, _>(&w.s, &keys::fee_spend(account)).unwrap();
    // A stale expected version: the handler fails, and W pays.
    let stale = profile_op(7, 9);
    let (mut w, id, key, grant) = setup(false);
    let at_w = address_word(&w.w);
    let before = w.balance(&w.w);
    match key_charged(&mut w, &key_signed_sponsored(&key, grant, &stale, 0, t, id), t) {
        Out::Ran(code, _, true) => assert_ne!(code, 0, "the handler fails"),
        other => panic!("{other:?}"),
    }
    let charged = before - w.balance(&w.w);
    assert!(charged > 0, "the anchor paid the failure");
    assert_eq!((spent(&w, &X).spent, spent(&w, &at_w).spent), (charged, charged));
    let (mut v, id, key, grant) = setup(true);
    let at_v = address_word(&v.w);
    let before = v.balance(&v.w);
    match key_charged(&mut v, &key_signed_sponsored(&key, grant, &stale, 0, t, id), t) {
        Out::Ran(code, _, true) => assert_ne!(code, 0),
        other => panic!("{other:?}"),
    }
    assert_eq!(v.balance(&v.w), before, "the allowance paid");
    assert!(
        !records::exists(&v.s, &keys::fee_spend(&X)).unwrap()
            && !records::exists(&v.s, &keys::fee_spend(&at_v)).unwrap()
    );
}

/// Step 9's class reads for rule version 11's escrow (P61 1.33):
/// W's EverydaySpend for every payment, an
/// escrow's create and fund in the currency among them, and the Escrow a
/// fund, refund or cancel names, each at the read price. The meter and
/// both bounds count them through one function (`wallet::class_reads`).
/// End to end, the phone alone funds W's escrow within the bucket, which
/// the fund charges, the fee allowance counting it; above the bucket it is
/// refused; P and B fund under MONEY.
#[test]
fn a_policy_wallets_escrow_fund_reads_and_charges_the_bucket() {
    let mut w = signed_up();
    w.rules = chain_tx::escrow::opened(w.rules.clone(), false);
    let t = T0 + 10;
    let cur = w.rules.currency_asset;
    let id = [0x5e; 32];
    let escrow = typed::Escrow {
        template: 1,
        funder: w.w,
        controller_kind: 2,
        controller: address_word(&[0x44; 20]),
        asset_id: cur,
        target: 50 * ONE,
        status: 1,
        deadline: t + 30 * DAY,
        refund_to: w.w,
        ..typed::Escrow::default()
    };
    typed::put(&mut w.s, &keys::escrow(&id), &escrow).unwrap();
    let fund = |amount| Op::EscrowFund(chain_tx::escrow::EscrowFund { escrow_id: id, amount });
    let create = |asset_id| {
        Op::EscrowCreate(Box::new(chain_tx::escrow::EscrowCreate {
            asset_id,
            initial_amount: ONE,
            ..chain_tx::escrow::EscrowCreate::default()
        }))
    };
    let transfer = Op::BalanceTransfer(chain_tx::ops::BalanceTransfer {
        asset_id: cur,
        amount: ONE,
        recipient_kind: chain_tx::ops::RECIPIENT_ADDRESS,
        recipient: address_word(&[0x99; 20]),
        memo: ZERO32,
    });
    let reads = |s: &State, op: &Op| wallet::class_reads(s, &w.rules, op, &w.w, t).unwrap();
    assert_eq!(reads(&w.s, &transfer), 1, "a transfer: the bucket");
    assert_eq!(reads(&w.s, &create(cur)), 1, "a create in the currency: the bucket");
    assert_eq!(reads(&w.s, &create([9; 32])), 0, "a create in another asset: MONEY");
    assert_eq!(reads(&w.s, &fund(ONE)), 2, "a fund: the Escrow and the bucket");
    let refund = Op::EscrowRefund(chain_tx::escrow::EscrowRefund { escrow_id: id });
    let cancel = Op::EscrowCancel(chain_tx::escrow::EscrowCancel { escrow_id: id });
    let release = Op::EscrowRelease(chain_tx::escrow::EscrowRelease { escrow_id: id });
    assert_eq!((reads(&w.s, &refund), reads(&w.s, &cancel), reads(&w.s, &release)), (1, 1, 0));
    let absent = Op::EscrowFund(chain_tx::escrow::EscrowFund { escrow_id: [0x6f; 32], amount: ONE });
    assert_eq!(reads(&w.s, &absent), 1, "an absent Escrow is read, and the fund is MONEY");
    // Its two parts: the EverydaySpend read, which a reader that charges no
    // bucket may leave out, and the Escrow read, which none may.
    let parts =
        |op: &Op| (wallet::everyday_spend_reads(&w.s, &w.rules, op, &w.w, t).unwrap(), wallet::escrow_reads(op));
    assert_eq!(
        [parts(&fund(ONE)), parts(&refund), parts(&cancel), parts(&release), parts(&create(cur)), parts(&transfer)],
        [(1, 1), (0, 1), (0, 1), (0, 0), (1, 0), (1, 0)]
    );
    // The count is the same whichever address signs, the draft's with no
    // signer resolved among them: refundTo decides EVERYDAY or MONEY, never
    // a payment.
    for op in [&fund(ONE), &refund, &cancel, &release, &create(cur), &transfer] {
        let other = wallet::class_reads(&w.s, &w.rules, op, &[0; 20], t).unwrap();
        assert_eq!(other, reads(&w.s, op), "{op:?}");
    }
    // The phone alone, within the bucket: the bucket charged, the allowance
    // counting it.
    assert!(w.ok(&send(fund(5 * ONE), &p()), t), "the allowance counts the phone's fund");
    assert_eq!(wallet::bucket(&w.s, &w.w).unwrap().used, 5 * ONE);
    // 95 left: 96 is refused, 0x0217 naming the amount.
    assert_eq!(w.refused(&send(fund(96 * ONE), &p()), t), Reject::field(OVER_DAILY_LIMIT, 2, 0));
    // P and B fund under MONEY, the bucket left alone.
    assert!(!w.ok(&send(fund(40 * ONE), &p()).co(&b()), t), "MONEY counts nothing");
    assert_eq!(wallet::bucket(&w.s, &w.w).unwrap().used, 5 * ONE);
}

/// Step 9's class read for rule version 18's batch payments (P61 "Batch
/// payments", the draft rules), over
/// rule version 11's escrow and held transfers: a batch of the currency is
/// a payment of its outputs' sum, so W's EverydaySpend is read for it as
/// for its transfer, counted once by `wallet::class_reads` for the meter
/// and both bounds; another asset, or a sum past u128, is MONEY and reads
/// nothing. At the least maxWork step 9 admits, the phone's batch runs: the
/// bound covers what the meter charges. End to end, the phone alone pays a
/// batch within the bucket, which it charges by the sum, the fee allowance
/// counting it; above the bucket it is refused; P and B pay under MONEY.
#[test]
fn a_policy_wallets_batch_reads_and_charges_the_bucket() {
    let mut w = signed_up();
    let v = w.rules.version;
    w.rules =
        chain_tx::batch::opened(chain_tx::held_transfers::opened(chain_tx::escrow::opened(w.rules.clone(), false), v));
    let t = T0 + 10;
    let cur = w.rules.currency_asset;
    let batch = |asset_id: B32, a: u128, b: u128| {
        Op::BatchTransfer(chain_tx::batch::BatchTransfer {
            asset_id,
            outputs: vec![
                chain_tx::batch::BatchOutput { to: [0x91; 20], amount: a },
                chain_tx::batch::BatchOutput { to: [0x92; 20], amount: b },
            ],
        })
    };
    let reads = |s: &State, op: &Op| wallet::class_reads(s, &w.rules, op, &w.w, t).unwrap();
    assert_eq!(reads(&w.s, &pay(5 * ONE)), 1, "a transfer: the bucket");
    assert_eq!(reads(&w.s, &batch(cur, 3 * ONE, 2 * ONE)), 1, "a batch of the currency: the bucket, as its transfer");
    assert_eq!(reads(&w.s, &batch([9; 32], ONE, ONE)), 0, "another asset: MONEY");
    assert_eq!(reads(&w.s, &batch(cur, u128::MAX, 1)), 0, "a sum past u128: MONEY");
    // The bound covers the meter: at the least maxWork step 9 admits, the
    // phone's batch runs, the allowance counting it, and the bucket is
    // charged its sum.
    let (least, ru, _) = metered(&mut w, &send(batch(cur, 3 * ONE, 2 * ONE), &p()), t);
    assert!(ru <= least, "charged {ru} within the bound {least}");
    w.max_work = least;
    assert!(w.ok(&send(batch(cur, 3 * ONE, 2 * ONE), &p()), t), "the allowance counts the phone's batch");
    w.max_work = 3_000_000;
    assert_eq!(wallet::bucket(&w.s, &w.w).unwrap().used, 5 * ONE);
    // 95 left: 50 and 46, each within it, are refused together, 0x0217.
    assert_eq!(w.refused(&send(batch(cur, 50 * ONE, 46 * ONE), &p()), t), Reject::field(OVER_DAILY_LIMIT, 2, 0));
    // P and B pay under MONEY, the bucket left alone.
    assert!(!w.ok(&send(batch(cur, 60 * ONE, 60 * ONE), &p()).co(&b()), t), "MONEY counts nothing");
    assert_eq!(wallet::bucket(&w.s, &w.w).unwrap().used, 5 * ONE);
}

/// `r` with rule version 18's batch payments over rule version 11's escrow
/// and held transfers, as the test above opens them.
fn with_batches(r: Rules) -> Rules {
    let v = r.version;
    chain_tx::batch::opened(chain_tx::held_transfers::opened(chain_tx::escrow::opened(r, false), v))
}

/// A batch of the currency: `n` outputs of `each`, to 0x41.. and up.
fn batch_of(n: u8, each: u128) -> Op {
    let outputs = (1..=n).map(|i| chain_tx::batch::BatchOutput { to: [0x40 + i; 20], amount: each }).collect();
    Op::BatchTransfer(chain_tx::batch::BatchTransfer { asset_id: rules().currency_asset, outputs })
}

/// 3.2 [11]'s worst batch through step 9 itself (P61 "Batch payments",
/// the draft rules; delayed large
/// payments in 5.4): wallet W, with its own policy and an EVERYDAY rule,
/// pays 32 outputs of the currency, entry 0 a member's keyType 5 key that
/// meets MONEY alone. Step 9's least maxWork, found by bisection through
/// `tx` (chain-tx's `admission_bound_for_header`, W's policy read at its
/// most and the class's EverydaySpend read, and `holds::step_bound`), is
/// 1,448,640 + 18,581 x stateRuPerByte without delayed large payments; with
/// them, entry 0's Receivable check and a payment's row at the body's
/// 1,188 bytes, 1,471,240 at 0 and 2,446,615 at 51 (chain-tx's
/// `a_batch_payments_worst_fits_the_floor`). At it the batch runs, and its
/// ruUsed, with W's record read and its stamp taken at their most (a
/// 4,020-byte record's), is within it.
#[test]
fn the_worst_batch_of_3_2_through_step_9() {
    let own = Key::Eth(Wallet::from_seed(b"wallet rules: a batch wallet"));
    let k = Key::Raw(P256Wallet::from_seed(b"wallet rules: a batch payer"));
    let pol = WalletPolicy::from_rules(
        vec![member(&own, MEMBER_WALLET), member(&k, MEMBER_WALLET), member(&r(), MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(1)]),
            (class::POLICY, vec![m(0)]),
            (class::EVERYDAY, vec![m(1)]),
            (class::STOP, vec![m(0)]),
            (class::RECOVERY, vec![m(2)]),
        ],
        100 * ONE,
        7,
    );
    let t = T0 + 10;
    for (held, s, want) in
        [(false, 0, 1_448_640), (false, 51, 1_448_640 + 18_581 * 51), (true, 0, 1_471_240), (true, 51, 2_446_615)]
    {
        let mut w = World::new(own.address());
        w.rules = Rules { state_ru_per_byte: s, ..with_batches(if held { rules17() } else { rules() }) };
        wallet::put(&mut w.s, &w.w, &WalletRecord::first(pol.clone()), false).unwrap();
        records::write(&mut w.s, &keys::receivable(&k.address()), vec![]).unwrap();
        let x = send(batch_of(32, ONE), &k);
        let (least, ru, _) = metered(&mut w, &x, t);
        assert_eq!(least, want, "step 9's least maxWork at {s} RU a byte, delayed payments {held}");
        let bytes = wallet::record_bytes(&w.s, &w.w).unwrap().unwrap();
        let stamp = if held { chain_tx::holds::STAMP_WORK_MOST - chain_tx::holds::stamp_work(&pol) } else { 0 };
        let most = ru + wr::WALLET_POLICY_READ_MAX - chain_tx::work::policy_read(bytes) + stamp;
        assert!(most <= least, "charged {ru}, {most} with a 4,020-byte record, over the bound {least}");
        w.max_work = least;
        assert!(matches!(w.go(&x, t), Out::Ran(0, 0, _)), "it runs at the bound");
    }
}

/// `default_policy`'s rules over the phone P, `backup` in B's place and the
/// contact R.
fn policy_with(backup: &Key) -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![member(&p(), MEMBER_WALLET), member(backup, MEMBER_WALLET), member(&r(), MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), m(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, vec![m(1), m(0), m(2), all(&[1, 2]), any(&[0, 3])]),
        ],
        100 * ONE,
        7,
    )
}

/// One key is one signer at step 8, through admission: a first policy
/// whose second wallet member is the phone's own key under the other `req`
/// byte, or as a raw keyType-5 key, is refused 0x010F at that NEW_SIGNER
/// entry, though its key address is a member of the body's policy.
#[test]
fn a_new_signer_of_entry_0s_own_key_is_refused() {
    let Key::Pass(phone) = p() else { unreachable!() };
    for twin in [Key::Pass(Passkey { uv_required: false, ..phone.clone() }), Key::Raw(phone.key.clone())] {
        let mut w = World::new(p().address());
        let first = send(Op::PolicySet2(policy_with(&twin)), &p()).new_signer(&twin).new_signer(&r());
        let at = if twin.address() < r().address() { 2 } else { 3 };
        assert_eq!(w.refused(&first, T0), Reject::signatures(codes::SIGNATURE_LIST, at));
        assert!(wallet::record(&w.s, &w.w).unwrap().is_none());
    }
}

/// The headline case on a wallet with a policy in force, step 8's policy
/// branch (entry 0 proves its own key address): MONEY 2 of P, a "laptop"
/// that is P's own key under req 0, and B. P with the laptop is refused
/// 0x010F at entry 2, before step 9 counts two of three; P with B pays.
#[test]
fn one_key_cannot_meet_a_wallets_two_of_three() {
    let Key::Pass(phone) = p() else { unreachable!() };
    let laptop = Key::Pass(Passkey { uv_required: false, ..phone.clone() });
    let two_of_three = vec![m(0), m(1), m(2), all(&[0, 1]), all(&[0, 2]), all(&[1, 2]), any(&[3, 4, 5])];
    let pol = WalletPolicy::from_rules(
        vec![member(&p(), MEMBER_WALLET), member(&laptop, MEMBER_WALLET), member(&b(), MEMBER_WALLET)],
        vec![
            (class::MONEY, two_of_three.clone()),
            (class::POLICY, two_of_three.clone()),
            (class::RECOVERY, two_of_three.clone()),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, two_of_three),
        ],
        100 * ONE,
        7,
    );
    let mut w = World::new(p().address());
    wallet::put(&mut w.s, &w.w, &WalletRecord::first(pol), false).unwrap();
    // Above the everyday limit, so MONEY's two of three.
    let one_key = send(pay(150 * ONE), &p()).co(&laptop);
    assert_eq!(w.refused(&one_key, T0), Reject::signatures(codes::SIGNATURE_LIST, 2));
    assert_eq!(w.balance(&TO), 0);
    let _ = w.ok(&send(pay(150 * ONE), &p()).co(&b()), T0);
    assert_eq!(w.balance(&TO), 150 * ONE);
}

/// Step 9's class reads (`wallet::class_reads`), which the meter and both
/// bounds count: one EverydaySpend read for a payment, on these rows a
/// BALANCE_TRANSFER of the currency, and none for anything else. Rule
/// version 11's escrow reads are tested in
/// `a_policy_wallets_escrow_fund_reads_and_charges_the_bucket`.
#[test]
fn a_payment_is_the_one_class_read() {
    let w = signed_up();
    let t = T0 + 10;
    let other_asset = Op::BalanceTransfer(BalanceTransfer {
        asset_id: [9; 32],
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    });
    let policy = Op::PolicySet2(default_policy(&p(), 50 * ONE));
    let reads = |op: &Op| wallet::class_reads(&w.s, &w.rules, op, &w.w, t).unwrap();
    assert_eq!(reads(&pay(ONE)), 1, "a payment: the bucket");
    assert_eq!(reads(&pay(500 * ONE)), 1, "a payment above the bucket is still one");
    assert_eq!(reads(&other_asset), 0, "another asset: MONEY");
    assert_eq!((reads(&lock(LOCK)), reads(&policy), reads(&profile_op(0, 1))), (0, 0, 0));
}

/// The least maxWork step 9 admits for `x` at `t` (5.4's work bound, 0x1009
/// below it), found by bisection over 1 to 3,000,000, and the ruUsed and
/// opWork charged at it. Nothing is written.
fn metered(w: &mut World, x: &Send, t: u64) -> (u64, u64, u64) {
    let run = |w: &mut World, max_work: u64| -> Option<(u64, u64)> {
        w.max_work = max_work;
        let bytes = w.bytes(x, t);
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = tx::admit_signed_at(&w.s, &bytes, &w.rules, &block, &Native).ok()?;
        let params = Params::new(w.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        match tx::execute_signed(&w.s, &env, &a, &signers.cosigners).unwrap() {
            TxOutcome::Executed(e) => Some((e.ru_used, e.op_work)),
            TxOutcome::Inadmissible(_) => None,
        }
    };
    let (mut lo, mut hi) = (1u64, 3_000_000u64);
    assert!(run(w, hi).is_some(), "admitted at 3,000,000");
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match run(w, mid) {
            Some(_) => hi = mid,
            None => lo = mid + 1,
        }
    }
    let (ru, op) = run(w, lo).expect("admitted at the bound");
    w.max_work = 3_000_000;
    (lo, ru, op)
}

/// Rule version 9's metering, frozen as this branch's base gives it
/// (the reference, measured by this same test there):
/// for each of a wallet's transactions, the least maxWork step 9 admits and
/// the ruUsed and opWork it is charged. The class table's fail-closed form
/// and its class reads (`wallet::class_reads`) move none of them.
#[test]
fn rule_version_9s_metering_is_as_shipped() {
    let t = T0 + 10;
    let claim =
        Op::HandleClaim(chain_tx::ops::HandleClaim { handle: "civilian".into(), expected_current: String::new() });
    let first = send(Op::PolicySet2(default_policy(&p(), 100 * ONE)), &p()).new_signer(&b()).new_signer(&r());
    let got = [
        ("a payment within the bucket, the phone alone", metered(&mut signed_up(), &send(pay(5 * ONE), &p()), t)),
        ("a payment above the bucket, P and B", metered(&mut signed_up(), &send(pay(150 * ONE), &p()).co(&b()), t)),
        ("a payment by a wallet with no policy", metered(&mut World::new(p().address()), &send(pay(5 * ONE), &p()), t)),
        ("a first POLICY_SET with its NEW_SIGNERs", metered(&mut World::new(p().address()), &first, T0)),
        ("a WALLET_LOCK, the phone alone", metered(&mut signed_up(), &send(lock(LOCK), &p()), t)),
        ("a first HANDLE_CLAIM, the phone alone", metered(&mut joined(), &send(claim, &p()).for_principal(X), t)),
    ];
    let want: [(&str, (u64, u64, u64)); 6] = [
        ("a payment within the bucket, the phone alone", (282_240, 226_352, 63_152)),
        ("a payment above the bucket, P and B", (424_640, 368_752, 70_552)),
        ("a payment by a wallet with no policy", (230_300, 230_300, 55_300)),
        ("a first POLICY_SET with its NEW_SIGNERs", (642_260, 450_500, 47_500)),
        ("a WALLET_LOCK, the phone alone", (433_740, 173_702, 36_852)),
        ("a first HANDLE_CLAIM, the phone alone", (368_340, 208_752, 66_452)),
    ];
    assert_eq!(got, want);
}

/// Rule version 12's created assets through `wallet::admit` (P61 1.18): a
/// policy wallet W signing ASSET_CREATE for its identity p passes p's own
/// checks with W as its one wallet, then W's own class table, whose
/// ASSET_CREATE row is MONEY. P alone, EVERYDAY's signer, is refused 0x0212;
/// P and B create the asset.
#[test]
fn a_policy_wallet_creates_an_asset_for_its_identity_under_money() {
    let mut w = signed_up();
    let mut d = Definition::of(&w.rules);
    chain_tx::assets::open(&mut d);
    w.rules.define(&d);
    let t = T0 + 10;
    let identity = Op::IdentityCreate(chain_tx::ops::IdentityCreate {
        legacy_id: [0; 16],
        handle: String::new(),
        profile_doc_cid: vec![],
    });
    let _ = w.ok(&send(identity, &p()).co(&b()), t);
    let id = chain_exec::policy::bound_to(&w.s, &w.w).unwrap().expect("W is bound to its identity");
    let create = Op::AssetCreate(chain_tx::asset_ops::AssetCreate {
        symbol: "ABC".into(),
        decimals: 18,
        cap: 1_000 * ONE,
        supply_mode: chain_tx::asset_ops::supply::FIXED,
        initial_supply: 1_000 * ONE,
        metadata_cid: vec![],
    });
    assert_eq!(w.refused(&send(create.clone(), &p()).for_principal(id), t), threshold());
    let _ = w.ok(&send(create, &p()).co(&b()).for_principal(id), t);
}

// ------------------------------------------------- rule version 12: the fence

/// W, the phone's wallet, under rule version 12 and listed as a validator
/// (its ValidatorAuth and candidate entry as an authorization leaves
/// them), then signed up as `signed_up` is.
fn listed_and_signed_up() -> World {
    let mut w = World::new(p().address());
    w.rules = rules().with_seat();
    assert!(w.rules.validator_seat());
    let a = address_word(&w.w);
    let va = chain_exec::typed::ValidatorAuth { keys: 1, weight: 5, ..Default::default() };
    typed::put(&mut w.s, &keys::validator_auth(&a), &va).unwrap();
    chain_exec::consensus::roster::candidate_add(&mut w.s, &a, false, true).unwrap();
    let first = send(Op::PolicySet2(default_policy(&p(), 100 * ONE)), &p()).new_signer(&b()).new_signer(&r());
    assert!(!w.ok(&first, T0));
    w
}

/// W's entry's fence, which is its record's (8.1's invariant).
fn entry_fence(w: &World) -> wallet::Fence {
    let e = typed::get::<chain_exec::typed::CandidateAt, _>(&w.s, &keys::candidate_at(0)).unwrap();
    assert_eq!(e.account, address_word(&w.w));
    assert_eq!(e.fence(), wallet::fence_of(&w.s, &w.w).unwrap(), "the entry keeps the record's fence");
    e.fence()
}

#[test]
fn every_wallet_operation_keeps_its_validators_fence() {
    // Rule version 12's fence through the handlers: a first POLICY_SET
    // with the phone a full member, none; a stricter POLICY_SET, none; a
    // RECOVERY_START to a new phone, stamped with its appliesAtMs; its
    // POLICY_CANCEL, the stamp gone; another left to come due, then a
    // WALLET_LOCK that settles the record, FENCED and no stamp; a lock
    // that settles nothing, no move.
    use wallet::Fence;
    let mut w = listed_and_signed_up();
    assert_eq!(entry_fence(&w), Fence::default(), "a first policy with W's key");
    let t = T0 + 10;
    assert!(!w.ok(&send(Op::PolicySet2(default_policy(&p(), 50 * ONE)), &p()).co(&b()), t));
    assert_eq!(entry_fence(&w), Fence::default(), "a stricter policy, W's key kept");
    let to_q = default_policy(&q(), 100 * ONE);
    assert!(!w.ok(&send(recovery(to_q, &[1]), &b()).new_signer(&q()), t));
    let at = t + 7 * DAY;
    assert_eq!(entry_fence(&w), Fence { fenced: false, flip_ms: at }, "a recovery without the phone");
    assert!(!entry_fence(&w).at(at - 1) && entry_fence(&w).at(at));
    assert!(!w.ok(&send(cancel(CANCEL_RECOVERY), &b()), t + 1));
    assert_eq!(entry_fence(&w), Fence::default(), "stopped");
    // Again, to another new key, left to come due.
    let to_e = default_policy(&e(), 100 * ONE);
    assert!(!w.ok(&send(recovery(to_e, &[1]), &b()).new_signer(&e()), t + 2));
    let at = t + 2 + 7 * DAY;
    assert_eq!(entry_fence(&w), Fence { fenced: false, flip_ms: at });
    assert!(!w.ok(&send(lock(LOCK), &b()), at));
    assert_eq!(entry_fence(&w), Fence { fenced: true, flip_ms: 0 }, "settled by a lock's write");
    let roots = w.s.roots();
    assert_eq!(w.refused(&send(lock(LOCK), &b()), at), Reject::field(LOCK_REFUSED, 1, 0));
    assert_eq!(w.s.roots(), roots, "a refused lock writes nothing");
    assert!(!w.ok(&send(lock(UNLOCK), &e()).co(&b()), at + 1));
    assert_eq!(entry_fence(&w), Fence { fenced: true, flip_ms: 0 }, "a lock moves no member");
}

// ------------------------------------------------------------ rule version 17
//
// Delayed large payments (P61, rule version 17, `holds`): over this file's
// default wallet, with the section open. The window is 10 days' limit: 1,000
// at a limit of 100.

/// This file's rules with PAYMENT_HOLD open (`holds::open`).
fn rules17() -> Rules {
    let mut r = rules();
    let mut d = Definition::of(&r);
    chain_tx::holds::open(&mut d);
    r.define(&d);
    r
}

/// `signed_up` under rule version 17's rules, with 10,000 more in W.
fn signed_up17() -> World {
    let mut w = World::new(p().address());
    w.rules = rules17();
    money::credit(&mut w.s, HolderKind::Address, &address_word(&w.w), &w.rules.currency_asset, 10_000 * ONE).unwrap();
    let first = send(Op::PolicySet2(default_policy(&p(), 100 * ONE)), &p()).new_signer(&b()).new_signer(&r());
    assert!(!w.ok(&first, T0), "no policy, nothing counted");
    w
}

/// An operation's body bytes, as a hold carries them.
fn body_of(op: &Op) -> Vec<u8> {
    let tx = SignedTx {
        network_id: NET,
        header: TxHeader::default(),
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    tx.body_bytes().unwrap()
}

fn hold(op: &Op) -> Op {
    Op::PaymentHold(chain_tx::holds::PaymentHold {
        action: chain_tx::holds::HOLD,
        op_type: op.code(),
        op_version: op.version() as u8,
        body: body_of(op),
        hold_id: ZERO32,
    })
}

fn cancel_hold(hold_id: B32) -> Op {
    Op::PaymentHold(chain_tx::holds::PaymentHold { action: chain_tx::holds::CANCEL, hold_id, ..Default::default() })
}

impl World {
    fn holds(&self) -> Option<typed::HeldPayments> {
        chain_exec::holds::held(&self.s, &self.w).unwrap()
    }
    fn money_spend(&self) -> typed::MoneySpend {
        chain_exec::holds::money_spend(&self.s, &self.w).unwrap()
    }
    /// The state keys steps 1 to 10 read for one that runs and succeeds at
    /// block time `t`; its writes aren't applied and its nonce isn't used.
    fn reads(&self, x: &Send, t: u64) -> std::collections::BTreeSet<Vec<u8>> {
        let view = chain_state::state::Recorder::new(&self.s);
        let bytes = self.bytes(x, t);
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = match tx::admit_signed_at(&view, &bytes, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => panic!("refused: {r:?}"),
            Err(Fail::Stop(e)) => panic!("{e}"),
        };
        let params = Params::new(self.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        match tx::execute_signed(&view, &env, &a, &signers.cosigners).unwrap() {
            TxOutcome::Executed(e) => assert_eq!((e.code, e.detail), (0, 0), "it runs and succeeds"),
            TxOutcome::Inadmissible(r) => panic!("refused: {r:?}"),
        }
        view.keys()
    }
}

#[test]
fn a_large_payment_waits_its_hold_and_goes_when_due() {
    let mut w = signed_up17();
    let t = T0 + 10;
    let big = pay(2_000 * ONE);
    // Past the window under MONEY: 0x042F naming the amount, free.
    assert_eq!(w.refused(&send(big.clone(), &p()).co(&b()), t), Reject::field(codes::OVER_WINDOW, 2, 0));
    // The hold, by MONEY's signers: due in 2 days, sendable for 7.
    assert!(!w.ok(&send(hold(&big), &p()).co(&b()), t), "signers meeting MONEY: not counted");
    let held = w.holds().expect("a hold");
    assert_eq!(held.holds.len(), 1);
    assert_eq!((held.holds[0].amount, held.holds[0].due_ms), (2_000 * ONE, t + 2 * DAY));
    assert_eq!(held.holds[0].end_ms, t + 9 * DAY);
    // The same hold again: 0x0431.
    assert_eq!(w.refused(&send(hold(&big), &p()).co(&b()), t + 1), Reject::new(codes::HOLD_EXISTS));
    // Before it is due: still past the window.
    assert_eq!(w.refused(&send(big.clone(), &p()).co(&b()), t + 2 * DAY - 1), Reject::field(codes::OVER_WINDOW, 2, 0));
    // Due: the send uses the hold, counts nothing and writes no MoneySpend.
    let before = w.balance(&TO);
    assert!(!w.ok(&send(big.clone(), &p()).co(&b()), t + 2 * DAY));
    assert_eq!(w.balance(&TO) - before, 2_000 * ONE);
    assert_eq!(w.holds(), None, "the hold is used and the record deleted");
    assert_eq!(w.money_spend(), typed::MoneySpend::default());
    // The hold is gone: the same payment again is past the window.
    assert_eq!(w.refused(&send(big, &p()).co(&b()), t + 2 * DAY + 1), Reject::field(codes::OVER_WINDOW, 2, 0));
}

/// Rule version 18's batch payments under delayed large payments (P61
/// "Batch payments"; 1.29): a batch of the currency counts its outputs'
/// sum, body field 2. Past W's window under MONEY it is refused 0x042F
/// naming field 2, free, writing nothing. A PAYMENT_HOLD HOLD carries the
/// batch's opType, opVersion and body, its opWork and step 9's bound a
/// payment's hold's with holdIdWork at the batch's longer body in place of
/// the payment's. Once due the batch uses the hold, counts nothing and
/// writes no MoneySpend, W paying the sum and each output credited. Within
/// the window a batch writes MoneySpend once, with its sum.
#[test]
fn a_large_batch_waits_its_hold_and_goes_when_due() {
    let mut w = signed_up17();
    w.rules = with_batches(w.rules.clone());
    let t = T0 + 10;
    // Eight payments of 250 to proven addresses, 2,000 in all: past the
    // window of 1,000 under MONEY, 0x042F naming the sum, free.
    let big = batch_of(8, 250 * ONE);
    for i in 1..=8u8 {
        records::write(&mut w.s, &keys::receivable(&[0x40 + i; 20]), vec![]).unwrap();
    }
    assert_eq!(w.refused(&send(big.clone(), &p()).co(&b()), t), Reject::field(codes::OVER_WINDOW, 2, 0));
    assert_eq!(w.money_spend(), typed::MoneySpend::default());
    // The hold's opWork and step 9's bound for it, its least maxWork: a
    // payment's hold's, with holdIdWork at the batch's body in place of the
    // payment's. The bound has no term for the transaction's size, and the
    // two holds' signers, class and stamp are the same.
    let (lb, lp) = (body_of(&big).len() as u64, body_of(&pay(2_000 * ONE)).len() as u64);
    let id_work = chain_tx::holds::hold_id_work;
    assert!(id_work(lb) > id_work(lp), "a body of {lb} bytes over {lp}");
    let (least_batch, _, of_batch) = metered(&mut w, &send(hold(&big), &p()).co(&b()), t);
    let (least_pay, _, of_pay) = metered(&mut w, &send(hold(&pay(2_000 * ONE)), &p()).co(&b()), t);
    assert_eq!(of_batch - of_pay, id_work(lb) - id_work(lp), "the hold's opWork");
    assert_eq!(least_batch - least_pay, id_work(lb) - id_work(lp), "the hold's bound");
    // The hold, by MONEY's signers: the sum, due in 2 days, sendable for 7.
    assert!(!w.ok(&send(hold(&big), &p()).co(&b()), t), "signers meeting MONEY: not counted");
    let held = w.holds().expect("a hold");
    assert_eq!(held.holds.len(), 1);
    assert_eq!((held.holds[0].amount, held.holds[0].due_ms), (2_000 * ONE, t + 2 * DAY));
    assert_eq!(held.holds[0].end_ms, t + 9 * DAY);
    // Before it is due: still past the window.
    assert_eq!(w.refused(&send(big.clone(), &p()).co(&b()), t + 2 * DAY - 1), Reject::field(codes::OVER_WINDOW, 2, 0));
    // Due: the batch uses the hold, counts nothing and writes no
    // MoneySpend; W pays the sum and each output is credited.
    let before = w.balance(&w.w);
    assert!(!w.ok(&send(big, &p()).co(&b()), t + 2 * DAY));
    assert_eq!(before - w.balance(&w.w), 2_000 * ONE);
    for i in 1..=8u8 {
        assert_eq!(w.balance(&[0x40 + i; 20]), 250 * ONE, "output {i}");
    }
    assert_eq!(w.holds(), None, "the hold is used and the record deleted");
    assert_eq!(w.money_spend(), typed::MoneySpend::default());
    // Within the window a batch writes MoneySpend once, with its sum: 600
    // of the 1,000, and 402 more is past it.
    let t2 = t + 2 * DAY + 1;
    assert!(!w.ok(&send(batch_of(3, 200 * ONE), &p()).co(&b()), t2));
    assert_eq!((w.money_spend().used, w.money_spend().at_ms), (600 * ONE, t2));
    assert_eq!(w.refused(&send(batch_of(2, 201 * ONE), &p()).co(&b()), t2), Reject::field(codes::OVER_WINDOW, 2, 0));
}

#[test]
fn payments_within_the_window_count_and_refill() {
    let mut w = signed_up17();
    let t = T0 + 10;
    assert!(!w.ok(&send(pay(600 * ONE), &p()).co(&b()), t));
    assert_eq!((w.money_spend().used, w.money_spend().at_ms), (600 * ONE, t));
    assert_eq!(w.refused(&send(pay(500 * ONE), &p()).co(&b()), t), Reject::field(codes::OVER_WINDOW, 2, 0));
    assert!(!w.ok(&send(pay(400 * ONE), &p()).co(&b()), t));
    // Half a day later, half the window has come back.
    assert!(!w.ok(&send(pay(500 * ONE), &p()).co(&b()), t + DAY / 2));
    // An EVERYDAY payment, P alone within the bucket, counts nothing here.
    let used = w.money_spend().used;
    assert!(w.ok(&send(pay(ONE), &p()), t + DAY / 2 + 1));
    assert_eq!(w.money_spend().used, used);
}

#[test]
fn the_stop_rule_cancels_holds_and_tips_from_the_safety_bucket() {
    let mut w = signed_up17();
    let t = T0 + 10;
    let (a, c) = (pay(2_000 * ONE), pay(3_000 * ONE));
    assert!(!w.ok(&send(hold(&a), &p()).co(&b()), t));
    assert!(!w.ok(&send(hold(&c), &p()).co(&b()), t));
    let ids: Vec<B32> = w.holds().unwrap().holds.iter().map(|h| h.hold_id).collect();
    // B alone meets STOP: one hold cancelled, on lane 8, with a tip from the
    // safety bucket (10 a day at a limit of 100).
    let tip = ONE / 1_000_000;
    assert!(!w.ok(&send(cancel_hold(ids[0]), &b()).lane(8).tip(tip), t + 1));
    assert_eq!(w.holds().unwrap().holds.len(), 1);
    let ms = w.money_spend();
    assert_eq!((ms.used, ms.safety_used), (0, tip * u128::from(w.max_work)));
    // An unknown hold: 0x0433.
    assert_eq!(w.refused(&send(cancel_hold(ids[0]), &b()).lane(8), t + 2), Reject::new(codes::NO_SUCH_HOLD));
    // All of them, then none to cancel.
    assert!(!w.ok(&send(cancel_hold(ZERO32), &b()).lane(8), t + 3));
    assert_eq!(w.holds(), None);
    assert_eq!(w.refused(&send(cancel_hold(ZERO32), &b()).lane(8), t + 4), Reject::new(codes::NO_SUCH_HOLD));
    // The bucket's edge, on wallets that used none of it: a tip of
    // dailyLimit / 10 in all fits exactly; one base unit more per unit of
    // work is past it, 0x042F naming header field 15.
    let fresh = || {
        let mut f = signed_up17();
        f.max_work = 2_000_000;
        f
    };
    let (mut at_edge, mut past) = (fresh(), fresh());
    let safety = chain_tx::holds::safety_size(at_edge.rec().policy.daily_limit);
    assert_eq!(safety, 10 * ONE);
    let edge = tip_for(&at_edge, safety);
    at_edge.ok(&send(lock(LOCK), &b()).lane(8).tip(edge), t + 5);
    assert_eq!(at_edge.money_spend().safety_used, safety, "the whole bucket, exactly");
    let over = send(lock(LOCK), &b()).lane(8).tip(edge + 1);
    assert_eq!(past.refused(&over, t + 5), Reject::header(codes::OVER_WINDOW, 15));
    // A helper never moves money: R's lock carries no tip.
    assert_eq!(w.refused(&send(lock(LOCK), &r()).lane(8).tip(tip), t + 5), Reject::header(codes::TIP_NEEDS_MONEY, 15));
}

/// P and R meet STOP (ANY [B, ALL [P, R]]), but R is a helper and a
/// helper signs only HELPER_OPS, which PAYMENT_HOLD (0x0142) is not: their
/// CANCEL is refused 0x0205 naming R's entry, on nonceLane 8 or not, and
/// the hold stays.
#[test]
fn a_cancel_by_p_and_the_helper_r_is_refused_at_rs_entry() {
    let mut w = signed_up17();
    let t = T0 + 10;
    assert!(!w.ok(&send(hold(&pay(2_000 * ONE)), &p()).co(&b()), t));
    let id = w.holds().unwrap().holds[0].hold_id;
    assert!(!wr::HELPER_OPS.contains(&codes_op::PAYMENT_HOLD));
    let by_stop = send(cancel_hold(id), &p()).co(&r());
    let refused = Reject::signatures(codes::KEY_NOT_BOUND, 2);
    assert_eq!(w.refused(&by_stop.clone().lane(8), t + 1), refused);
    assert_eq!(w.refused(&by_stop, t + 1), refused);
    assert_eq!(w.holds().unwrap().holds.len(), 1, "the hold stays");
}

#[test]
fn holds_refused_by_their_rules() {
    let mut w = signed_up17();
    let t = T0 + 10;
    // An operation that is no payment: 0x0432 naming field 2.
    assert_eq!(w.refused(&send(hold(&lock(LOCK)), &p()).co(&b()), t), Reject::field(codes::NOT_A_PAYMENT, 2, 0));
    // A hold needs MONEY: P alone is short.
    assert_eq!(w.refused(&send(hold(&pay(2_000 * ONE)), &p()), t), threshold());
    // Four live holds, then a fifth: 0x0430.
    for i in 1..=4u128 {
        assert!(!w.ok(&send(hold(&pay(i * 1_000 * ONE)), &p()).co(&b()), t));
    }
    assert_eq!(w.refused(&send(hold(&pay(5_000 * ONE)), &p()).co(&b()), t), Reject::new(codes::HOLD_FULL));
    // Past the holds' end they are dead: a fifth fits.
    assert!(!w.ok(&send(hold(&pay(5_000 * ONE)), &p()).co(&b()), t + 9 * DAY));
    assert_eq!(w.holds().unwrap().holds.len(), 1, "the dead ones dropped");
}

/// Rule version 17's rules with the bridge open as rule version 18 opens
/// it (`Rules::into_bridge_preview`).
fn rules18() -> Rules {
    rules17().into_bridge_preview()
}

/// BRIDGE_REFUND returns a transfer's amount to its holder, no payment, so
/// step 9 counts nothing for it and never refuses it 0x0432 (P61 "Delayed
/// large payments" and the reference's NOT_PAYMENTS;
/// `holds::count`'s arm). W has an EVERYDAY rule. A refund is POLICY for a
/// wallet with a policy (`wallet_rules::CLASSES`), so P alone is short; P
/// with B passes steps 8 and 9 with the window untouched, and the handler
/// finds no transfer 1 (0x1002 naming body field 1). A hold of one is no
/// payment either, 0x0432 naming field 2, where a BRIDGE_LOCK, which counts
/// its amount, is held.
#[test]
fn a_bridge_refund_counts_nothing_in_the_window() {
    let mut w = signed_up17();
    w.rules = rules18();
    assert!(w.rules.payments_held() && w.rules.runs(codes_op::BRIDGE_REFUND, 1));
    let t = T0 + 10;
    let refund = Op::BridgeRefund(chain_tx::bridge_ops::BridgeRefund { n: 1 });
    let before = w.money_spend();
    assert_eq!(w.refused(&send(refund.clone(), &p()), t), threshold());
    let out = w.go(&send(refund.clone(), &p()).co(&b()), t);
    assert!(matches!(out, Out::Ran(codes::NOT_FOUND, d, _) if d == 1 << 16), "{out:?}");
    assert_eq!((w.money_spend(), w.holds()), (before, None), "nothing counted");
    assert_eq!(w.refused(&send(hold(&refund), &p()).co(&b()), t + 1), Reject::field(codes::NOT_A_PAYMENT, 2, 0));
    let bridge_lock = Op::BridgeLock(chain_tx::bridge_ops::BridgeLock {
        line_id: [3; 32],
        amount: 2_000 * ONE,
        recipient: address_word(&TO),
    });
    w.ok(&send(hold(&bridge_lock), &p()).co(&b()), t + 2);
    assert_eq!(w.holds().unwrap().holds.len(), 1, "a lock is a payment, and held");
}

/// The default wallet with no EVERYDAY rule: MONEY and STOP as they were,
/// so its holds keep their stamp.
fn without_everyday(limit: u128) -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![member(&p(), MEMBER_WALLET), member(&b(), MEMBER_WALLET), member(&r(), MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), m(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::STOP, vec![m(1), m(0), m(2), all(&[1, 2]), any(&[0, 3])]),
        ],
        limit,
        7,
    )
}

#[test]
fn a_hold_outlives_the_everyday_rule_and_still_cancels() {
    let mut w = signed_up17();
    let t = T0 + 10;
    assert!(!w.ok(&send(hold(&pay(2_000 * ONE)), &p()).co(&b()), t));
    assert!(!w.ok(&send(hold(&pay(3_000 * ONE)), &p()).co(&b()), t));
    let ids: Vec<B32> = w.holds().unwrap().holds.iter().map(|h| h.hold_id).collect();
    // P and B take the EVERYDAY rule away; MONEY and STOP stay, and so does
    // the holds' stamp. Once the change is in force the holds are live.
    let bare = without_everyday(100 * ONE);
    assert_eq!(chain_tx::holds::stamp(&bare), chain_tx::holds::stamp(&w.rec().policy));
    assert!(!w.ok(&send(Op::PolicySet2(bare.clone()), &p()).co(&b()), t + 1));
    let settled = t + 1 + w.rules.policy_delay_ms;
    assert_eq!(wallet::in_force(&w.s, &w.w, settled).unwrap().unwrap().policy, bare);
    // A new hold needs the rule: 0x0432 naming field 1.
    let more = send(hold(&pay(4_000 * ONE)), &p()).co(&b());
    assert_eq!(w.refused(&more, settled), Reject::field(codes::NOT_A_PAYMENT, 1, 0));
    // B alone meets STOP: one live hold cancelled, then the other.
    assert!(!w.ok(&send(cancel_hold(ids[0]), &b()).lane(8), settled));
    let left: Vec<B32> = w.holds().unwrap().holds.iter().map(|h| h.hold_id).collect();
    assert_eq!(left, vec![ids[1]]);
    assert_eq!(w.refused(&send(cancel_hold(ids[0]), &b()).lane(8), settled + 1), Reject::new(codes::NO_SUCH_HOLD));
    assert!(!w.ok(&send(cancel_hold(ZERO32), &b()).lane(8), settled + 2));
    assert_eq!(w.holds(), None);
    // None left, and no EVERYDAY rule: 0x0433, not 0x0432.
    assert_eq!(w.refused(&send(cancel_hold(ZERO32), &b()).lane(8), settled + 3), Reject::new(codes::NO_SUCH_HOLD));
}

#[test]
fn a_wallet_with_no_policy_has_no_hold_to_cancel() {
    let mut w = World::new(p().address());
    w.rules = rules17();
    let t = T0 + 10;
    // A CANCEL: no live hold, 0x0433, for every holdId.
    assert_eq!(w.refused(&send(cancel_hold(ZERO32), &p()), t), Reject::new(codes::NO_SUCH_HOLD));
    assert_eq!(w.refused(&send(cancel_hold([7; 32]), &p()), t), Reject::new(codes::NO_SUCH_HOLD));
    // A HOLD: no EVERYDAY rule, 0x0432 naming field 1.
    assert_eq!(w.refused(&send(hold(&pay(2_000 * ONE)), &p()), t), Reject::field(codes::NOT_A_PAYMENT, 1, 0));
}

#[test]
fn moneyspend_is_read_only_where_it_counts() {
    let mut w = signed_up17();
    let t = T0 + 10;
    let spend = keys::money_spend(&address_word(&w.w));
    // A payment under MONEY counts in the window: W's MoneySpend is read.
    let money = send(pay(600 * ONE), &p()).co(&b());
    assert!(w.reads(&money, t).contains(&spend));
    assert!(!w.ok(&money, t));
    // An EVERYDAY payment, an untipped lock and a HOLD count nothing in it,
    // and don't read it.
    assert!(!w.reads(&send(pay(ONE), &p()), t + 1).contains(&spend));
    assert!(!w.reads(&send(lock(LOCK), &b()).lane(8), t + 1).contains(&spend));
    let held = send(hold(&pay(2_000 * ONE)), &p()).co(&b());
    assert!(!w.reads(&held, t + 1).contains(&spend));
    assert!(!w.ok(&held, t + 1));
    // Nor does an untipped CANCEL; a tipped one counts its tip in the
    // safety bucket, and reads it.
    let id = w.holds().unwrap().holds[0].hold_id;
    assert!(!w.reads(&send(cancel_hold(id), &b()).lane(8), t + 2).contains(&spend));
    assert!(w.reads(&send(cancel_hold(id), &b()).lane(8).tip(ONE / 1_000_000), t + 2).contains(&spend));
}

#[test]
fn rule_version_9s_rules_delay_nothing() {
    let mut w = signed_up();
    money::credit(&mut w.s, HolderKind::Address, &address_word(&w.w), &w.rules.currency_asset, 10_000 * ONE).unwrap();
    assert!(!w.ok(&send(pay(2_000 * ONE), &p()).co(&b()), T0 + 10));
    assert_eq!(w.money_spend(), typed::MoneySpend::default());
}

/// The default wallet with a stricter STOP rule: P and B together, where B
/// alone or P and the contact met it.
fn stricter_stop(limit: u128) -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![member(&p(), MEMBER_WALLET), member(&b(), MEMBER_WALLET), member(&r(), MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), m(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, vec![m(0), m(1), all(&[0, 1])]),
        ],
        limit,
        7,
    )
}

#[test]
fn a_change_of_who_meets_stop_waits_even_when_stricter() {
    // Rule version 9: the stricter STOP rule is in force at once.
    let mut w9 = signed_up();
    assert!(!w9.ok(&send(Op::PolicySet2(stricter_stop(100 * ONE)), &p()).co(&b()), T0 + 10));
    assert_eq!((w9.rec().seq, w9.rec().pending), (1, None));
    // Rule version 17: it waits policyDelayMs, and B alone still stops it.
    let mut w = signed_up17();
    let t = T0 + 10;
    assert!(!w.ok(&send(Op::PolicySet2(stricter_stop(100 * ONE)), &p()).co(&b()), t));
    let rec = w.rec();
    let pending = rec.pending.as_ref().map(|x| (x.kind, x.applies_at_ms));
    assert_eq!((rec.seq, pending), (0, Some((1, t + w.rules.policy_delay_ms))));
    assert!(!w.ok(&send(cancel(CANCEL_WEAKENING), &b()), t + 1));
    // A lower limit leaves who meets STOP as it was: at once.
    assert!(!w.ok(&send(Op::PolicySet2(default_policy(&p(), 50 * ONE)), &p()).co(&b()), t + 2));
    assert_eq!((w.rec().policy.daily_limit, w.rec().pending), (50 * ONE, None));
}

#[test]
fn without_everyday_a_stricter_stop_is_in_force_at_once() {
    // A wallet with no EVERYDAY rule makes no holds, so the wait doesn't
    // apply: under rule version 17 the stricter STOP rule (P and B, where
    // B alone or P and the contact met it) is in force at once, as before.
    let mut w = World::new(p().address());
    w.rules = rules17();
    let first = send(Op::PolicySet2(without_everyday(100 * ONE)), &p()).new_signer(&b()).new_signer(&r());
    assert!(!w.ok(&first, T0));
    let stricter = WalletPolicy::from_rules(
        vec![member(&p(), MEMBER_WALLET), member(&b(), MEMBER_WALLET), member(&r(), MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), m(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::STOP, vec![m(0), m(1), all(&[0, 1])]),
        ],
        100 * ONE,
        7,
    );
    assert!(!chain_tx::holds::holds_wallet(&stricter) && !chain_tx::holds::holds_wallet(&w.rec().policy));
    assert!(chain_tx::holds::stop_changes(&w.rec().policy, &stricter), "who meets STOP changes");
    assert!(!w.ok(&send(Op::PolicySet2(stricter.clone()), &p()).co(&b()), T0 + 10));
    assert_eq!((w.rec().seq, w.rec().pending, w.rec().policy), (1, None, stricter));
}

#[test]
fn a_recoverys_stop_tips_only_without_its_starters() {
    let mut w = signed_up17();
    let t = T0 + 10;
    fn starters_of(w: &World) -> typed::PendingStarters {
        typed::get::<typed::PendingStarters, _>(&w.s, &keys::pending_starters(&address_word(&w.w))).unwrap()
    }
    // B alone starts a recovery to the new phone: PendingStarters names B.
    assert!(!w.ok(&send(recovery(default_policy(&q(), 100 * ONE), &[1]), &b()).new_signer(&q()), t));
    let ps = starters_of(&w);
    assert_eq!((ps.applies_at_ms, ps.starters), (t + 7 * DAY, vec![b().address()]));
    // B's own stop may not tip from the safety bucket.
    let tip = ONE / 1_000_000;
    assert_eq!(
        w.refused(&send(cancel(CANCEL_RECOVERY), &b()).lane(8).tip(tip), t + 1),
        Reject::header(codes::TIP_NEEDS_MONEY, 15)
    );
    // P and the contact stop it with a tip from the bucket, and its
    // starters go with it.
    assert!(!w.ok(&send(cancel(CANCEL_RECOVERY), &p()).co(&r()).lane(8).tip(tip), t + 1));
    assert_eq!(w.money_spend().safety_used, tip * u128::from(w.max_work));
    assert_eq!(starters_of(&w), typed::PendingStarters::default());
    assert_eq!(w.rec().pending, None);
}

/// From rule version 17 a RECOVERY_START at opVersion 2 writes W's
/// PendingStarters, and step 9's bound counts its bytes (the price table's
/// RECOVERY_START row, "the bound adds PendingStarters' 114 + 20 x
/// starters bytes"; the records' sizes, 134 for one starter and 154 for
/// two). Against the same recovery under rule version 9's rules, the
/// section closed, the least maxWork rises by exactly 134 x stateRuPerByte
/// for the contact R alone and 154 x stateRuPerByte for B and R, beside
/// entry 0's Receivable check, 3,700 from rule version 17, neither R's key
/// nor B's being W's own. At that least maxWork the recovery runs, and
/// PendingStarters names its starters in member order.
#[test]
fn a_recoverys_starters_raise_its_least_max_work() {
    let t = T0 + 10;
    let to = || default_policy(&p(), 50 * ONE);
    let by_r = send(recovery(to(), &[2]), &r());
    let by_b_and_r = send(recovery(to(), &[1, 2]), &b()).co(&r());
    for (x, bytes, starters) in
        [(by_r, 134, vec![r().address()]), (by_b_and_r, 154, vec![b().address(), r().address()])]
    {
        let (mut before, mut after) = (signed_up(), signed_up17());
        let rate = u64::from(after.rules.state_ru_per_byte);
        assert_eq!(rate, u64::from(before.rules.state_ru_per_byte));
        let least = after.least_charged(&x, t);
        assert_eq!(least - before.least_charged(&x, t), 3_700 + bytes * rate, "{starters:?}");
        after.max_work = least;
        assert!(matches!(after.go_charged(&x, t), Out::Ran(0, 0, _)), "{starters:?}");
        let ps = typed::get::<typed::PendingStarters, _>(&after.s, &keys::pending_starters(&address_word(&after.w)));
        assert_eq!(ps.unwrap().starters, starters);
    }
}

#[test]
fn hold_end_takes_an_ended_hold_out() {
    let mut w = signed_up17();
    let t = T0 + 10;
    assert!(!w.ok(&send(hold(&pay(2_000 * ONE)), &p()).co(&b()), t));
    let h = w.holds().unwrap().holds[0].clone();
    let it = chain_exec::holds::hold_end_item(&w.w, &h.hold_id, h.end_ms);
    let cur = w.rules.currency_asset;
    chain_exec::items::run_item(&mut w.s, &it, h.end_ms - 1, &cur).unwrap();
    assert!(w.holds().is_some(), "not before its end");
    chain_exec::items::run_item(&mut w.s, &it, h.end_ms, &cur).unwrap();
    assert_eq!(w.holds(), None);
}

#[test]
fn a_hold_queues_its_hold_end_item() {
    use chain_state::queue;
    let mut w = signed_up17();
    let t = T0 + 10;
    let before = queue::head(&w.s, queue::EXPIRY).unwrap().pending;
    assert!(!w.ok(&send(hold(&pay(2_000 * ONE)), &p()).co(&b()), t));
    let h = w.holds().unwrap().holds[0].clone();
    // One more item in queue 1, last in its end's day: HOLD_END, due at the
    // end, W's address word, the holdId and endMs.
    assert_eq!(queue::head(&w.s, queue::EXPIRY).unwrap().pending, before + 1);
    let bucket = h.end_ms / queue::BUCKET_MS;
    let seq = queue::bucket_count(&w.s, queue::EXPIRY, bucket).unwrap() - 1;
    let data = [&h.hold_id[..], &h.end_ms.to_be_bytes()[..]].concat();
    assert_eq!(data.len(), chain_tx::holds::HOLD_END_DATA_BYTES);
    let want =
        queue::Item { kind: chain_tx::holds::HOLD_END, due_time: h.end_ms, object_ref: address_word(&w.w), data };
    assert_eq!(queue::item(&w.s, queue::EXPIRY, bucket, seq).unwrap(), want);
}

impl World {
    /// As `go` for one that must succeed: its opWork, as the meter counted
    /// it.
    fn op_work(&mut self, x: &Send, t: u64) -> u64 {
        let bytes = self.bytes(x, t);
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = tx::admit_signed_at(&self.s, &bytes, &self.rules, &block, &Native).unwrap();
        let params = Params::new(self.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        match tx::execute_signed(&self.s, &env, &a, &signers.cosigners).unwrap() {
            TxOutcome::Executed(e) if e.code == 0 => {
                self.s.apply(&e.diff).unwrap();
                *self.nonces.entry((x.principal, x.lane)).or_insert(0) += 1;
                e.op_work
            }
            other => panic!("not a success: {other:?}"),
        }
    }
}

#[test]
fn the_meter_counts_the_sections_reads_and_hashes() {
    use chain_tx::holds::{hold_id_work, stamp_work};
    let t = T0 + 10;
    let payment = pay(500 * ONE);
    let mut w9 = signed_up();
    money::credit(&mut w9.s, HolderKind::Address, &address_word(&w9.w), &w9.rules.currency_asset, 10_000 * ONE)
        .unwrap();
    let before = w9.op_work(&send(payment.clone(), &p()).co(&b()), t);
    let mut w = signed_up17();
    let pol = w.rec().policy;
    // A payment of W under MONEY: MoneySpend and HeldPayments read, the
    // stamp and its holdId hashed.
    let after = w.op_work(&send(payment.clone(), &p()).co(&b()), t);
    let body = body_of(&payment).len() as u64;
    assert_eq!(after - before, 2 * 3_700 + stamp_work(&pol) + hold_id_work(body));
    // A HOLD over a CANCEL: two reads more, HOLD_END's prepayment and the
    // holdId.
    let held = pay(2_000 * ONE);
    let hold_work = w.op_work(&send(hold(&held), &p()).co(&b()), t + 1);
    let id = w.holds().unwrap().holds[0].hold_id;
    let cancel_work = w.op_work(&send(cancel_hold(id), &p()).co(&b()), t + 2);
    assert_eq!(hold_work - cancel_work, 2 * 3_700 + 8_700 + hold_id_work(body_of(&held).len() as u64));
    // A tipped transaction under MONEY that is no payment: MoneySpend's read.
    let (x, y) = (pay(2_100 * ONE), pay(2_200 * ONE));
    w.op_work(&send(hold(&x), &p()).co(&b()), t + 3);
    w.op_work(&send(hold(&y), &p()).co(&b()), t + 3);
    let ids: Vec<B32> = w.holds().unwrap().holds.iter().map(|h| h.hold_id).collect();
    let plain = w.op_work(&send(cancel_hold(ids[0]), &p()).co(&b()), t + 4);
    let tipped = w.op_work(&send(cancel_hold(ids[1]), &p()).co(&b()).tip(1), t + 5);
    assert_eq!(tipped - plain, 3_700);
    assert_eq!(w.money_spend().at_ms, t + 5, "the tip counted in the window");
}

// A tip counts only where its charge falls on W (P61 1.29: step 9's item
// 1, the draft rules, the payer paragraph,
// lines 28196-28221, the safety exception, lines 28331-28356
// at draft C, and the price row, line 28418; the reference's
// `holds.tipped_step`). W's own unsponsored
// transaction counts it in step 9; another principal's counts it once fee
// coverage has chosen W to pay (`holds::foreign_tip`), with the count of a
// payment W's step made, in one write; a sponsor's counts nowhere. Signers
// that don't meet MONEY tip only on W's own unsponsored stop, cancel or
// lock, from the safety bucket.

impl World {
    /// `charged_raw` for `x` at maxWork `max_work`, the world's own kept:
    /// the run, or the refusal.
    fn charged_at(&mut self, x: &Send, t: u64, max_work: u64) -> Result<tx::Executed, Reject> {
        let keep = std::mem::replace(&mut self.max_work, max_work);
        let out = self.charged_raw(&self.bytes(x, t), t);
        self.max_work = keep;
        match out? {
            TxOutcome::Executed(e) => Ok(e),
            TxOutcome::Inadmissible(r) => Err(r),
        }
    }

    /// The least maxWork step 9 admits `x` at through the fee step, by
    /// bisection up to the world's own maxWork, which is kept; below it
    /// 0x1009 naming maxWork and nothing else.
    fn least_within(&mut self, x: &Send, t: u64) -> u64 {
        let (mut lo, mut hi) = (1u64, self.max_work);
        assert!(self.charged_at(x, t, hi).is_ok(), "admitted at maxWork {hi}");
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.charged_at(x, t, mid) {
                Ok(_) => hi = mid,
                Err(r) => {
                    assert_eq!(r, Reject::header(codes::WORK_EXHAUSTED, 14), "maxWork {mid}");
                    lo = mid + 1;
                }
            }
        }
        lo
    }

    /// W's MoneySpend set to `used` in the window at `t`.
    fn spend_at(&mut self, used: u128, t: u64) {
        let ms = typed::MoneySpend { used, at_ms: t, ..typed::MoneySpend::default() };
        typed::put(&mut self.s, &keys::money_spend(&address_word(&self.w)), &ms).unwrap();
    }

    /// W's window and safety bucket both full at `t`: the MoneySpend set.
    fn full_at(&mut self, t: u64) -> typed::MoneySpend {
        let limit = self.rec().policy.daily_limit;
        let ms = typed::MoneySpend {
            used: self.window(),
            at_ms: t,
            safety_used: chain_tx::holds::safety_size(limit),
            safety_at_ms: t,
        };
        typed::put(&mut self.s, &keys::money_spend(&address_word(&self.w)), &ms).unwrap();
        ms
    }

    /// W's window at its daily limit, `holds::window_size`.
    fn window(&self) -> u128 {
        chain_tx::holds::window_size(self.rec().policy.daily_limit, &self.rules)
    }

    /// X's balance set to `amount`.
    fn fund_x(&mut self, amount: u128) {
        let k = keys::balance(HolderKind::Principal, &X, &self.rules.currency_asset);
        typed::put(&mut self.s, &k, &chain_exec::typed::Balance { amount }).unwrap();
    }

    /// The sponsor's allowance for W's transfers and locks that pays
    /// failures and tips (flags 5), `total` its caps and its day's cap: its
    /// id.
    fn tipping_allowance(&mut self, total: u128) -> B32 {
        use chain_tx::sponsor::{flags, FeeSponsorSet};
        let mut ops = vec![codes_op::BALANCE_TRANSFER, wr::WALLET_LOCK];
        ops.sort_unstable();
        self.set_allowance(FeeSponsorSet {
            beneficiaries: vec![address_member(&self.w)],
            ops,
            per_action_cap: total,
            per_beneficiary_cap: 0,
            total_cap: total,
            per_beneficiary_day_cap: total,
            per_beneficiary_day_fail_cap: total,
            flags: flags::COVERS_FAILURES | flags::ALLOWS_TIPS,
            expires_at: T0 + 30 * DAY,
        })
    }
}

/// `signed_up17` with X, an identity of W's with no policy, as `joined`,
/// and maxWork 2,000,000, which divides the window.
fn joined17() -> World {
    let mut w = signed_up17();
    let pr = Principal { kind: 1, status: 1, anchor: w.w, ..Principal::default() };
    typed::put(&mut w.s, &keys::principal(&X), &pr).unwrap();
    membership::bind(&mut w.s, &X, &w.w, membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
    w.max_work = 2_000_000;
    w
}

/// The tipPerRu whose count at the world's maxWork is `count`, exactly.
fn tip_for(w: &World, count: u128) -> u128 {
    let mw = u128::from(w.max_work);
    assert_eq!(count % mw, 0, "{count} is a whole tip at maxWork {mw}");
    count / mw
}

/// X's profile edit from version `v` by P and B, who meet W's MONEY, with
/// a tip.
fn x_edit(v: u32, tip: u128) -> Send {
    send(profile_op(v, 1 + v as u8), &p()).co(&b()).for_principal(X).tip(tip)
}

/// W pays X's fee when X holds nothing: X's tipped profile edit by MONEY's
/// signers counts its tip once in W's window, a whole window's worth fits,
/// and one base unit more does not, 0x042F naming header field 15, free.
/// Its tip costs one MoneySpend read in the meter and the read and 150
/// bytes in step 9's bound, once (vectors-holds.json identityTipFallsToW at
/// the reference: wPaysWindow, wPaysOverWindow,
/// wPaysHalfWindowPlusOne).
#[test]
fn a_tip_that_falls_on_w_counts_once_in_ws_window() {
    let t = T0 + 10;
    let mut w = joined17();
    let q = w.window();
    let tip = tip_for(&w, q);
    let s = u64::from(w.rules.state_ru_per_byte);
    let read = chain_tx::work::COLD_PRESENT_READ;
    let plain = w.charged_at(&x_edit(0, 0), t, w.max_work).expect("admitted");
    let tipped = w.charged_at(&x_edit(0, tip), t, w.max_work).expect("admitted");
    assert_eq!(tipped.op_work - plain.op_work, read, "one read in the meter");
    let rise = w.least_within(&x_edit(0, tip), t) - w.least_within(&x_edit(0, 0), t);
    assert_eq!(rise, read + chain_tx::holds::MONEY_SPEND_STATE_BYTES * s, "the read and 150 bytes in the bound");
    assert_eq!(w.go_charged(&x_edit(0, tip), t), Out::Ran(0, 0, false));
    assert_eq!((w.money_spend().used, w.money_spend().at_ms), (q, t), "the tip once");
    // One base unit past the window.
    let mut v = joined17();
    v.spend_at(1, t);
    assert_eq!(v.go_charged(&x_edit(0, tip), t), Out::Refused(Reject::header(codes::OVER_WINDOW, 15)));
    assert_eq!(v.money_spend().used, 1, "nothing counted");
    // Half the window and one more, twice: the second is refused.
    let mut u = joined17();
    let half = tip_for(&u, q / 2) + 1;
    assert_eq!(u.go_charged(&x_edit(0, half), t), Out::Ran(0, 0, false));
    assert_eq!(u.go_charged(&x_edit(1, half), t), Out::Refused(Reject::header(codes::OVER_WINDOW, 15)));
    assert_eq!(u.money_spend().used, half * u128::from(u.max_work));
}

/// X pays its own tipped fee: W's window and safety bucket are not touched,
/// even when full, and the tip costs W nothing in the meter or step 9's
/// bound (vectors-holds.json identityTipFallsToW:
/// pPaysWindowFull, pPaysOverWindow).
#[test]
fn a_tip_x_pays_leaves_ws_window_alone() {
    let t = T0 + 10;
    let mut w = joined17();
    w.fund_x(50 * ONE);
    let q = w.window();
    let full = w.full_at(t);
    let tip = tip_for(&w, q);
    let plain = w.charged_at(&x_edit(0, 0), t, w.max_work).expect("admitted");
    let tipped = w.charged_at(&x_edit(0, tip), t, w.max_work).expect("admitted");
    assert_eq!(tipped.op_work, plain.op_work, "no read");
    assert_eq!(w.least_within(&x_edit(0, tip), t), w.least_within(&x_edit(0, 0), t), "nothing in the bound");
    assert_eq!(w.go_charged(&x_edit(0, tip), t), Out::Ran(0, 0, false));
    assert_eq!(w.money_spend(), full, "W's MoneySpend as it was");
    let over = tip_for(&w, 2 * q);
    assert_eq!(w.go_charged(&x_edit(1, over), t), Out::Ran(0, 0, false));
    assert_eq!(w.money_spend(), full, "a tip past W's window, X's to pay");
}

/// A tip by signers that don't meet MONEY on X's transaction counts in
/// neither W's window nor its safety bucket, so it is refused 0x0213 naming
/// header field 15, free, whoever pays: the phone's profile edit for X, and
/// B's PAYMENT_HOLD CANCEL for X on nonceLane 8, a stop that would tip
/// from the safety bucket on W's own transaction (vectors-holds.json
/// identityTipFallsToW: pPaysSignersMissMoney,
/// wPaysSignersMissMoney, pTransactionSafetyTipWithoutMoney). The stop is
/// a PAYMENT_HOLD CANCEL because a WALLET_LOCK at a principal other than
/// zero is refused 0x020C naming header field 2 (1.29's header row 2),
/// before any tip rule. MoneySpend stays as it was. Untipped, B's cancel for X
/// cancels W's hold.
#[test]
fn a_tip_without_money_on_xs_transaction_is_refused() {
    let t = T0 + 10;
    let tip = ONE / 1_000_000;
    let edit = send(profile_op(0, 1), &p()).for_principal(X).tip(tip);
    let cancel_for_x = |tip: u128| send(cancel_hold(ZERO32), &b()).for_principal(X).lane(8).tip(tip);
    for x_funded in [true, false] {
        let mut w = joined17();
        if x_funded {
            w.fund_x(50 * ONE);
        }
        assert!(!w.ok(&send(hold(&pay(2_000 * ONE)), &p()).co(&b()), t));
        assert_eq!(w.go_charged(&edit, t), Out::Refused(tip_fault()), "the phone's edit, X funded: {x_funded}");
        assert_eq!(w.go_charged(&cancel_for_x(tip), t), Out::Refused(tip_fault()), "B's cancel, X funded: {x_funded}");
        assert_eq!(w.money_spend(), typed::MoneySpend::default(), "X funded: {x_funded}");
        assert_eq!(w.holds().map(|h| h.holds.len()), Some(1), "X funded: {x_funded}");
        assert!(matches!(w.go_charged(&cancel_for_x(0), t), Out::Ran(0, 0, _)), "untipped, X funded: {x_funded}");
        assert_eq!(w.holds(), None, "X funded: {x_funded}");
    }
}

/// A pause alone of champion C, a CHAMPION_UPDATE naming `paused` and
/// nothing else: class STOP (`wr::wallet_op`). No Champion record exists
/// here, so a pause that runs fails its handler's first check, 0x100F.
fn pause() -> Op {
    use chain_tx::champions::{ChampionUpdate, UPDATE_PAUSED};
    Op::ChampionUpdate(ChampionUpdate {
        champion: [0xc5; 32],
        fields: UPDATE_PAUSED,
        paused: 1,
        ..ChampionUpdate::default()
    })
}

/// `w` with the champions opened over its rules
/// (`chain_tx::champions::open`), as rule version 17's definition opens
/// them.
fn with_champions(mut w: World) -> World {
    let mut d = Definition::of(&w.rules);
    chain_tx::champions::open(&mut d);
    w.rules.define(&d);
    assert!(w.rules.champions() && w.rules.payments_held());
    w
}

/// A pause's principal is never zero (0x020C naming header field 2), so
/// its tip never counts in W's safety bucket, and it is none of the stop,
/// cancel and lock that may tip from it: its tip needs MONEY. Under the
/// default wallet B alone meets STOP and not MONEY: B's tipped pause for X
/// is refused 0x0213 naming header field 15, on lane 0 and on lane 8, and
/// nothing is counted; untipped, it runs to its handler. Under the
/// two-signer wallet P and B together meet STOP and MONEY: their pause for
/// X tips, and the tip, which falls on W, counts in W's window. One base
/// unit per RU past the window is refused 0x042F naming header field 15;
/// the whole window runs ("Delayed large payments: rule version 17",
/// the draft rules).
#[test]
fn a_pause_for_an_identity_tips_only_under_money() {
    let t = T0 + 10;
    let tip = ONE / 1_000_000;
    let mut w = with_champions(joined17());
    let at_zero = send(pause(), &b()).lane(8).tip(tip);
    assert_eq!(w.go_charged(&at_zero, t), Out::Refused(Reject::header(codes::PRE_IDENTITY_OP, 2)));
    for lane in [0, 8] {
        let by_b = send(pause(), &b()).for_principal(X).lane(lane).tip(tip);
        assert_eq!(w.go_charged(&by_b, t), Out::Refused(tip_fault()), "B's tipped pause on lane {lane}");
    }
    assert_eq!(w.money_spend(), typed::MoneySpend::default());
    let untipped = w.go_charged(&send(pause(), &b()).for_principal(X).lane(8), t);
    assert!(matches!(untipped, Out::Ran(c, _, _) if c == codes::TARGET_INACTIVE), "{untipped:?}");
    // P and B under the two-signer wallet, X holding nothing, so X's fee
    // falls on W.
    let mut v = World::new(p().address());
    v.rules = rules17();
    assert!(!v.ok(&send(Op::PolicySet2(two_signer_policy()), &p()).new_signer(&b()), T0));
    let pr = Principal { kind: 1, status: 1, anchor: v.w, ..Principal::default() };
    typed::put(&mut v.s, &keys::principal(&X), &pr).unwrap();
    membership::bind(&mut v.s, &X, &v.w, membership::VIA_JOINED, 0, 1, v.rules.ptdh()).unwrap();
    let mut v = with_champions(v);
    v.max_work = 2_000_000;
    set_balance(&mut v, 11_000 * ONE);
    let q = v.window();
    let by_pb = |tip: u128| send(pause(), &p()).co(&b()).for_principal(X).tip(tip);
    let over = v.go_charged(&by_pb(tip_for(&v, q) + 1), t);
    assert_eq!(over, Out::Refused(Reject::header(codes::OVER_WINDOW, 15)), "one past the window");
    let whole = v.go_charged(&by_pb(tip_for(&v, q)), t);
    assert!(matches!(whole, Out::Ran(c, _, _) if c == codes::TARGET_INACTIVE), "{whole:?}");
}

/// An ESCROW_CREATE in `currency` at `t`, `amount` its initial amount and
/// twice that its target, paid to one address and released by another: a
/// window that counted the target would count double.
fn escrow_create(currency: B32, amount: u128, t: u64) -> Op {
    use chain_tx::escrow::{controller, template, EscrowCreate, EscrowPayout};
    Op::EscrowCreate(Box::new(EscrowCreate {
        template: template::CONTROLLED,
        asset_id: currency,
        target: 2 * amount,
        initial_amount: amount,
        controller_kind: controller::ADDRESS,
        controller: address_word(&[0x55; 20]),
        deadline: t + DAY,
        payouts: vec![EscrowPayout { rank: 0, payee: [0x44; 20], amount: 2 * amount }],
        ..EscrowCreate::default()
    }))
}

/// From rule version 17 an ESCROW_CREATE in the currency counts its
/// `initialAmount` (field 4) in W's window, and an ESCROW_FUND of an
/// Escrow in it its `amount` (field 2), under MONEY alone. Under EVERYDAY
/// each is a payment from the bucket and counts in no window. P alone
/// creates with 40: nothing counted. P and B create with 500, then fund
/// 20: 520 used. P alone funds 10: still 520. A create by P and B one base
/// unit past what is left of the window is refused 0x042F naming field 4
/// ("Delayed large payments: rule version 17", "What counts",
/// the draft rules, lines 28095-28096, and 1.33 at :17469-17471).
#[test]
fn an_escrow_counts_in_the_window_only_under_money() {
    let t = T0 + 10;
    let mut w = signed_up17();
    w.rules = chain_tx::escrow::opened(w.rules.clone(), false);
    assert!(w.rules.payments_held());
    let cur = w.rules.currency_asset;
    let id = [0x5e; 32];
    let escrow = typed::Escrow {
        template: 1,
        funder: w.w,
        controller_kind: 2,
        controller: address_word(&[0x44; 20]),
        asset_id: cur,
        target: 50 * ONE,
        status: 1,
        deadline: t + 30 * DAY,
        refund_to: w.w,
        ..typed::Escrow::default()
    };
    typed::put(&mut w.s, &keys::escrow(&id), &escrow).unwrap();
    let fund = |amount| Op::EscrowFund(chain_tx::escrow::EscrowFund { escrow_id: id, amount });
    w.ok(&send(escrow_create(cur, 40 * ONE, t), &p()), t);
    assert_eq!(w.money_spend(), typed::MoneySpend::default(), "EVERYDAY's create: in no window");
    w.ok(&send(escrow_create(cur, 500 * ONE, t), &p()).co(&b()), t);
    assert_eq!(w.money_spend().used, 500 * ONE);
    w.ok(&send(fund(20 * ONE), &p()).co(&b()), t);
    assert_eq!(w.money_spend().used, 520 * ONE);
    w.ok(&send(fund(10 * ONE), &p()), t);
    assert_eq!(w.money_spend().used, 520 * ONE, "EVERYDAY's fund: in no window");
    let left = w.window() - 520 * ONE;
    let over = send(escrow_create(cur, left + 1, t), &p()).co(&b());
    assert_eq!(w.refused(&over, t), Reject::field(codes::OVER_WINDOW, 4, 0));
    assert_eq!(w.money_spend().used, 520 * ONE);
}

/// The fee sponsors' FEE_SPONSOR_SET for transfers to TO, `total_cap` in
/// the allowance.
fn sponsor_set(total_cap: u128) -> Op {
    Op::FeeSponsorSet(Box::new(chain_tx::sponsor::FeeSponsorSet {
        beneficiaries: vec![address_member(&TO)],
        ops: vec![codes_op::BALANCE_TRANSFER],
        per_action_cap: ONE,
        per_beneficiary_cap: 0,
        total_cap,
        per_beneficiary_day_cap: 0,
        per_beneficiary_day_fail_cap: 0,
        flags: 0,
        expires_at: T0 + 30 * DAY,
    }))
}

/// From rule version 17 FEE_SPONSOR_SET, class MONEY, which W funds whole,
/// counts its `totalCap` (field 5) in W's window in a wallet with an
/// EVERYDAY rule; a wallet with none keeps no window. Under the default
/// wallet P and B's set one base unit past the window is refused 0x042F
/// naming field 5, and one of 300 runs: 300 used. Under the same wallet
/// without its EVERYDAY rule, the same daily limit, P and B's set past
/// the window runs and nothing is counted ("Delayed large payments: rule
/// version 17", "What counts", the draft rules, line 28097,
/// and 1.34 at :18063-18064).
#[test]
fn a_sponsor_sets_total_cap_counts_only_with_an_everyday_rule() {
    let t = T0 + 10;
    let mut w = signed_up17();
    w.rules = chain_tx::sponsor::opened(w.rules.clone(), true);
    assert!(w.rules.payments_held());
    let q = w.window();
    let by_pb = |total_cap| send(sponsor_set(total_cap), &p()).co(&b());
    assert_eq!(w.refused(&by_pb(q + 1), t), Reject::field(codes::OVER_WINDOW, 5, 0));
    w.ok(&by_pb(300 * ONE), t);
    assert_eq!(w.money_spend().used, 300 * ONE);
    let mut v = World::new(p().address());
    v.rules = w.rules.clone();
    money::credit(&mut v.s, HolderKind::Address, &address_word(&v.w), &v.rules.currency_asset, 10_000 * ONE).unwrap();
    let first = send(Op::PolicySet2(without_everyday(100 * ONE)), &p()).new_signer(&b()).new_signer(&r());
    assert!(!v.ok(&first, T0));
    assert_eq!(v.window(), q, "the same daily limit");
    v.ok(&by_pb(q + 1), t);
    assert_eq!(v.money_spend(), typed::MoneySpend::default());
}

/// A payment c with a tip, both in W's window in one check and one write:
/// W's own, and X's when its fee falls on W (X holding c alone). c and the
/// tip that fill the window fit; one base unit more is 0x042F naming the
/// payment's field, body field 2. When X pays its fee, W's window takes c
/// alone (vectors-holds.json paymentAndTipOneWrite:
/// ownWithinWindow, ownOverWindowOnSum, identityFeeOnWWithinWindow,
/// identityFeeOnWOverWindowOnSum, identityPaysPaymentAlone).
#[test]
fn a_payment_and_its_tip_count_together_in_one_write() {
    let t = T0 + 10;
    let c = ONE;
    let pay_by = |tip: u128, principal: B32| send(pay(c), &p()).co(&b()).for_principal(principal).tip(tip);
    for principal in [ZERO32, X] {
        let world = || {
            let mut w = joined17();
            w.fund_x(c);
            w
        };
        let mut w = world();
        let tip = tip_for(&w, w.window() - c);
        assert_eq!(w.go_charged(&pay_by(tip, principal), t), Out::Ran(0, 0, false), "{principal:?}");
        assert_eq!((w.money_spend().used, w.money_spend().at_ms), (w.window(), t), "c and the tip, once");
        let mut v = world();
        v.spend_at(1, t);
        let over = v.go_charged(&pay_by(tip, principal), t);
        assert_eq!(over, Out::Refused(Reject::field(codes::OVER_WINDOW, 2, 0)), "{principal:?}");
        assert_eq!(v.money_spend().used, 1, "nothing counted");
    }
    let mut w = joined17();
    w.fund_x(c + 50 * ONE);
    let tip = tip_for(&w, w.window() - c);
    assert_eq!(w.go_charged(&pay_by(tip, X), t), Out::Ran(0, 0, false));
    assert_eq!(w.money_spend().used, c, "X pays: c alone");
}

/// `sponsored_world` under rule version 17's rules, W holding 10,000, and
/// maxWork 2,000,000, which divides the window.
fn sponsored17() -> World {
    holds_open(sponsored_world(10_000 * ONE))
}

/// `sponsored17` on the two-signer wallet, before the contact, whose STOP
/// rule is MONEY's, ALL [P, B]; and the policy a recovery to the new phone
/// sets.
fn sponsored_two_signer17() -> (World, WalletPolicy) {
    let (w, to_q) = two_signer_world();
    (holds_open(sponsored_from(w, 10_000 * ONE)), to_q)
}

/// `w` with payments held, as rule version 17 runs them, and maxWork
/// 2,000,000.
fn holds_open(mut w: World) -> World {
    let mut d = Definition::of(&w.rules);
    chain_tx::holds::open(&mut d);
    w.rules.define(&d);
    assert!(w.rules.payments_held());
    w.max_work = 2_000_000;
    w
}

/// `x` in fee mode `mode`: 1 under allowance `id`, 2 approved by the
/// sponsor.
fn sponsored_in(x: Send, mode: u8, id: B32) -> Send {
    match mode {
        1 => x.sponsored(id),
        _ => x.approved_by(&sponsor_key()),
    }
}

/// A sponsored tip at principal zero counts nowhere, in fee modes 1 and 2:
/// P and B, who meet MONEY, lock W with a whole window's tip, W's window
/// and safety bucket full, and it runs with MoneySpend as it was, no read
/// in the meter and nothing in step 9's bound (vectors-holds.json
/// sponsoredTipNotCounted: mode1WindowFull,
/// mode2WindowFull). W's sponsored payment c with a tip, its window
/// holding all but c, fits, and the window takes c alone.
#[test]
fn a_sponsored_tip_counts_in_no_window() {
    let t = T0 + 10;
    let c = ONE;
    for mode in [1, 2] {
        let mut w = sponsored17();
        let id = w.tipping_allowance(10 * ONE);
        let tip = tip_for(&w, w.window());
        let lock_by = |tip: u128| sponsored_in(send(lock(LOCK), &p()).co(&b()).tip(tip), mode, id);
        let full = w.full_at(t);
        let plain = w.charged_at(&lock_by(0), t, w.max_work).expect("admitted");
        let tipped = w.charged_at(&lock_by(tip), t, w.max_work).expect("admitted");
        assert_eq!(tipped.op_work, plain.op_work, "mode {mode}: no read");
        let least = w.least_within(&lock_by(tip), t);
        assert_eq!(least, w.least_within(&lock_by(0), t), "mode {mode}: nothing in the bound");
        assert!(matches!(w.go_charged(&lock_by(tip), t), Out::Ran(0, 0, _)), "mode {mode}");
        assert_eq!(w.money_spend(), full, "mode {mode}: MoneySpend as it was");
        let mut v = sponsored17();
        let id = v.tipping_allowance(10 * ONE);
        let q = v.window();
        v.spend_at(q - c, t);
        let x = sponsored_in(send(pay(c), &p()).co(&b()).tip(1), mode, id);
        assert!(matches!(v.go_charged(&x, t), Out::Ran(0, 0, _)), "mode {mode}: the payment");
        assert_eq!(v.money_spend().used, q, "mode {mode}: c alone");
    }
}

/// A sponsored tip by signers that don't meet MONEY: B alone locks W at
/// principal zero on nonceLane 8 with a tip, in fee modes 1 and 2. The tip
/// would count in neither W's window nor its safety bucket, so it is
/// refused 0x0213 naming header field 15, free, and MoneySpend stays as it
/// was (vectors-holds.json sponsoredTipNotCounted:
/// mode1SafetyTipWithoutMoney, mode2SafetyTipWithoutMoney). Unsponsored,
/// the same lock tips from the safety bucket.
#[test]
fn a_sponsored_tip_without_money_is_refused() {
    let t = T0 + 10;
    let tip = ONE / 1_000_000;
    let mut w = sponsored17();
    let id = w.tipping_allowance(10 * ONE);
    for mode in [1, 2] {
        let x = sponsored_in(send(lock(LOCK), &b()).lane(8).tip(tip), mode, id);
        assert_eq!(w.go_charged(&x, t), Out::Refused(tip_fault()), "mode {mode}");
        assert_eq!(w.money_spend(), typed::MoneySpend::default(), "mode {mode}");
    }
    assert!(matches!(w.go_charged(&send(lock(LOCK), &b()).lane(8).tip(tip), t), Out::Ran(0, 0, _)));
    assert_eq!(w.money_spend().safety_used, tip * u128::from(w.max_work), "W's own: the safety bucket");
}

/// The [16] floor's case (3.2; vectors-holds.json identityTipFallsToW at
/// the reference, floor settlementRequestAt51, which checks it under
/// [17]'s floor, 5,990,000). At stateRuPerByte 51 and maxTxWork 5,980,000,
/// [16]'s floor, X's tipped transaction by MONEY's signers whose
/// fee falls on W is admitted at maxTxWork and refused one under its least
/// maxWork, and the tip raises the least by exactly one MoneySpend read and
/// its 150 bytes: 11,350. [11]'s worst SETTLEMENT_REQUEST signed by such a
/// wallet, its bound built from sizes at their most
/// (`ROW11_MIN_TX_WORK_BASE` and 1,509 x stateRuPerByte), with entry 0's
/// Receivable check and that rise, is 5,975,413, within the floor.
#[test]
fn the_floors_tipped_case_counts_one_read() {
    use chain_tx::rules::{ROW11_MIN_TX_WORK_BASE, ROW7_MIN_TX_WORK_PER_STATE_RU};
    let t = T0 + 10;
    let mut w = joined17();
    w.rules.state_ru_per_byte = 51;
    w.rules.max_tx_work = 5_980_000;
    w.max_work = w.rules.max_tx_work;
    let s = u64::from(w.rules.state_ru_per_byte);
    let least = w.least_within(&x_edit(0, 1), t);
    let below = w.charged_at(&x_edit(0, 1), t, least - 1).map(|_| ());
    assert_eq!(below, Err(Reject::header(codes::WORK_EXHAUSTED, 14)), "refused at {}", least - 1);
    assert!(w.charged_at(&x_edit(0, 1), t, w.rules.max_tx_work).is_ok(), "admitted at maxTxWork");
    let rise = least - w.least_within(&x_edit(0, 0), t);
    assert_eq!(rise, 11_350);
    assert_eq!(rise, chain_tx::work::COLD_PRESENT_READ + chain_tx::holds::MONEY_SPEND_STATE_BYTES * s);
    let worst = ROW11_MIN_TX_WORK_BASE + ROW7_MIN_TX_WORK_PER_STATE_RU * s + chain_tx::work::COLD_PRESENT_READ + rise;
    assert_eq!(worst, 5_975_413);
    assert!(worst <= w.rules.holds_min_max_tx_work(), "within the floor");
}

// Step 9's bound for PAYMENT_HOLD by principal (P61, delayed large
// payments): the admission opWork counts a wallet's envelope, 12,200 at
// principal zero and 22,000 for a wallet of p (the draft rules lines
// 28387-28389). So for a wallet of p HOLD's is
// 58,540 and holdIdWork in place of 48,740 and holdIdWork, and CANCEL's
// 42,440 in place of 32,640 (lines 28414-28415), and step 9
// requires it (5.4, lines 42702-42704). X is an identity of
// W's with no policy, and P and B, who meet W's MONEY, sign at principal
// zero and for X alike, so nothing else in the bound differs: X's least
// maxWork is principal zero's and 9,800.

/// A wallet of p's envelope over principal zero's.
const P_OVER_ZERO: u64 = chain_tx::holds::ENVELOPE_P_RU - chain_tx::holds::ENVELOPE_ZERO_RU;

impl World {
    /// `x` admitted at maxWork `bound` and refused one under it, 0x1009
    /// naming maxWork. When not, the message gives step 9's least maxWork
    /// for `x`, found by bisection.
    fn bound_is(&mut self, x: &Send, t: u64, bound: u64, what: &str) {
        let at = self.charged_at(x, t, bound).map(|_| ());
        let under = self.charged_at(x, t, bound - 1).map(|_| ());
        if at.is_err() || under != Err(Reject::header(codes::WORK_EXHAUSTED, 14)) {
            let least = self.least_within(x, t);
            panic!("{what}: at {bound} {at:?}, at {} {under:?}; step 9's least maxWork is {least}", bound - 1);
        }
    }

    /// W's hold of `held` by P and B, for `principal`, run: its holdId.
    fn held_for(&mut self, held: &Op, principal: B32, t: u64) -> B32 {
        let x = send(hold(held), &p()).co(&b()).for_principal(principal);
        assert!(matches!(self.go_charged(&x, t), Out::Ran(0, 0, _)), "the hold");
        let holds = self.holds().expect("a hold").holds;
        assert_eq!(holds.len(), 1);
        holds[0].hold_id
    }
}

/// X's HOLD is admitted at principal zero's least maxWork and 9,800, and
/// refused one under it, 0x1009 naming maxWork.
#[test]
fn a_hold_for_a_wallet_of_p_counts_its_envelope_in_step_9() {
    assert_eq!(P_OVER_ZERO, 9_800);
    let t = T0 + 10;
    let big = pay(2_000 * ONE);
    let zero = joined17().least_within(&send(hold(&big), &p()).co(&b()), t);
    let for_x = send(hold(&big), &p()).co(&b()).for_principal(X);
    joined17().bound_is(&for_x, t, zero + P_OVER_ZERO, "X's HOLD");
}

/// X's CANCEL of its hold is admitted at principal zero's least maxWork
/// for the same CANCEL and 9,800, and refused one under it, 0x1009 naming
/// maxWork.
#[test]
fn a_cancel_for_a_wallet_of_p_counts_its_envelope_in_step_9() {
    let t = T0 + 10;
    let big = pay(2_000 * ONE);
    let mut w0 = joined17();
    let id0 = w0.held_for(&big, ZERO32, t);
    let zero = w0.least_within(&send(cancel_hold(id0), &p()).co(&b()), t + 1);
    let mut wx = joined17();
    let idx = wx.held_for(&big, X, t);
    let for_x = send(cancel_hold(idx), &p()).co(&b()).for_principal(X);
    wx.bound_is(&for_x, t + 1, zero + P_OVER_ZERO, "X's CANCEL");
}

/// W's HOLD at principal zero: admitted at its least maxWork and refused
/// one under it, 0x1009 naming maxWork.
#[test]
fn a_hold_at_principal_zero_keeps_its_step_9_bound() {
    let t = T0 + 10;
    let at_zero = send(hold(&pay(2_000 * ONE)), &p()).co(&b());
    let mut w = joined17();
    let least = w.least_within(&at_zero, t);
    w.bound_is(&at_zero, t, least, "W's HOLD at principal zero");
}

/// W's CANCEL at principal zero: admitted at its least maxWork and refused
/// one under it, 0x1009 naming maxWork.
#[test]
fn a_cancel_at_principal_zero_keeps_its_step_9_bound() {
    let t = T0 + 10;
    let mut w = joined17();
    let id = w.held_for(&pay(2_000 * ONE), ZERO32, t);
    let at_zero = send(cancel_hold(id), &p()).co(&b());
    let least = w.least_within(&at_zero, t + 1);
    w.bound_is(&at_zero, t + 1, least, "W's CANCEL at principal zero");
}

/// Where W's window is checked, when fee coverage fails too or W covers
/// the fee, and the field it names (vectors-holds.json windowCheckPlace at
/// the reference; its ownTipAloneOverWindow and ownHeldSendTipOverWindow
/// are not run here). A payment's c, on any
/// principal's transaction, and a tip on W's own, are checked at signer
/// resolution, before fee coverage; a tip on another principal's
/// transaction that falls on W is checked once fee coverage has chosen W,
/// right after it. W holds 1 base unit, under any reservation; X holds
/// nothing, so X's fee falls on W.
/// - W's own payment and a tip of one per RU: filling the window, fee
///   coverage refuses it, 0x0305 (ownWithinWindowFeeShort); one base unit
///   more, the window does, 0x042F naming body field 2
///   (ownOverWindowFeeShort).
/// - X's profile edit with a tip one past the window: fee coverage first,
///   0x0305 (foreignTipOverWindowWShort); W funded, 0x042F naming header
///   field 15 (foreignTipOverWindowWCovers).
/// - X's payment alone, with no tip: one past the window, 0x042F naming
///   body field 2, before fee coverage (identityPaymentOverWindowFeeShort); the window's worth,
///   fee coverage, 0x0305 (identityPaymentWithinWindowFeeShort).
/// - W funded, where the field named turns on whether the window counted
///   a payment's c: X's payment of the window's worth with a tip of one
///   per RU, the tip checked on top of c, 0x042F naming body field 2
///   (identityPaymentTipOverWindowWCovers); X's send of its due hold of
///   5,000 with a tip one past the window, which counts no c, 0x042F
///   naming header field 15, and the hold stays
///   (identityHeldSendTipOverWindowWCovers).
///
/// Nothing is counted.
#[test]
fn the_window_and_fee_coverage_both_failing() {
    let t = T0 + 10;
    let code = |o: Out| match o {
        Out::Refused(r) => r.code,
        other => panic!("not refused: {other:?}"),
    };
    let over_c = Out::Refused(Reject::field(codes::OVER_WINDOW, 2, 0));
    let mut w = joined17();
    let q = w.window();
    let mw = u128::from(w.max_work);
    let tip = tip_for(&w, mw);
    set_balance(&mut w, 1);
    let own = |c: u128| send(pay(c), &p()).co(&b()).tip(tip);
    assert_eq!(code(w.go_charged(&own(q - mw), t)), codes::FEE_UNCOVERED, "W's own, within: fee coverage");
    assert_eq!(w.go_charged(&own(q - mw + 1), t), over_c, "W's own, over: the window first");
    let xs = x_edit(0, tip_for(&w, q) + 1);
    assert_eq!(code(w.go_charged(&xs, t)), codes::FEE_UNCOVERED, "X's tip on W: fee coverage first");
    set_balance(&mut w, 11_000 * ONE);
    assert_eq!(w.go_charged(&xs, t), Out::Refused(Reject::header(codes::OVER_WINDOW, 15)), "W covers: the window");
    set_balance(&mut w, 1);
    let xpay = |c: u128| send(pay(c), &p()).co(&b()).for_principal(X);
    assert_eq!(w.go_charged(&xpay(q + 1), t), over_c, "X's payment, over: the window before fee coverage");
    assert_eq!(code(w.go_charged(&xpay(q), t)), codes::FEE_UNCOVERED, "X's payment, within: fee coverage");
    set_balance(&mut w, 11_000 * ONE);
    assert_eq!(w.go_charged(&xpay(q).tip(tip), t), over_c, "W covers, c counted: the payment's field");
    let big = pay(5_000 * ONE);
    let hold_x = send(hold(&big), &p()).co(&b()).for_principal(X);
    assert!(matches!(w.go_charged(&hold_x, t), Out::Ran(0, 0, _)), "X's hold");
    let held = w.holds();
    assert_eq!(held.as_ref().map(|h| h.holds.len()), Some(1));
    let send_x = send(big, &p()).co(&b()).for_principal(X).tip(tip_for(&w, q) + 1);
    let over_tip = Out::Refused(Reject::header(codes::OVER_WINDOW, 15));
    assert_eq!(w.go_charged(&send_x, t + 2 * DAY), over_tip, "W covers, a held send: header field 15");
    assert_eq!(w.holds(), held, "the hold stays");
    assert_eq!(w.money_spend(), typed::MoneySpend::default(), "nothing counted");
}

// Who pays a tip decides whether it counts, on an identity's held send and
// under a sponsor (vectors-holds.json, its figures:
// a window of 1,000 at a daily limit of 100, a safety bucket of 10, a hold
// of 5,000). When X pays, or a sponsor does, the tip counts in neither of
// W's buckets and costs no MoneySpend read.

/// `sponsored17` with X, an identity of W's with no policy, as `joined`.
fn sponsored_joined17() -> World {
    let mut w = sponsored17();
    let pr = Principal { kind: 1, status: 1, anchor: w.w, ..Principal::default() };
    typed::put(&mut w.s, &keys::principal(&X), &pr).unwrap();
    membership::bind(&mut w.s, &X, &w.w, membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
    w
}

/// The PRINCIPAL beneficiary X.
fn x_member() -> chain_tx::wave_ops::Member {
    chain_tx::wave_ops::Member { kind: chain_tx::sponsor::member::PRINCIPAL, value: X }
}

impl World {
    /// The sponsor's allowance for `who`'s operations `ops` that pays
    /// failures and tips (flags 5), `total` its caps and its day's cap: its
    /// id.
    fn tips_allowance(&mut self, who: chain_tx::wave_ops::Member, mut ops: Vec<u16>, total: u128) -> B32 {
        use chain_tx::sponsor::{flags, FeeSponsorSet};
        ops.sort_unstable();
        self.set_allowance(FeeSponsorSet {
            beneficiaries: vec![who],
            ops,
            per_action_cap: total,
            per_beneficiary_cap: 0,
            total_cap: total,
            per_beneficiary_day_cap: total,
            per_beneficiary_day_fail_cap: total,
            flags: flags::COVERS_FAILURES | flags::ALLOWS_TIPS,
            expires_at: T0 + 30 * DAY,
        })
    }
}

/// X's send of its due hold of 5,000, X paying its fee and a whole
/// window's tip, W's window and safety bucket full: the hold is used, the
/// tip counts in neither, and MoneySpend stays as it was. The send reads
/// MoneySpend as any payment under MONEY does, and the tip adds no read and
/// nothing to step 9's bound (vectors-holds.json paymentAndTipOneWrite at
/// the reference: identityHeldSendIdentityPaysTip).
#[test]
fn xs_held_send_with_a_tip_x_pays_counts_nothing() {
    let t = T0 + 10;
    let due = t + 2 * DAY;
    let big = pay(5_000 * ONE);
    let mut w = joined17();
    w.fund_x(10_000 * ONE);
    let q = w.window();
    assert_eq!(q, 1_000 * ONE);
    let hold_x = send(hold(&big), &p()).co(&b()).for_principal(X);
    assert!(matches!(w.go_charged(&hold_x, t), Out::Ran(0, 0, _)), "X's hold");
    assert_eq!(w.holds().map(|h| h.holds.len()), Some(1));
    let full = w.full_at(due);
    let send_x = |tip: u128| send(big.clone(), &p()).co(&b()).for_principal(X).tip(tip);
    let tip = tip_for(&w, q);
    let plain = w.charged_at(&send_x(0), due, w.max_work).expect("admitted");
    let tipped = w.charged_at(&send_x(tip), due, w.max_work).expect("admitted");
    assert_eq!(tipped.op_work, plain.op_work, "the tip adds no read");
    assert_eq!(w.least_within(&send_x(tip), due), w.least_within(&send_x(0), due), "nor anything in the bound");
    assert!(matches!(w.go_charged(&send_x(tip), due), Out::Ran(0, 0, _)), "the held send");
    assert_eq!(w.holds(), None, "the hold is used");
    assert_eq!(w.money_spend(), full, "MoneySpend as it was");
}

/// A sponsored tip on X's transaction counts nowhere, in fee modes 1 and
/// 2: P and B, who meet MONEY, edit X's profile with a whole window's tip,
/// W's window and safety bucket full, and it runs with MoneySpend as it
/// was, no read in the meter and nothing in step 9's bound
/// (vectors-holds.json sponsoredTipNotCounted:
/// identityMode1WindowFull, identityMode2WindowFull).
#[test]
fn a_sponsored_tip_on_xs_transaction_counts_in_no_window() {
    let t = T0 + 10;
    for mode in [1, 2] {
        let mut w = sponsored_joined17();
        let id = w.tips_allowance(x_member(), vec![codes_op::PROFILE_REPLACE], 10 * ONE);
        let q = w.window();
        assert_eq!(q, 1_000 * ONE);
        let edit = |tip: u128| sponsored_in(x_edit(0, tip), mode, id);
        let tip = tip_for(&w, q);
        let full = w.full_at(t);
        let plain = w.charged_at(&edit(0), t, w.max_work).expect("admitted");
        let tipped = w.charged_at(&edit(tip), t, w.max_work).expect("admitted");
        assert_eq!(tipped.op_work, plain.op_work, "mode {mode}: no read");
        assert_eq!(w.least_within(&edit(tip), t), w.least_within(&edit(0), t), "mode {mode}: nothing in the bound");
        assert!(matches!(w.go_charged(&edit(tip), t), Out::Ran(0, 0, _)), "mode {mode}");
        assert_eq!(w.money_spend(), full, "mode {mode}: MoneySpend as it was");
    }
}

/// A sponsored stop of W's pending recovery, which B alone started, in fee
/// modes 1 and 2, with the safety bucket's worth of tip. On the two-signer
/// wallet, whose STOP rule is MONEY's, ALL [P, B], P and B meet STOP by the
/// minimal-set rule and MONEY, W's window and safety bucket full: it runs,
/// MoneySpend as it was, no read in the meter and nothing in step 9's
/// bound. On the default policy, whose STOP rule is ANY [B, ALL [P, R]], P
/// and B are not a minimal set (0x0212 naming the signature list); P and
/// the contact, who meet STOP but not MONEY and didn't start it, are
/// refused 0x0213 naming header field 15, free, before the starters are
/// read, MoneySpend as it was; unsponsored, the same stop tips from the
/// safety bucket (vectors-holds.json sponsoredTipNotCounted in
/// draft D: mode1RecoveryStopWithMoney, mode2RecoveryStopWithMoney,
/// mode1RecoveryStopWithoutMoney, mode2RecoveryStopWithoutMoney; the two
/// policies, the draft rules).
#[test]
fn a_sponsored_recovery_stop_tips_in_no_bucket() {
    let t = T0 + 10;
    let started = || {
        let mut w = sponsored17();
        let id = w.tips_allowance(address_member(&w.w), vec![codes_op::POLICY_CANCEL], 10 * ONE);
        assert!(!w.ok(&send(recovery(default_policy(&q(), 100 * ONE), &[1]), &b()).new_signer(&q()), t));
        assert!(w.rec().pending.is_some(), "a recovery waits");
        (w, id)
    };
    let stop_safety = |tip: u128| send(cancel(CANCEL_RECOVERY), &p()).co(&r()).lane(8).tip(tip);
    let stop_money = |tip: u128| send(cancel(CANCEL_RECOVERY), &p()).co(&b()).tip(tip);
    for mode in [1, 2] {
        let (mut w, to_q) = sponsored_two_signer17();
        let id = w.tips_allowance(address_member(&w.w), vec![codes_op::POLICY_CANCEL], 10 * ONE);
        assert!(!w.ok(&send(recovery(to_q, &[1]), &b()).new_signer(&q()), t));
        assert!(w.rec().pending.is_some(), "mode {mode}: a recovery waits");
        let safety = chain_tx::holds::safety_size(w.rec().policy.daily_limit);
        assert_eq!((w.window(), safety), (1_000 * ONE, 10 * ONE));
        let tip = tip_for(&w, safety);
        let by_money = |tip: u128| sponsored_in(stop_money(tip), mode, id);
        let full = w.full_at(t + 1);
        let plain = w.charged_at(&by_money(0), t + 1, w.max_work).expect("admitted");
        let tipped = w.charged_at(&by_money(tip), t + 1, w.max_work).expect("admitted");
        assert_eq!(tipped.op_work, plain.op_work, "mode {mode}: no read");
        let least = w.least_within(&by_money(tip), t + 1);
        assert_eq!(least, w.least_within(&by_money(0), t + 1), "mode {mode}: nothing in the bound");
        assert!(matches!(w.go_charged(&by_money(tip), t + 1), Out::Ran(0, 0, _)), "mode {mode}: with MONEY");
        assert_eq!(w.money_spend(), full, "mode {mode}: MoneySpend as it was");
        assert_eq!(w.rec().pending, None, "mode {mode}: stopped");
        let (mut v, id) = started();
        let not_minimal = v.charged_at(&sponsored_in(stop_money(tip), mode, id), t + 1, v.max_work).err();
        assert_eq!(not_minimal, Some(threshold()), "mode {mode}: P and B, not a minimal STOP set");
        let refused = v.go_charged(&sponsored_in(stop_safety(tip), mode, id), t + 1);
        assert_eq!(refused, Out::Refused(tip_fault()), "mode {mode}: without MONEY");
        assert_eq!(v.money_spend(), typed::MoneySpend::default(), "mode {mode}: MoneySpend as it was");
        assert!(v.rec().pending.is_some(), "mode {mode}: still waiting");
    }
    let (mut v, _) = started();
    let tip = tip_for(&v, chain_tx::holds::safety_size(v.rec().policy.daily_limit));
    assert!(matches!(v.go_charged(&stop_safety(tip), t + 1), Out::Ran(0, 0, _)), "unsponsored");
    assert_eq!(v.money_spend().safety_used, 10 * ONE, "the safety bucket, filled");
    assert_eq!(v.rec().pending, None);
}

/// Messaging devices (P61 "Messaging devices and records", rule version 18,
/// proposed; the draft rules), the
/// least maxWork a production signer meets: step 9's work bound for an
/// MLS_DEVICE_SET by the default passkey wallet W, bound to X, with its own
/// AccountPolicy (`joined`, under the rule set with `mls_devices::open`).
/// MLS_DEVICE_SET is POLICY ("Wallet classes", lines 26126-26142), so the
/// phone signs it with the backup: the bound is the admission opWork
/// (54,400), the phone's sigWork (135,000), the envelope's and the new
/// device record's state at 50 RU a byte ((236 + 3,399) x 50), W's policy
/// read at its maximum (48,240) and the backup's sigWork and two reads
/// (142,400): 561,790 admits and 561,789 is refused 0x1009, header field
/// 14. The phone alone is refused 0x0212.
#[test]
fn a_device_set_from_the_default_passkey_wallet_at_its_least_max_work() {
    let mut w = joined();
    let mut d = Definition::of(&w.rules);
    chain_tx::mls_devices::open(&mut d);
    w.rules.define(&d);
    let set = Op::MlsDeviceSet(chain_tx::mls_devices::MlsDeviceSet {
        key_id: [0x5a; 32],
        mls_sig_key: {
            let mut k = [0x66; 32];
            k[0] = 0x58;
            k
        },
        suites: vec![0x004E],
        last_resort_kp: vec![7; 100],
        inbox: vec![],
        expires_at: T0 + DAY,
        expected_version: 0,
    });
    let t = T0 + 10;
    let alone = send(set.clone(), &p()).for_principal(X);
    let both = send(set, &p()).co(&b()).for_principal(X);
    w.max_work = 561_789;
    assert_eq!(w.refused(&both, t), Reject::header(codes::WORK_EXHAUSTED, 14));
    w.max_work = 561_790;
    assert_eq!(w.refused(&alone, t), threshold(), "POLICY: the phone alone");
    assert!(matches!(w.go(&both, t), Out::Ran(..)), "admitted at 561,790");
}

/// Messaging devices: an identity's MLS_DEVICE_SET is signed by its POLICY
/// rule ("Wallet classes", the draft rules in
/// draft C: a device that reads the identity's private messages is a
/// right), from signed bytes to the device record. Identity X has three
/// bound wallets with no wallet policy of their own, A, B and C, and its
/// policy over them: POLICY any 2 of 3, MONEY all 3, as the section's
/// `identityClasses` vectors have it. A's set for X's session key is
/// refused 0x0212 naming the signature list alone, and with B and C, one
/// more than the rule needs; A with B writes the record, outside the fee
/// allowance. MLS_DEVICE_REMOVE has no class: A removes the record alone,
/// counted.
#[test]
fn an_identitys_device_set_is_signed_by_its_policy_rule() {
    let key = |n: &str| Key::Eth(Wallet::from_seed(format!("wallet rules: identity wallet {n}").as_bytes()));
    let (a, b, c) = (key("A"), key("B"), key("C"));
    let mut w = World::new(a.address());
    let mut d = Definition::of(&w.rules);
    chain_tx::mls_devices::open(&mut d);
    w.rules.define(&d);
    let pr = Principal { kind: 1, status: 1, anchor: a.address(), ..Principal::default() };
    typed::put(&mut w.s, &keys::principal(&X), &pr).unwrap();
    for k in [&a, &b, &c] {
        membership::bind(&mut w.s, &X, &k.address(), membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
        records::write(&mut w.s, &keys::receivable(&k.address()), vec![]).unwrap();
    }
    let two = vec![m(0), m(1), m(2), PolicyNode::new(node::AT_LEAST, vec![0, 1, 2], vec![2])];
    let policy = Policy::from_rules(
        vec![member(&a, MEMBER_WALLET), member(&b, MEMBER_WALLET), member(&c, MEMBER_WALLET)],
        vec![
            (class::MONEY, vec![m(0), m(1), m(2), all(&[0, 1, 2])]),
            (class::POLICY, two.clone()),
            (class::RECOVERY, two),
        ],
    );
    let rec = chain_exec::typed::AccountPolicy { policy, pending: None, seq: 0 };
    chain_exec::policy::put(&mut w.s, &X, &rec).unwrap();
    let t = T0 + 10;
    let (session, _) = auto_approve_key(&mut w, t);
    let set = Op::MlsDeviceSet(chain_tx::mls_devices::MlsDeviceSet {
        key_id: session.key_id(),
        mls_sig_key: {
            let mut k = [0x66; 32];
            k[0] = 0x58;
            k
        },
        suites: vec![0x004E],
        last_resort_kp: vec![7; 100],
        inbox: vec![],
        expires_at: t + DAY / 2,
        expected_version: 0,
    });
    let device = keys::mls_device(&X, &session.key_id());
    assert_eq!(w.refused(&send(set.clone(), &a).for_principal(X), t), threshold(), "POLICY: one wallet");
    let three = send(set.clone(), &a).co(&b).co(&c).for_principal(X);
    assert_eq!(w.refused(&three, t), threshold(), "one more than the POLICY rule needs");
    assert!(!records::exists(&w.s, &device).unwrap());
    assert_eq!(w.go(&send(set, &a).co(&b).for_principal(X), t), Out::Ran(0, 0, false), "two of three");
    assert!(records::exists(&w.s, &device).unwrap());
    let remove =
        Op::MlsDeviceRemove(chain_tx::mls_devices::MlsDeviceRemove { key_id: session.key_id(), expected_version: 1 });
    assert_eq!(w.go(&send(remove, &a).for_principal(X), t), Out::Ran(0, 0, true), "no class: one wallet");
    assert!(!records::exists(&w.s, &device).unwrap());
}
