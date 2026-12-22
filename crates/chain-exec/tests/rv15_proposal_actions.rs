//! Shared account rule changes by proposal, and member approvals (P61,
//! "Shared account rule changes by proposal, and member approvals: rule
//! version 15", proposed), from signed bytes to state with section 6's fee
//! step, under `Rules::proposal_actions_preview`: the table's rows through
//! rule version 15, at rule version 15, with proposalFormsFromRuleVersion
//! 15, as row 15's entry sets it. Later rows (rule version 17's co-signing
//! and the take-back that sticks) are not in it.
//! - twelve passkey members whose shared account's POLICY rule needs nine
//!   change its rules over two days, each approving from its own wallet
//!   with its phone and its recovery code;
//! - a recovery two members start, and its cancel by proposal over time,
//!   with a starter whose own rules name every other member's recovery
//!   code (the naming attack, which blocks no one), and a true double use
//!   of a held key refused 0x2217;
//! - a member with wallet rules approving a payment, and its execution;
//! - a payment across the switch to $6529: closed to its execution (0x2208,
//!   charged) and to approvals (0x010D at step 6, free), its status still
//!   OPEN, and taking both again under a definition its action passes;
//! - the held keys: refused while held, freed by a withdrawal, a plain
//!   member's address in another's rules refused 0x0205;
//! - the safety approval from a drained wallet: uncounted and below the
//!   reserve when it adds the member's approval, counted again once it
//!   would add nothing, once the waiting change is gone, and for a
//!   withdrawal; signers that meet STOP but not minimally refused 0x0212;
//! - a contact's key never approving S's recovery (0x0205 at its entry);
//! - a member's wallet record that can't be read (cut short, or past 4,020
//!   bytes though it decodes, at 4,021 and at 4,096): 0x0219 at step 9 of an
//!   approval, free, and 0x1002 at an execution, charged without that
//!   record's read; one of exactly 4,020 bytes read and charged in full;
//!   S's record that can't be read (cut short, or past 4,022 bytes though it
//!   decodes): 0x1002 at each handler, after a closed proposal's 0x2208 and
//!   before S's read is charged, and at step 9 nothing taken and nothing
//!   priced for S; one of exactly 4,022 bytes read and charged; a block
//!   holding such transactions still forms, and no proposal handler's
//!   result is an admission code;
//! - step 9's rule 3 walking the holders in ascending member index, a
//!   member's record read at most once across rules 2 and 3, and neither
//!   rule applied while S's record can't be read; step 9's charge when the
//!   proposal takes no approvals, the Proposal and the body's account's
//!   record when it reads;
//! - PROPOSAL_EXECUTE opVersion 1 charging 1.12's REP reads and their
//!   aliases (check 4) before the marks;
//! - the forms: CREATE opVersion 1 retired, opVersion 1 signed below the
//!   gate refused 0x2215, a schemaVersion 1 record closed;
//! - the rule set before the row unchanged: the new forms refused at step 1,
//!   CREATE opVersion 1 and an approval signed for an older rule version
//!   running as before.

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::handlers::proposal_actions as pa_exec;
use chain_exec::tdh::{HeldLists, Lists};
use chain_exec::typed::{
    self, AccountPolicy, ApprovalAt, ApprovalKeys, BindingScan, FeeSpend, IdentityImport, Meta, PendingPolicy,
    Principal, Proposal, Proposal2, ProposalActionRecord, RatingScan, RatingTotal, StoredProposal, TdhDay,
};
use chain_exec::wallet::{self, WalletPending, WalletRecord};
use chain_exec::{items, membership, money, nonce, policy, tx, Block, EntryOrdinal, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::state::{Entries, StateError, StateView, StateWrite};
use chain_state::{records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER};
use chain_tx::ids;
use chain_tx::ops::{
    BalanceTransfer, Op, PolicyCancel, ProposalApprove, ProposalCreate, ProposalExecute, RepRead, CANCEL_RECOVERY,
    RECIPIENT_ADDRESS,
};
use chain_tx::proposal_actions::{
    self as pa, Action, ProposalApprove3, ProposalCreate2, ProposalExecute3, ACT_APPROVE, ACT_CLOSE, ACT_WITHDRAW,
};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::{P256Wallet, Passkey, Wallet};
use chain_tx::wallet_rules::{Path, Verdict, WalletPolicy, SOLO_STOP_NONE, WALLET_POLICY_READ_MAX};
use std::cell::RefCell;

const NET: B32 = [0x7a; 32];
const S: B32 = [0x5a; 32];
const X: B32 = [0xa1; 32];
const T0: u64 = 1_800_000_000_000;
const DAY_MS: u64 = 86_400_000;
const DAY: u32 = 20_833;
const ONE: u128 = 1_000_000_000_000_000_000;
const TO: [u8; 20] = [0x5e; 20];
const WORK: u64 = 6_000_000;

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

/// A passkey-born member wallet at its phone's address, with the default
/// wallet rules over its phone P, its recovery code B and its contact R.
#[derive(Clone)]
struct Member {
    p: Key,
    b: Key,
    r: Key,
}

impl Member {
    fn w(&self) -> [u8; 20] {
        self.p.address()
    }
}

fn member(i: usize) -> Member {
    Member {
        p: Key::Pass(Passkey::new(format!("rv15 phone {i}").as_bytes(), "6529.io")),
        b: Key::Raw(P256Wallet::from_seed(format!("rv15 recovery code {i}").as_bytes())),
        r: Key::Eth(Wallet::from_seed(format!("rv15 contact {i}").as_bytes())),
    }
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
fn at_least(n: u8, k: u8) -> PolicyNode {
    PolicyNode::new(node::AT_LEAST, (0..n).collect(), vec![k])
}

/// The default wallet (1.29): MONEY ALL [P, B]; POLICY P with B or R;
/// RECOVERY ANY [B, R]; EVERYDAY P; STOP B, or P with R.
fn default_policy(p: &Key, b: &Key, r: &Key) -> WalletPolicy {
    let mk = |k: &Key, kind| PolicyMember { kind, id: address_word(&k.address()) };
    WalletPolicy::from_rules(
        vec![mk(p, MEMBER_WALLET), mk(b, MEMBER_WALLET), mk(r, MEMBER_HELPER)],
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

/// S's policy over `ws`: MONEY two members once T0 has passed (a time
/// node, so a proposal-mode rule), POLICY `k` of them, RECOVERY two.
fn s_policy(ws: &[[u8; 20]], k: u8) -> Policy {
    let n = ws.len() as u8;
    let members = ws.iter().map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(w) }).collect();
    let mut money: Vec<PolicyNode> = (0..n).map(m).collect();
    money.push(at_least(n, 2));
    money.push(PolicyNode::new(node::AFTER, vec![], (T0 - DAY_MS).to_be_bytes().to_vec()));
    money.push(all(&[n, n + 1]));
    let rule = |k: u8| -> Vec<PolicyNode> { (0..n).map(m).chain(std::iter::once(at_least(n, k))).collect() };
    Policy::from_rules(members, vec![(class::MONEY, money), (class::POLICY, rule(k)), (class::RECOVERY, rule(2))])
}

fn cur(r: &Rules) -> B32 {
    r.currency_asset
}

/// The rule set of the table's row before proposal actions' row, its
/// entries applied: rule version 14.
fn before_the_row() -> Rules {
    let mut r = Rules::v1(NET);
    for v in 1..pa::RULE_VERSION {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(p) = chain_tx::versions::entry_params(v) {
            r.apply_params(&p).unwrap();
        }
    }
    r
}

fn rv15() -> Rules {
    Rules::proposal_actions_preview(NET)
}

/// What step 9 and the handler made of a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Out {
    /// Executed: code, detail, and whether the charge counts against the
    /// fee allowance.
    Ran(u16, u32, bool),
    Refused(Reject),
}

/// A transaction to build: the operation, its wallet W (the header's
/// `keyId`), entry 0's key, its co-signers, lane, principal and the rule
/// version it is signed for.
#[derive(Clone)]
struct Tx {
    op: Op,
    w: [u8; 20],
    by: Key,
    cos: Vec<Key>,
    lane: u32,
    principal: B32,
    rv: u32,
    max_work: u64,
    tip: u128,
}

/// `rv` 0 signs for the rule version in force; `maxWork` 6,000,000 and
/// `maxFee` 10 coins; no tip.
fn tx(op: Op, w: [u8; 20], by: &Key) -> Tx {
    Tx { op, w, by: by.clone(), cos: vec![], lane: 0, principal: ZERO32, rv: 0, max_work: WORK, tip: 0 }
}

impl Tx {
    fn co(mut self, k: &Key) -> Tx {
        self.cos.push(k.clone());
        self
    }
    fn lane(mut self, lane: u32) -> Tx {
        self.lane = lane;
        self
    }
    fn principal(mut self, p: B32) -> Tx {
        self.principal = p;
        self
    }
    fn rv(mut self, rv: u32) -> Tx {
        self.rv = rv;
        self
    }
    fn max_work(mut self, max_work: u64) -> Tx {
        self.max_work = max_work;
        self
    }
    fn tip(mut self, tip_per_ru: u128) -> Tx {
        self.tip = tip_per_ru;
        self
    }
}

struct Chain {
    s: State,
    rules: Rules,
    held: HeldLists,
    /// The members, in S's policy's order, and a plain member's wallet.
    ms: Vec<Member>,
    /// The last executed transaction's meter: ruUsed, its opWork, and the
    /// envelope's and the handler's new state bytes.
    last: Meter,
}

/// What the meter counted for an executed transaction (5.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Meter {
    ru: u64,
    op_work: u64,
    envelope_bytes: u64,
    handler_bytes: u64,
}

impl Chain {
    /// S of the `ms` members, each with the default rules (or a plain
    /// wallet for `plain`), S's POLICY rule `k` of them; S holds 100, each
    /// member 1,000; the identity import done; TDH day DAY applied.
    fn new(rules: Rules, ms: Vec<Member>, plain: &[Wallet], k: u8) -> Chain {
        let mut s = State::new();
        let done = IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        let cur = cur(&rules);
        for x in &ms {
            wallet::put(&mut s, &x.w(), &WalletRecord::first(default_policy(&x.p, &x.b, &x.r)), false).unwrap();
            for k in [&x.p, &x.b, &x.r] {
                records::write(&mut s, &keys::receivable(&k.address()), vec![]).unwrap();
            }
            money::credit(&mut s, HolderKind::Address, &address_word(&x.w()), &cur, 1_000 * ONE).unwrap();
        }
        for w in plain {
            records::write(&mut s, &keys::receivable(&w.address()), vec![]).unwrap();
            money::credit(&mut s, HolderKind::Address, &w.key_id(), &cur, 1_000 * ONE).unwrap();
        }
        let mut ws: Vec<[u8; 20]> = ms.iter().map(Member::w).collect();
        ws.extend(plain.iter().map(Wallet::address));
        let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&S), &sp).unwrap();
        policy::put(&mut s, &S, &AccountPolicy { policy: s_policy(&ws, k), pending: None, seq: 0 }).unwrap();
        money::credit(&mut s, HolderKind::Principal, &S, &cur, 100 * ONE).unwrap();
        let mut held = HeldLists::new();
        let lists = held.insert_lists(DAY, Lists::default()).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
        let td = TdhDay { wallet_root: lists.wallet_root, ..TdhDay::default() };
        typed::put(&mut s, &keys::tdh_day(DAY), &td).unwrap();
        Chain { s, rules, held, ms, last: Meter::default() }
    }

    fn bytes(&self, x: &Tx, t: u64) -> (Vec<u8>, B32) {
        let shared = x.principal == S;
        let ns_key = if shared { ZERO32 } else { address_word(&x.w) };
        let n = nonce::expected(&self.s, &x.principal, &ns_key, x.lane).unwrap();
        let header = TxHeader {
            rule_version: if x.rv == 0 { self.rules.version } else { x.rv },
            principal: x.principal,
            key_type: x.by.key_type(),
            key_id: address_word(&x.w),
            nonce_lane: x.lane,
            nonce: n,
            not_before: t - 1_000,
            expires_at: t + 60_000,
            fee_mode: 3,
            max_fee: 10 * ONE,
            max_work: x.max_work,
            tip_per_ru: x.tip,
            ..TxHeader::default()
        };
        let mut st = SignedTx {
            network_id: NET,
            header,
            op_type: x.op.code(),
            op_version: x.op.version(),
            body: x.op.to_value(),
            signatures: vec![],
        };
        let id = st.tx_id().unwrap();
        let mut cos = x.cos.clone();
        cos.sort_by_key(Key::address);
        st.signatures =
            std::iter::once(x.by.entry(&id, 0)).chain(cos.iter().map(|k| k.entry(&id, ROLE_COSIGNER))).collect();
        (st.encode().unwrap(), id)
    }

    /// Steps 1 to 10 at block time `t` with section 6's fee step; an
    /// executed one's writes applied. The outcome and the txId.
    fn go(&mut self, x: &Tx, t: u64) -> (Out, B32) {
        let (bytes, id) = self.bytes(x, t);
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = match tx::admit_signed_at(&self.s, &bytes, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => return (Out::Refused(r), id),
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
        let env = Env { block, params: &params, tdh: &self.held, entry_ordinal: &EntryOrdinal::new() };
        match tx::execute_charged(&self.s, &env, &a, &signers.cosigners, &step).unwrap() {
            TxOutcome::Executed(e) => {
                assert!(e.ru_used <= x.max_work, "ruUsed {} past maxWork", e.ru_used);
                assert!(!admission_code(&self.rules, &a, e.code), "{:#06x}: a handler's admission code", e.code);
                self.last = Meter {
                    ru: e.ru_used,
                    op_work: e.op_work,
                    envelope_bytes: e.envelope_bytes,
                    handler_bytes: e.handler_bytes,
                };
                self.s.apply(&e.diff).unwrap();
                (Out::Ran(e.code, e.detail, signers.fee_allowance), id)
            }
            TxOutcome::Inadmissible(r) => (Out::Refused(r), id),
        }
    }

    fn ok(&mut self, x: &Tx, t: u64) -> B32 {
        match self.go(x, t) {
            (Out::Ran(0, 0, _), id) => id,
            (other, _) => panic!("not a success: {other:?}"),
        }
    }

    fn run(&mut self, x: &Tx, t: u64) -> Out {
        self.go(x, t).0
    }

    fn proposal(&self, id: &B32) -> Proposal2 {
        match pa_exec::read(&self.s, id).unwrap() {
            Some(StoredProposal::V2(p)) => p,
            other => panic!("no schemaVersion 2 proposal: {other:?}"),
        }
    }

    fn s_record(&self) -> AccountPolicy {
        policy::record(&self.s, &S).unwrap().unwrap()
    }

    fn balance(&self, w: &[u8; 20]) -> u128 {
        money::balance(&self.s, HolderKind::Address, &address_word(w), &cur(&self.rules)).unwrap()
    }

    /// The queue run at the end of the day `at` falls in, once its bucket
    /// has passed.
    fn queue_after(&mut self, at: u64) {
        let after = (at / chain_state::queue::BUCKET_MS + 1) * chain_state::queue::BUCKET_MS;
        let params = Params::new(self.rules.clone());
        let env = Env {
            block: Block { height: 99, time_ms: after },
            params: &params,
            tdh: &self.held,
            entry_ordinal: &EntryOrdinal::new(),
        };
        let mut s = std::mem::take(&mut self.s);
        items::run_queue(&mut s, &env, 64, 1_000_000).unwrap();
        self.s = s;
    }
}

/// Identity X with `w` its one wallet, funded.
fn bind_x(c: &mut Chain, w: &Wallet) {
    membership::bind(&mut c.s, &X, &w.address(), membership::VIA_JOINED, 0, 1, c.rules.ptdh()).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: w.address(), ..Principal::default() };
    typed::put(&mut c.s, &keys::principal(&X), &pr).unwrap();
    records::write(&mut c.s, &keys::receivable(&w.address()), vec![]).unwrap();
    let cur = cur(&c.rules);
    money::credit(&mut c.s, HolderKind::Address, &w.key_id(), &cur, 1_000 * ONE).unwrap();
}

/// A proposal's id from its CREATE's txId.
fn pid(tx_id: &B32) -> B32 {
    ids::object_id(tx_id, 0, ids::kind::PROPOSAL)
}

fn create(account: B32, expires_at: u64, action: Action) -> Op {
    Op::ProposalCreate2(Box::new(ProposalCreate2 { account, expires_at, action, creator_indices: vec![] }))
}

fn approve(id: B32, expires_at: u64, action: Action, act: u8) -> Op {
    Op::ProposalApprove3(Box::new(ProposalApprove3 { proposal_id: id, account: S, action, expires_at, act }))
}

fn execute(id: B32, pair: (u16, u16)) -> Op {
    Op::ProposalExecute3(ProposalExecute3 { proposal_id: id, op_type: pair.0, op_version: pair.1 })
}

fn cancel_recovery() -> Action {
    Action::PolicyCancel(PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 })
}

fn twelve() -> Vec<Member> {
    (0..12).map(member).collect()
}

/// A recovery waiting in S's record, as two members' direct RECOVERY_START
/// leaves it.
fn pending_recovery(c: &mut Chain, to: Policy, t: u64) {
    let mut rec = c.s_record();
    let applies_at_ms = t + c.rules.recovery_delay_ms;
    rec.pending = Some(PendingPolicy { kind: PendingPolicy::RECOVERY, policy: to, applies_at_ms });
    policy::put(&mut c.s, &S, &rec).unwrap();
}

/// Members `who` start S's recovery in direct mode with their recovery
/// codes (each meets its own RECOVERY rule alone), to `new`.
fn start_recovery(c: &mut Chain, who: &[usize], new: Policy, t: u64) {
    let first = c.ms[who[0]].clone();
    let mut x = tx(Op::RecoveryStart(new), first.w(), &first.b).principal(S);
    for &i in &who[1..] {
        x = x.co(&c.ms[i].b);
    }
    c.ok(&x, t);
}

#[test]
fn twelve_passkey_members_change_their_rules_over_two_days() {
    let mut c = Chain::new(rv15(), twelve(), &[], 9);
    let ms = c.ms.clone();
    let ws: Vec<[u8; 20]> = ms.iter().map(Member::w).collect();
    // The new rules: the same members, POLICY 7 of 12, a weakening.
    let new = Action::PolicySet(s_policy(&ws, 7));
    let exp = T0 + 10 * DAY_MS;
    // Member 0 creates it at principal zero, with its phone and its
    // recovery code (its POLICY rule).
    let created = c.ok(&tx(create(S, exp, new.clone()), ms[0].w(), &ms[0].p).co(&ms[0].b), T0);
    let id = pid(&created);
    let p = c.proposal(&id);
    assert_eq!((p.op_type, p.op_version, p.class, p.status), (0x0105, 1, class::POLICY, Proposal::OPEN));
    assert_eq!(p.creator, address_word(&ms[0].w()));
    assert!(p.action.is_empty(), "a policy's action is in ProposalAction");
    assert_eq!(p.action_hash, new.hash().unwrap());
    let rec: ProposalActionRecord = typed::get(&c.s, &keys::proposal_action(&id)).unwrap();
    assert_eq!(Action::decode(pa::PAIR_POLICY_SET, &rec.action), Some(new.clone()));
    // A second of member 0's own: refused 0x2207, its one count taken.
    let again = c.run(&tx(create(S, exp, new.clone()), ms[0].w(), &ms[0].p).co(&ms[0].b), T0 + 1);
    assert_eq!(again, Out::Ran(codes::TOO_MANY_PROPOSALS, 0, false));
    // Day 1: five approve, each with its phone and its recovery code.
    for x in &ms[..5] {
        c.ok(&tx(approve(id, exp, new.clone(), ACT_APPROVE), x.w(), &x.p).co(&x.b), T0 + 1_000);
    }
    // Executing with five: S's POLICY rule needs nine, 0x220D, left OPEN.
    let early = c.run(&tx(execute(id, pa::PAIR_POLICY_SET), ms[11].w(), &ms[11].p), T0 + 2_000);
    assert_eq!(early, Out::Ran(codes::RULE_NOT_MET, 0, true), "EVERYDAY, counted");
    assert_eq!(c.proposal(&id).status, Proposal::OPEN);
    // Day 2: four more.
    let t2 = T0 + DAY_MS;
    for x in &ms[5..9] {
        c.ok(&tx(approve(id, exp, new.clone(), ACT_APPROVE), x.w(), &x.p).co(&x.b), t2);
    }
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0b1_1111_1111);
    assert_eq!(
        p.marks.iter().map(|m| (m.member, m.mark)).collect::<Vec<_>>(),
        (0..9).map(|i| (i, 1)).collect::<Vec<_>>()
    );
    for (i, x) in ms[..9].iter().enumerate() {
        let k: ApprovalKeys = typed::get(&c.s, &keys::approval_keys(&id, i as u8)).unwrap();
        let mut want = vec![x.p.address(), x.b.address()];
        want.sort_unstable();
        assert_eq!(k.keys, want, "member {i}'s held keys");
    }
    // Anyone executes, with its phone alone (EVERYDAY): the weakening waits
    // policyDelayMs from the execution.
    let at = t2 + 5_000;
    c.ok(&tx(execute(id, pa::PAIR_POLICY_SET), ms[11].w(), &ms[11].p), at);
    let p = c.proposal(&id);
    assert_eq!(p.status, Proposal::EXECUTED);
    let pending = c.s_record().pending.expect("a weakening waits");
    assert_eq!(pending.kind, PendingPolicy::WEAKENING);
    assert_eq!(pending.applies_at_ms, at + c.rules.policy_delay_ms);
    // The creator's count fell: member 0 may create again under this policy.
    let cancel = cancel_recovery();
    let _ = c.ok(&tx(create(S, exp, cancel), ms[0].w(), &ms[0].p).co(&ms[0].b), at + 1);
    // PROPOSAL_END after its expiry, then PROPOSAL_PURGE of its nine units:
    // the record, its ProposalAction and every ApprovalKeys go.
    c.queue_after(exp);
    c.queue_after(exp + DAY_MS);
    assert!(pa_exec::read(&c.s, &id).unwrap().is_none());
    assert!(!records::exists(&c.s, &keys::proposal_action(&id)).unwrap());
    for i in 0..9u8 {
        assert!(!records::exists(&c.s, &keys::approval_keys(&id, i)).unwrap(), "member {i}");
    }
}

#[test]
fn a_recovery_and_its_cancel_over_time_with_the_naming_attack() {
    let mut c = Chain::new(rv15(), twelve(), &[], 9);
    let ms = c.ms.clone();
    let ws: Vec<[u8; 20]> = ms.iter().map(Member::w).collect();
    // Members 0 and 1 start S's recovery in direct mode: RECOVERY two.
    let taken = s_policy(&ws[..2], 1);
    start_recovery(&mut c, &[0, 1], taken, T0);
    let rec = c.s_record();
    assert_eq!(rec.pending.as_ref().map(|p| p.kind), Some(PendingPolicy::RECOVERY));
    // The naming attack: starter 0's own rules name every other member's
    // recovery code as its keys, each of which alone meets its STOP rule.
    // Naming claims nothing.
    let mut attack = default_policy(&ms[0].p, &ms[0].b, &ms[0].r);
    for x in &ms[1..] {
        attack.policy.members.push(PolicyMember { kind: MEMBER_WALLET, id: address_word(&x.b.address()) });
    }
    let named: Vec<u8> = std::iter::once(1).chain(3..14).collect();
    let mut stop: Vec<PolicyNode> = named.iter().map(|&i| m(i)).collect();
    stop.push(any(&(0..named.len() as u8).collect::<Vec<u8>>()));
    attack.policy.set_rule(class::STOP, stop);
    let mut w0 = wallet::record(&c.s, &ms[0].w()).unwrap().unwrap();
    w0.policy = attack;
    w0.seq += 1;
    wallet::put(&mut c.s, &ms[0].w(), &w0, false).unwrap();
    // Member 2 creates the cancel at principal zero (its POLICY rule).
    let exp = T0 + 20 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, cancel_recovery()), ms[2].w(), &ms[2].p).co(&ms[2].b), T0 + DAY_MS));
    // Nine members approve over three days, each with its recovery code
    // alone (STOP), on a safety lane.
    for (n, x) in ms[2..11].iter().enumerate() {
        let t = T0 + DAY_MS * (2 + n as u64 / 3);
        c.ok(&tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), x.w(), &x.b).lane(8), t);
    }
    // The starter tries member 5's recovery code, which its rules name: a
    // true double use while member 5's approval counts, 0x2217 at entry 1.
    let double = c.run(&tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), ms[0].w(), &ms[5].b), T0 + 6 * DAY_MS);
    assert_eq!(double, Out::Refused(Reject::signatures(codes::KEY_IN_USE, 1)));
    // Anyone executes: the recovery stops.
    c.ok(&tx(execute(id, pa::PAIR_POLICY_CANCEL), ms[11].w(), &ms[11].p), T0 + 6 * DAY_MS);
    assert_eq!(c.s_record().pending, None);
    assert_eq!(c.proposal(&id).status, Proposal::EXECUTED);
}

#[test]
fn a_member_with_wallet_rules_approves_a_payment() {
    let plain = Wallet::from_seed(b"rv15 plain member");
    let mut c = Chain::new(rv15(), vec![member(0), member(1)], std::slice::from_ref(&plain), 9);
    // The plain member is X's wallet, so it creates the payment at
    // principal X (a PERSON principal for the transfer pair).
    bind_x(&mut c, &plain);
    let pay = Action::Transfer(BalanceTransfer {
        asset_id: cur(&c.rules),
        amount: 25 * ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    });
    let exp = T0 + 10 * DAY_MS;
    let pk = Key::Eth(plain.clone());
    // At principal zero the transfer pair is refused at step 6 (0x020C).
    let zero = c.run(&tx(create(S, exp, pay.clone()), plain.address(), &pk), T0);
    assert_eq!(zero, Out::Refused(Reject::header(codes::PRE_IDENTITY_OP, 2)));
    let id = pid(&c.ok(&tx(create(S, exp, pay.clone()), plain.address(), &pk).principal(X), T0));
    let p = c.proposal(&id);
    assert_eq!((p.class, p.creator), (class::MONEY, ZERO32), "a member's payment: creator zero");
    assert_eq!(Action::decode(pa::PAIR_TRANSFER, &p.action), Some(pay.clone()));
    // Member 0 approves from its own wallet with its MONEY rule, phone and
    // recovery code; its phone alone is refused 0x0212 (no EVERYDAY before
    // rule version 17).
    let ms = c.ms.clone();
    let phone = c.run(&tx(approve(id, exp, pay.clone(), ACT_APPROVE), ms[0].w(), &ms[0].p), T0 + 1);
    assert_eq!(phone, Out::Refused(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
    c.ok(&tx(approve(id, exp, pay.clone(), ACT_APPROVE), ms[0].w(), &ms[0].p).co(&ms[0].b), T0 + 2);
    // The plain member approves at opVersion 3 too, with its own key.
    c.ok(&tx(approve(id, exp, pay.clone(), ACT_APPROVE), plain.address(), &pk), T0 + 3);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0b101);
    assert_eq!(p.marks.len(), 1, "a mark for the member with wallet rules alone");
    // Executed by member 1's phone: S pays.
    let before = money::balance(&c.s, HolderKind::Principal, &S, &cur(&c.rules)).unwrap();
    c.ok(&tx(execute(id, pa::PAIR_TRANSFER), ms[1].w(), &ms[1].p), T0 + 4);
    let after = money::balance(&c.s, HolderKind::Principal, &S, &cur(&c.rules)).unwrap();
    assert_eq!(before - after, 25 * ONE);
    assert_eq!(c.proposal(&id).status, Proposal::EXECUTED);
}

/// 1.36's "Across rule versions" on a schemaVersion 2 payment (lines
/// 19586-19607; 3.6, lines 39889-39891 there): made
/// and approved in $fake6529 by plain members, then at a later rule version
/// whose currency is $6529, as rv10_proposals.rs has it. Its EXECUTE fails
/// 0x2208 naming field 1, charged, with nothing written, and an APPROVE
/// fails 0x010D naming field 5 at step 6, free, since the action no longer
/// passes BALANCE_TRANSFER's step-6 rules in force (lines 7294-7295 and
/// 24716-24721). The status stays OPEN. Under a
/// definition at that rule version whose currency is still $fake6529 the
/// action passes again, so the proposal takes approvals and its execution
/// pays: the chain never returns to $fake6529, but `open_now` reads the
/// rules in force each time.
#[test]
fn a_payment_closes_at_the_switch_until_its_action_passes_again() {
    let [a, b, z] = [b"rv15 switch A", b"rv15 switch B", b"rv15 switch Z"].map(|s| Wallet::from_seed(s));
    let mut c = Chain::new(rv15(), vec![], &[a.clone(), b.clone(), z.clone()], 9);
    bind_x(&mut c, &z);
    let fake = cur(&c.rules);
    let pay = Action::Transfer(BalanceTransfer {
        asset_id: fake,
        amount: 25 * ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    });
    let exp = T0 + 10 * DAY_MS;
    let [ak, bk, zk] = [&a, &b, &z].map(|w| Key::Eth(w.clone()));
    let id = pid(&c.ok(&tx(create(S, exp, pay.clone()), z.address(), &zk).principal(X), T0));
    for (n, (w, k)) in [(&a, &ak), (&b, &bk)].into_iter().enumerate() {
        c.ok(&tx(approve(id, exp, pay.clone(), ACT_APPROVE), w.address(), k), T0 + 1 + n as u64);
    }
    let held = |c: &Chain, asset: &B32| {
        let s = money::balance(&c.s, HolderKind::Principal, &S, asset).unwrap();
        (s, money::balance(&c.s, HolderKind::Address, &address_word(&TO), asset).unwrap())
    };
    let later = |currency: B32| {
        let mut x = rv15();
        x.version += 1;
        x.currency_asset = currency;
        x
    };
    let was = c.proposal(&id);
    c.rules = later(ids::asset_6529());
    for w in [&a, &z] {
        money::credit(&mut c.s, HolderKind::Address, &w.key_id(), &ids::asset_6529(), 50 * ONE).unwrap();
    }
    let execute_by_a = tx(execute(id, pa::PAIR_TRANSFER), a.address(), &ak);
    let x = c.run(&execute_by_a, T0 + 3);
    assert!(matches!(x, Out::Ran(codes::PROPOSAL_CLOSED, 0x0001_0000, _)), "{x:?}");
    assert_eq!(c.proposal(&id), was, "nothing written");
    assert_eq!(held(&c, &fake), (100 * ONE, 0));
    let approve_by_z = tx(approve(id, exp, pay, ACT_APPROVE), z.address(), &zk);
    assert_eq!(c.run(&approve_by_z, T0 + 4), Out::Refused(Reject::field(codes::FIELD_RULE, 5, 0)));
    assert_eq!(c.balance(&z.address()), 50 * ONE, "free");
    assert_eq!(c.proposal(&id), was);
    assert_eq!(was.status, Proposal::OPEN);
    c.rules = later(fake);
    c.ok(&approve_by_z, T0 + 5);
    c.ok(&execute_by_a, T0 + 6);
    assert_eq!(c.proposal(&id).status, Proposal::EXECUTED);
    assert_eq!(held(&c, &fake), (75 * ONE, 25 * ONE));
}

#[test]
fn held_keys_one_key_one_member() {
    // U's wallet shares W's recovery code K; V's names Z, a plain member,
    // as its recovery code.
    let z = Wallet::from_seed(b"rv15 plain member Z");
    let zk = Key::Eth(z.clone());
    let w = member(0);
    let mut u = member(1);
    u.b = w.b.clone();
    let mut v = member(2);
    v.b = zk.clone();
    let mut c = Chain::new(rv15(), vec![w.clone(), u.clone(), v.clone()], std::slice::from_ref(&z), 2);
    pending_recovery(&mut c, s_policy(&[w.w()], 1), T0);
    let exp = T0 + 20 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, cancel_recovery()), z.address(), &zk), T0 + 1));
    let try_ = |c: &mut Chain, who: &Member, by: &Key, t| {
        c.run(&tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), who.w(), by), t)
    };
    // W approves with K: W holds it, a safety approval (uncounted). U's
    // approval with K: 0x2217 at entry 1.
    assert_eq!(try_(&mut c, &w, &w.b, T0 + 2), Out::Ran(0, 0, false));
    assert_eq!(try_(&mut c, &u, &u.b, T0 + 3), Out::Refused(Reject::signatures(codes::KEY_IN_USE, 1)));
    // V signing with Z's address, a plain member's own: 0x0205 at entry 1.
    assert_eq!(try_(&mut c, &v, &zk, T0 + 4), Out::Refused(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
    // Z's own approval counts for Z.
    c.ok(&tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), z.address(), &zk), T0 + 5);
    // W withdraws (STOP alone, counted), freeing K; U's approval with it
    // counts.
    c.ok(&tx(approve(id, exp, cancel_recovery(), ACT_WITHDRAW), w.w(), &w.b), T0 + 6);
    assert!(!records::exists(&c.s, &keys::approval_keys(&id, 0)).unwrap());
    assert_eq!(try_(&mut c, &u, &u.b, T0 + 7), Out::Ran(0, 0, false));
    // W approves again with K, which U now holds: 0x2217.
    assert_eq!(try_(&mut c, &w, &w.b, T0 + 8), Out::Refused(Reject::signatures(codes::KEY_IN_USE, 1)));
    // U changes its rules (`seq` up): its approval stops counting, and K is
    // free for W.
    let mut rec = wallet::record(&c.s, &u.w()).unwrap().unwrap();
    rec.seq += 1;
    wallet::put(&mut c.s, &u.w(), &rec, false).unwrap();
    assert_eq!(try_(&mut c, &w, &w.b, T0 + 9), Out::Ran(0, 0, false));
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0b1011, "U's bit stays, its mark no longer holding");
}

/// Member `j`'s wallet bound to an identity of its own, so a payment
/// approval writes its Approval pair and ApprovalAt (1.12's steps 3 to 5).
fn bind_member(c: &mut Chain, j: usize) {
    let w = c.ms[j].w();
    let p: B32 = [0xc0 + j as u8; 32];
    membership::bind(&mut c.s, &p, &w, membership::VIA_JOINED, 0, 1, c.rules.ptdh()).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: w, ..Principal::default() };
    typed::put(&mut c.s, &keys::principal(&p), &pr).unwrap();
}

/// Step 9's held-key reads through ruUsed (5.4): the Proposal, S's policy
/// at 12 RU a byte, each other holding member's ApprovalKeys once, and no
/// member's record where none of W's keys meets it. Member 9, a default
/// passkey wallet bound to an identity, approves a payment with its phone
/// and its recovery code (MONEY's ALL [P, B]) first, and in a chain made
/// alike ninth, after eight members who signed the same way: the ninth
/// pays 8 x 3,700 more, all of it opWork, one read a holder, where a read
/// a key and holder would be 16. Each one's opWork is the price model's
/// over the records' own sizes, its ruUsed that and its two signatures and
/// new state. W's first transaction makes its Receivable, so the new state
/// is P61's 832 bytes: the envelope's 236 (`ENVELOPE_STATE_BYTES`), the
/// Approval pair and ApprovalAt's 440, the mark's 9 and W's ApprovalKeys'
/// 147. The model's sum at P61's sizes (a 600-byte S policy, a 400-byte
/// wallet record) is the vectors' `prices.defaultNinthApprover`, read from
/// the file, with step 9's reads 10,900 for the first and 40,500 for the
/// ninth.
#[test]
fn held_key_reads_through_ru_used() {
    let plain = Wallet::from_seed(b"rv15 held reads plain member");
    let ms: Vec<Member> = (0..10).map(member).collect();
    let pay = |r: &Rules| {
        Action::Transfer(BalanceTransfer {
            asset_id: cur(r),
            amount: ONE,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&TO),
            memo: ZERO32,
        })
    };
    let exp = T0 + 10 * DAY_MS;
    // The meter of member 9's approval after `before` approve, and the
    // sizes the price model reads.
    let run = |before: &[usize]| {
        let mut c = Chain::new(rv15(), ms.clone(), std::slice::from_ref(&plain), 9);
        bind_x(&mut c, &plain);
        for j in 0..10 {
            bind_member(&mut c, j);
        }
        let action = pay(&c.rules);
        let pk = Key::Eth(plain.clone());
        let id = pid(&c.ok(&tx(create(S, exp, action.clone()), plain.address(), &pk).principal(X), T0));
        for &j in before {
            let x = ms[j].clone();
            c.ok(&tx(approve(id, exp, action.clone(), ACT_APPROVE), x.w(), &x.p).co(&x.b), T0 + 1_000);
        }
        let w = ms[9].clone();
        // W's first transaction: no Receivable yet, so the envelope makes it.
        records::remove(&mut c.s, &keys::receivable(&w.w())).unwrap();
        c.ok(&tx(approve(id, exp, action.clone(), ACT_APPROVE), w.w(), &w.p).co(&w.b), T0 + 2_000);
        let s_bytes = chain_exec::tx::policy_read_bytes(&c.s, &S).unwrap().unwrap() as u64;
        let w_bytes = wallet::record_bytes(&c.s, &w.w()).unwrap().unwrap() as u64;
        (c.last, s_bytes, w_bytes)
    };
    let (first, s_bytes, w_bytes) = run(&[]);
    let (ninth, s_ninth, w_ninth) = run(&[0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!((s_bytes, w_bytes), (s_ninth, w_ninth), "the chains are alike");
    assert_eq!((first.envelope_bytes, first.handler_bytes), (ninth.envelope_bytes, ninth.handler_bytes));
    assert_eq!(ninth.op_work - first.op_work, 8 * 3_700, "one ApprovalKeys read a holder, none a key");
    assert_eq!(ninth.ru - first.ru, 8 * 3_700);
    // The price model (P61's prices section, the vectors'
    // `defaultNinthApprover`): opWork, the handler's own work and its
    // policyHash read, the action's hashing, W's record at step 9, the
    // co-signer's reads and step 9's held-key reads; then the two passkey
    // signatures, and the new state at 50 RU a byte: the envelope, the
    // Approval pair and ApprovalAt, the mark and W's ApprovalKeys.
    let reads = |s: u64, others: u64| 3_700 + 12 * s + others * 3_700;
    let op_work = |s: u64, w: u64, others: u64| 47_500 + 226 + 12 * s + 12 * w + 7_400 + reads(s, others);
    let ru = |s: u64, w: u64, others: u64, bytes: u64| 2 * 135_000 + op_work(s, w, others) + bytes * 50;
    assert_eq!((reads(600, 0), reads(600, 8)), (10_900, 40_500), "P61's step 9 reads");
    let path = format!("{}/../chain-tx/vectors/spec/vectors-proposal-actions.json", env!("CARGO_MANIFEST_DIR"));
    let vectors: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let p61 = vectors["prices"]["defaultNinthApprover"].as_u64().unwrap();
    let new_state = chain_exec::tx::ENVELOPE_STATE_BYTES + 440 + 9 + 147;
    assert_eq!(new_state, 832, "P61's new state for the default ninth approver");
    assert_eq!(ru(600, 400, 8, new_state), p61, "the vectors' `prices.defaultNinthApprover`");
    let sizes = format!("S {s_bytes} bytes, W's record {w_bytes}; {first:?}, {ninth:?}");
    assert_eq!(first.op_work, op_work(s_bytes, w_bytes, 0), "the first approver's opWork, {sizes}");
    assert_eq!(ninth.op_work, op_work(s_bytes, w_bytes, 8), "the ninth approver's opWork, {sizes}");
    // The chain's new state is P61's: the envelope's 236 and the handler's
    // 596.
    assert_eq!((first.envelope_bytes, first.handler_bytes), (236, 440 + 9 + 147), "{sizes}");
    let bytes = first.envelope_bytes + first.handler_bytes;
    assert_eq!(bytes, new_state, "{sizes}");
    assert_eq!(first.ru, ru(s_bytes, w_bytes, 0, bytes), "the first approver's ruUsed, {sizes}");
    assert_eq!(ninth.ru, ru(s_bytes, w_bytes, 8, bytes), "the ninth approver's ruUsed, {sizes}");
}

/// Two members hold two of W's keys: V (member 2) holds W's phone P, W's
/// entry 0, and U (member 1) its recovery code B, W's co-signer. W's
/// approval of a rule change with P and B (its POLICY rule) is refused
/// 0x2217 at the first held key in list order, entry 0's, though U, the
/// holder of the later key, comes first.
#[test]
fn a_held_key_refusal_names_the_first_held_key() {
    let w = member(0);
    let mut u = member(1);
    u.b = w.b.clone();
    let mut v = member(2);
    v.b = w.p.clone();
    let mut c = Chain::new(rv15(), vec![w.clone(), u.clone(), v.clone(), member(3)], &[], 2);
    let ws: Vec<[u8; 20]> = c.ms.iter().map(Member::w).collect();
    let new = Action::PolicySet(s_policy(&ws, 3));
    let exp = T0 + 10 * DAY_MS;
    let m3 = c.ms[3].clone();
    let id = pid(&c.ok(&tx(create(S, exp, new.clone()), m3.w(), &m3.p).co(&m3.b), T0));
    for x in [&u, &v] {
        c.ok(&tx(approve(id, exp, new.clone(), ACT_APPROVE), x.w(), &x.p).co(&x.b), T0 + 1_000);
    }
    let out = c.run(&tx(approve(id, exp, new.clone(), ACT_APPROVE), w.w(), &w.p).co(&w.b), T0 + 2_000);
    assert_eq!(out, Out::Refused(Reject::signatures(codes::KEY_IN_USE, 1)), "entry 0's P");
}

/// The tip rule after one key, one member (the section's step-9 order): W
/// approving S's recovery cancel with its recovery code B alone (its STOP
/// rule), which doesn't meet MONEY, with a tip is refused 0x0213 while no
/// one holds B, and 0x2217 once U, whose rules share B, holds it.
#[test]
fn the_tip_rule_comes_after_the_held_keys() {
    let z = Wallet::from_seed(b"rv15 tip order plain member");
    let zk = Key::Eth(z.clone());
    let w = member(0);
    let mut u = member(1);
    u.b = w.b.clone();
    let mut c = Chain::new(rv15(), vec![w.clone(), u.clone()], std::slice::from_ref(&z), 2);
    pending_recovery(&mut c, s_policy(&[w.w()], 1), T0);
    let exp = T0 + 20 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, cancel_recovery()), z.address(), &zk), T0 + 1));
    let by_b = |who: &Member| tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), who.w(), &who.b);
    assert_eq!(c.run(&by_b(&w).tip(1), T0 + 2), Out::Refused(Reject::header(codes::TIP_NEEDS_MONEY, 15)));
    assert_eq!(c.run(&by_b(&u), T0 + 3), Out::Ran(0, 0, false), "U holds B");
    assert_eq!(c.run(&by_b(&w).tip(1), T0 + 4), Out::Refused(Reject::signatures(codes::KEY_IN_USE, 1)));
}

#[test]
fn the_safety_approval_from_a_drained_wallet() {
    let mut c = Chain::new(rv15(), twelve(), &[], 9);
    let ms = c.ms.clone();
    start_recovery(&mut c, &[0, 1], s_policy(&[ms[0].w(), ms[1].w()], 1), T0);
    let exp = T0 + 20 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, cancel_recovery()), ms[2].w(), &ms[2].p).co(&ms[2].b), T0 + 1));
    // A thief with W's phone has spent W's daily fee allowance and drained
    // W so far that a counted charge of its worst fee (`maxWork` 1,300,000,
    // about 2.2 coins) would leave less than everydayReserve.
    let w = ms[3].clone();
    let day = u32::try_from((T0 + 2) / DAY_MS).unwrap();
    let spent = FeeSpend { day, spent: c.rules.policy_fee_per_day };
    typed::put(&mut c.s, &keys::fee_spend(&address_word(&w.w())), &spent).unwrap();
    let cur = cur(&c.rules);
    let have = c.balance(&w.w());
    let left = c.rules.everyday_reserve + 2 * ONE;
    money::debit(&mut c.s, HolderKind::Address, &address_word(&w.w()), &cur, have - left).unwrap();
    const SMALL: u64 = 1_300_000;
    // W's approval of S's cancel, signed by its recovery code alone on lane
    // 8, lands: uncounted, and held to no reserve.
    let at = T0 + 2;
    let x = tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), w.w(), &w.b).lane(8).max_work(SMALL);
    assert_eq!(c.run(&x, at), Out::Ran(0, 0, false));
    // The same approval again, its bit set and its mark holding: counted,
    // refused at step 9 (the allowance is spent), free.
    let before = c.balance(&w.w());
    assert_eq!(c.run(&x, at + 1), Out::Refused(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
    // A withdrawal is counted too.
    let wd = tx(approve(id, exp, cancel_recovery(), ACT_WITHDRAW), w.w(), &w.b).lane(8).max_work(SMALL);
    assert_eq!(c.run(&wd, at + 2), Out::Refused(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
    // So is the phone's execute (EVERYDAY).
    let ex = c.run(&tx(execute(id, pa::PAIR_POLICY_CANCEL), w.w(), &w.p).max_work(SMALL), at + 3);
    assert_eq!(ex, Out::Refused(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
    assert_eq!(c.balance(&w.w()), before, "refused at step 9, free");
    // W fences the stolen phone (a new policy, `seq` up): its approval no
    // longer counts, so approving again is exempt once more.
    let mut rec = wallet::record(&c.s, &w.w()).unwrap().unwrap();
    rec.seq += 1;
    wallet::put(&mut c.s, &w.w(), &rec, false).unwrap();
    assert_eq!(c.run(&x, at + 4), Out::Ran(0, 0, false), "the lapsed mark's approval is a safety approval");
    assert_eq!(c.proposal(&id).marks.iter().find(|m| m.member == 3).map(|m| m.mark), Some(2));
    // A member whose allowance is fresh but whose balance a counted charge
    // would take below the reserve: the safety approval lands, and the same
    // member's withdrawal, counted, is refused 0x0217 naming maxFee.
    let w6 = ms[6].clone();
    let have = c.balance(&w6.w());
    money::debit(&mut c.s, HolderKind::Address, &address_word(&w6.w()), &cur, have - left).unwrap();
    let a6 = tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), w6.w(), &w6.b).lane(8).max_work(SMALL);
    assert_eq!(c.run(&a6, at + 4), Out::Ran(0, 0, false));
    let w6d = tx(approve(id, exp, cancel_recovery(), ACT_WITHDRAW), w6.w(), &w6.b).lane(8).max_work(SMALL);
    assert_eq!(c.run(&w6d, at + 4), Out::Refused(Reject::header(chain_tx::wallet_rules::OVER_DAILY_LIMIT, 13)));
    // Signers that meet STOP but not minimally (B and P together, P being
    // superfluous): 0x0212 at step 9, free.
    let w4 = ms[4].clone();
    let wide = tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), w4.w(), &w4.b).co(&w4.p);
    assert_eq!(c.run(&wide, at + 5), Out::Refused(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
    // Once nothing of the cancel's kind waits, the approval is counted.
    let mut srec = c.s_record();
    srec.pending = None;
    policy::put(&mut c.s, &S, &srec).unwrap();
    let w5 = ms[5].clone();
    let typed_spent = FeeSpend { day, spent: c.rules.policy_fee_per_day };
    typed::put(&mut c.s, &keys::fee_spend(&address_word(&w5.w())), &typed_spent).unwrap();
    let late = c.run(&tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), w5.w(), &w5.b).lane(8), at + 6);
    assert_eq!(late, Out::Refused(Reject::new(codes::FEE_ALLOWANCE_SPENT)), "counted with nothing waiting");
}

#[test]
fn a_contact_alone_never_approves_s_recovery() {
    let mut c = Chain::new(rv15(), twelve(), &[], 9);
    let ms = c.ms.clone();
    let ws: Vec<[u8; 20]> = ms.iter().map(Member::w).collect();
    let new = Action::RecoveryStart(s_policy(&ws[..3], 2));
    let exp = T0 + 20 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, new.clone()), ms[0].w(), &ms[0].p).co(&ms[0].b), T0));
    // Member 1's contact meets its RECOVERY rule, but a helper never signs
    // an approval: 0x0205 at its entry.
    let x = tx(approve(id, exp, new.clone(), ACT_APPROVE), ms[1].w(), &ms[1].r);
    assert_eq!(c.run(&x, T0 + 1), Out::Refused(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
    // Its recovery code alone does.
    c.ok(&tx(approve(id, exp, new.clone(), ACT_APPROVE), ms[1].w(), &ms[1].b), T0 + 2);
    c.ok(&tx(approve(id, exp, new.clone(), ACT_APPROVE), ms[2].w(), &ms[2].b), T0 + 3);
    c.ok(&tx(execute(id, pa::PAIR_RECOVERY_START), ms[3].w(), &ms[3].p), T0 + 4);
    let pending = c.s_record().pending.expect("a recovery waits");
    assert_eq!(pending.kind, PendingPolicy::RECOVERY);
    assert_eq!(pending.applies_at_ms, T0 + 4 + c.rules.recovery_delay_ms);
}

/// Rule version 15 counts S's members by rule version 13's helper rule,
/// which its row stands over (P61 1.36, "A contact counts for no member
/// wallet"; the section's "Helpers on S's operations"): in S's direct
/// operations too a member's contact counts for no member wallet, 0x0205
/// at its entry, free. Two members' contacts can't start S's recovery,
/// and a member's phone with its contact no longer meets its STOP rule on
/// S's cancel; the members' backups do both.
#[test]
fn contacts_count_for_no_member_on_s_direct_operations() {
    let mut c = Chain::new(rv15(), twelve(), &[], 2);
    assert!(c.rules.proposal_actions() && c.rules.helpers_never_count_for_members());
    let ms = c.ms.clone();
    let ws: Vec<[u8; 20]> = ms.iter().map(Member::w).collect();
    let new = s_policy(&ws[..2], 1);
    let contacts = tx(Op::RecoveryStart(new.clone()), ms[0].w(), &ms[0].r).co(&ms[1].r).principal(S);
    assert_eq!(c.run(&contacts, T0), Out::Refused(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
    assert_eq!(c.s_record().pending, None);
    let backups = tx(Op::RecoveryStart(new), ms[0].w(), &ms[0].b).co(&ms[1].b).principal(S);
    assert!(matches!(c.run(&backups, T0 + 1), Out::Ran(0, 0, _)));
    assert_eq!(c.s_record().pending.map(|p| p.kind), Some(PendingPolicy::RECOVERY));
    // Member 0's phone and contact, with member 1's backup, on S's cancel:
    // the contact, entry 1, counts for no member.
    let cancel = Op::PolicyCancel(PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 });
    let phone_contact = tx(cancel.clone(), ms[0].w(), &ms[0].p).co(&ms[0].r).co(&ms[1].b).principal(S);
    assert_eq!(c.run(&phone_contact, T0 + 2), Out::Refused(Reject::signatures(codes::KEY_NOT_BOUND, 2)));
    let backups = tx(cancel, ms[0].w(), &ms[0].b).co(&ms[1].b).principal(S);
    assert!(matches!(c.run(&backups, T0 + 3), Out::Ran(0, 0, _)));
    assert_eq!(c.s_record().pending, None, "the recovery cancelled");
}

#[test]
fn close_terms_and_the_changed_policy() {
    let mut c = Chain::new(rv15(), twelve(), &[], 9);
    let ms = c.ms.clone();
    start_recovery(&mut c, &[0, 1], s_policy(&[ms[0].w(), ms[1].w()], 1), T0);
    let exp = T0 + 20 * DAY_MS;
    let mk = |c: &mut Chain, i: usize, t| {
        pid(&c.ok(&tx(create(S, exp, cancel_recovery()), ms[i].w(), &ms[i].p).co(&ms[i].b), t))
    };
    let a = mk(&mut c, 2, T0 + 1);
    let close = |who: &Member| tx(approve(a, exp, cancel_recovery(), ACT_CLOSE), who.w(), &who.b);
    // Another member's CLOSE: 0x220C, field 7.
    // A CLOSE is counted as any transaction of W.
    assert_eq!(c.run(&close(&ms[3]), T0 + 2), Out::Ran(codes::PROPOSAL_APPROVAL_INVALID, 0x0007_0000, true));
    // The creator's, with nobody else's bit set: cancelled, its count falls.
    c.ok(&close(&ms[2]), T0 + 3);
    assert_eq!(c.proposal(&a).status, Proposal::CANCELLED);
    let b = mk(&mut c, 2, T0 + 4);
    // Once member 3 approves, the creator can't CLOSE.
    c.ok(&tx(approve(b, exp, cancel_recovery(), ACT_APPROVE), ms[3].w(), &ms[3].b), T0 + 5);
    let closed = c.run(&tx(approve(b, exp, cancel_recovery(), ACT_CLOSE), ms[2].w(), &ms[2].b), T0 + 6);
    assert_eq!(closed, Out::Ran(codes::PROPOSAL_APPROVAL_INVALID, 0x0007_0000, true));
    // Nor create a second while it is open (0x2207).
    let second = c.run(&tx(create(S, exp, cancel_recovery()), ms[2].w(), &ms[2].p).co(&ms[2].b), T0 + 7);
    assert_eq!(second, Out::Ran(codes::TOO_MANY_PROPOSALS, 0, false));
    // A mismatched expiresAt: 0x220C, field 6, charged.
    let off = c.run(&tx(approve(b, exp + 1, cancel_recovery(), ACT_APPROVE), ms[4].w(), &ms[4].b), T0 + 8);
    assert_eq!(off, Out::Ran(codes::PROPOSAL_APPROVAL_INVALID, 0x0006_0000, true));
    // Another action: field 5.
    let weak = Action::PolicyCancel(PolicyCancel { kind: 1, proposal_id: ZERO32 });
    let other = c.run(&tx(approve(b, exp, weak, ACT_APPROVE), ms[4].w(), &ms[4].b), T0 + 9);
    assert_eq!(other, Out::Ran(codes::PROPOSAL_APPROVAL_INVALID, 0x0005_0000, true));
    // S's policy changes (a strengthening applies at once, `seq` up): every
    // open proposal closes, and an approval whose key another holds fails
    // in the handler, charged, never 0x2217 at step 9.
    let mut rec = c.s_record();
    rec.seq += 1;
    policy::put(&mut c.s, &S, &rec).unwrap();
    let after = c.run(&tx(approve(b, exp, cancel_recovery(), ACT_APPROVE), ms[5].w(), &ms[5].b), T0 + 10);
    assert_eq!(after, Out::Ran(codes::PROPOSAL_CLOSED, 0x0001_0000, true));
}

#[test]
fn the_forms_and_the_gate() {
    let e = Wallet::from_seed(b"rv15 identity wallet");
    let ek = Key::Eth(e.clone());
    let mut c = Chain::new(rv15(), twelve(), &[], 9);
    bind_x(&mut c, &e);
    let ms = c.ms.clone();
    // CREATE opVersion 1 retires at the row: 0x0107 at step 1.
    let pay = BalanceTransfer {
        asset_id: cur(&c.rules),
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    };
    let v1 = Op::ProposalCreate(ProposalCreate { account: S, expires_at: T0 + DAY_MS, op_type: 0x0901, action: pay });
    let old = c.run(&tx(v1, ms[0].w(), &ms[0].p).co(&ms[0].b).principal(X), T0);
    assert_eq!(old, Out::Refused(Reject::new(codes::UNKNOWN_VERSION)));
    // An opVersion 1 approval or execution signed for the rule version
    // before the gate: 0x2215 naming header field 1, after the signer
    // checks, free.
    let below = c.rules.proposal_forms_from_rule_version - 1;
    let approve1 = Op::ProposalApprove(ProposalApprove { proposal_id: [9; 32], approvals: vec![vec![0; 65]] });
    let gated = c.run(&tx(approve1.clone(), e.address(), &ek).principal(X).rv(below), T0);
    assert_eq!(gated, Out::Refused(Reject::header(codes::APPROVAL_FORM, 1)));
    let exec1 = Op::ProposalExecute(ProposalExecute { proposal_id: [9; 32], rep_reads: vec![] });
    let gated = c.run(&tx(exec1, e.address(), &ek).principal(X).rv(below), T0);
    assert_eq!(gated, Out::Refused(Reject::header(codes::APPROVAL_FORM, 1)));
    // Signed for the gate's rule version it passes, and its handler finds
    // no proposal.
    let found = c.run(&tx(approve1, e.address(), &ek).principal(X), T0);
    assert_eq!(found, Out::Ran(codes::NOT_FOUND, 0x0001_0000, false));
    // An unlisted pair at EXECUTE opVersion 3: 0x2215, field 2, at step 6.
    let eth = c.run(&tx(execute([9; 32], (0x0D03, 1)), ms[0].w(), &ms[0].p), T0);
    assert_eq!(eth, Out::Refused(Reject::field(codes::APPROVAL_FORM, 2, 0)));
    // A schemaVersion 1 record is closed to approvals from the row, and
    // takes no opVersion 3 form (0x2215, field 1).
    let id = [7; 32];
    let v1rec = Proposal { account: S, status: Proposal::OPEN, expires_ms: T0 + DAY_MS, ..Proposal::default() };
    typed::put(&mut c.s, &keys::proposal(&id), &v1rec).unwrap();
    let x3 = c.run(&tx(execute(id, pa::PAIR_TRANSFER), ms[0].w(), &ms[0].p), T0);
    assert_eq!(x3, Out::Ran(codes::APPROVAL_FORM, 0x0001_0000, true));
    let a1 = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals: vec![vec![0; 65]] });
    let closed = c.run(&tx(a1, e.address(), &ek).principal(X), T0);
    assert_eq!(closed, Out::Ran(codes::PROPOSAL_CLOSED, 0x0001_0000, false));
}

#[test]
fn the_rule_set_before_the_row_is_unchanged() {
    let r = before_the_row();
    assert!(!r.proposal_actions() && r.proposals());
    assert_eq!(r.proposal_forms_from_rule_version, 0, "the gate key is no row's yet");
    let e = Wallet::from_seed(b"rv15 identity wallet");
    let ek = Key::Eth(e.clone());
    let mut c = Chain::new(r, twelve(), &[], 9);
    bind_x(&mut c, &e);
    let ms = c.ms.clone();
    let exp = T0 + 10 * DAY_MS;
    // The three forms are refused at step 1, 0x0107.
    let v = c.rules.version;
    for op in [
        create(S, exp, cancel_recovery()),
        approve([9; 32], exp, cancel_recovery(), ACT_APPROVE),
        execute([9; 32], pa::PAIR_POLICY_CANCEL),
    ] {
        let out = c.run(&tx(op.clone(), ms[0].w(), &ms[0].p).co(&ms[0].b).rv(v), T0);
        assert_eq!(out, Out::Refused(Reject::new(codes::UNKNOWN_VERSION)), "0x{:04X}", op.code());
    }
    // An opVersion 1 approval signed for an older rule version runs into its
    // handler as before: no gate.
    let a1 = Op::ProposalApprove(ProposalApprove { proposal_id: [9; 32], approvals: vec![vec![0; 65]] });
    let x = tx(a1, e.address(), &ek).principal(X).rv(v - 1);
    assert!(matches!(c.run(&x, T0), Out::Ran(codes::NOT_FOUND, _, _)), "its handler, as before the row");
    // Two members' contacts can't start S's recovery in direct mode: from
    // rule version 13 a contact counts for no member wallet (P61 1.36,
    // `member_helpers`), so step 9 refuses the first contact's entry 0x0205,
    // free, and nothing waits.
    let ws: Vec<[u8; 20]> = ms.iter().map(Member::w).collect();
    let x = tx(Op::RecoveryStart(s_policy(&ws[..2], 1)), ms[0].w(), &ms[0].r).co(&ms[1].r).principal(S).rv(v);
    assert!(c.rules.helpers_never_count_for_members());
    assert_eq!(c.run(&x, T0 + 1), Out::Refused(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
    assert_eq!(c.s_record().pending, None);
}

#[test]
fn the_rows_types_match_the_spec() {
    // The typeHashes the spec's table gives (P61's section, "EIP-712").
    let r = chain_tx::schema::registry();
    for (name, hash) in [
        ("ProposalCreate2PolicySet", "0x00f463c826416ab6b7955c9c10d3770630be6b6978654368cb8bd42c4559b230"),
        ("ProposalApprove3Transfer", "0x250af182e0b38108536848e19c55bf3015449fa5737eac26e76cfd0a83353207"),
        ("ApprovePolicyCancel", "0xabdf921765d2d377df29ac865b1f7a4d8299cb37c5fbb0618810e1b2c7c0c37c"),
        ("ProposalExecute3", "0x488f27913461bc5d41e6498001e2441a57816e678a10d0eaac0360e9aaf30349"),
    ] {
        assert_eq!(chain_tx::hash::hex(&r.type_hash(name)), hash, "{name}");
    }
}

// ------------------------------------------------------------ a member's record that can't be read

/// 0x0219 WALLET_POLICY_UNREADABLE, no detail (1.29; the rule version 15
/// section's "A member's record that can't be read").
fn unreadable() -> Reject {
    chain_tx::wallet_record::unreadable()
}

/// A way to spoil a wallet's record: its bytes to the bytes written instead.
type Spoil = fn(&[u8]) -> Vec<u8>;

/// Wallet `w`'s record replaced by `bad` of its bytes; the bytes it had.
fn spoil(c: &mut Chain, w: &[u8; 20], bad: Spoil) -> Vec<u8> {
    let k = wallet::key(w);
    let whole = c.s.get(&k).unwrap().unwrap();
    c.s.set(&k, bad(&whole)).unwrap();
    whole
}

/// A record cut short: its last byte gone, so it doesn't decode as
/// `schemaVersion` 2.
fn cut_short(v: &[u8]) -> Vec<u8> {
    v[..v.len() - 1].to_vec()
}

/// Wallet record bytes `v` as a value of exactly `n` bytes that still
/// decodes as the wallet's record at `schemaVersion` 2: a waiting change of
/// rules that never comes due, its nodes' arguments as long as it takes.
/// The record's `seq`, and so its mark, stay its own. A value longer than
/// 4,020 bytes no write makes (`wallet::put` after step 6's
/// `MAX_POLICY2_BYTES`); the decode alone doesn't bound it.
fn decodes_at(v: &[u8], n: usize) -> Vec<u8> {
    let (_, f) = records::decode_value_in(keys::family::ACCOUNT_POLICY, v).unwrap();
    let rec = WalletRecord::from_fields(&f).unwrap();
    let with = |args: &[usize]| {
        let nodes = args
            .iter()
            .map(|&len| PolicyNode { class: class::MONEY, op: node::MEMBER, inputs: vec![], arg: vec![0; len] })
            .collect();
        let policy = WalletPolicy {
            policy: Policy { version: 2, members: vec![], nodes },
            daily_limit: 0,
            recovery_delay_days: 2,
            solo_stop: SOLO_STOP_NONE,
        };
        let pending = WalletPending { kind: PendingPolicy::WEAKENING, policy, applies_at_ms: u64::MAX };
        let long = WalletRecord { pending: Some(pending), ..rec.clone() };
        records::encode_value_in(keys::family::ACCOUNT_POLICY, wallet::SCHEMA_VERSION, long.to_fields()).unwrap()
    };
    // A node's own bytes, then each argument byte one more: enough nodes of
    // up to 64 argument bytes each (the CE maximum) to make up the rest.
    let bare = with(&[]).len();
    let per_node = with(&[0]).len() - bare;
    let k = (n - bare).div_ceil(per_node + 64);
    let mut left = n - bare - k * per_node;
    let args: Vec<usize> = (0..k)
        .map(|_| {
            let a = left.min(64);
            left -= a;
            a
        })
        .collect();
    let bytes = with(&args);
    assert_eq!(bytes.len(), n, "a record of {n} bytes");
    assert_eq!(wallet::record(&OneValue(&bytes), &[0; 20]).unwrap().map(|r| r.seq), Some(rec.seq), "it decodes");
    bytes
}

/// A view holding one value, at every key.
struct OneValue<'a>(&'a [u8]);

impl StateView for OneValue<'_> {
    fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        Ok(Some(self.0.to_vec()))
    }
    fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
        Ok(Vec::new())
    }
}

/// A record past 1.29's bound though it decodes: 4,021 bytes, one more than
/// `WALLET_POLICY_VALUE_MAX_BYTES`.
fn past_the_bound(v: &[u8]) -> Vec<u8> {
    decodes_at(v, 4_021)
}

/// A record at 4.1's 4,096, the longest a value may be, decoding.
fn at_4_096(v: &[u8]) -> Vec<u8> {
    decodes_at(v, 4_096)
}

/// The ways a member's record can't be read, for each test: cut short, and
/// past the bound at two lengths, whose reads, refused, cost the same.
const SPOILS: [Spoil; 3] = [cut_short, past_the_bound, at_4_096];

fn restore(c: &mut Chain, w: &[u8; 20], whole: Vec<u8>) {
    c.s.set(&wallet::key(w), whole).unwrap();
}

/// The held keys' world: U's wallet shares W's recovery code K, V's names
/// U's phone as its recovery code, Z is a plain member; S's recovery
/// waits, and Z's cancel proposal has W's approval with K (W holds it)
/// and Z's.
fn held_world() -> (Chain, Wallet, [Member; 3], B32, u64) {
    let z = Wallet::from_seed(b"rv15 unreadable plain Z");
    let w = member(0);
    let mut u = member(1);
    u.b = w.b.clone();
    let mut v = member(2);
    v.b = u.p.clone();
    let mut c = Chain::new(rv15(), vec![w.clone(), u.clone(), v.clone()], std::slice::from_ref(&z), 2);
    pending_recovery(&mut c, s_policy(&[w.w()], 1), T0);
    let exp = T0 + 20 * DAY_MS;
    let zk = Key::Eth(z.clone());
    let id = pid(&c.ok(&tx(create(S, exp, cancel_recovery()), z.address(), &zk), T0 + 1));
    let by_w = tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), w.w(), &w.b);
    assert_eq!(c.run(&by_w, T0 + 2), Out::Ran(0, 0, false));
    c.ok(&tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), z.address(), &zk), T0 + 3);
    (c, z, [w, u, v], id, exp)
}

/// Step 9 of a member approval (rule 3): U's approval with K, which W
/// holds, reads W's record to see whether W's mark holds. W's record cut
/// short, or past 4,020 bytes, refuses U's approval 0x0219, no detail,
/// inadmissible and free; readable again, K is W's and U gets 0x2217. W's
/// own approval with its own record spoilt is step 8's refusal (1.29: 0x0219,
/// and 0x1009 naming header field 14 past the bound, though it decodes).
#[test]
fn a_held_keys_member_record_that_cant_be_read_refuses_at_step_9() {
    let (mut c, _, [w, u, _], id, exp) = held_world();
    let ap = |m: &Member| tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), m.w(), &m.b);
    let oversized = chain_tx::wallet_record::oversized();
    for (bad, own) in SPOILS.into_iter().zip([unreadable(), oversized, oversized]) {
        let whole = spoil(&mut c, &w.w(), bad);
        assert_eq!(c.run(&ap(&u), T0 + 4), Out::Refused(unreadable()), "free, at step 9");
        assert_eq!(c.run(&ap(&w), T0 + 4), Out::Refused(own), "W's own: step 8");
        restore(&mut c, &w.w(), whole);
    }
    assert_eq!(c.run(&ap(&u), T0 + 5), Out::Refused(Reject::signatures(codes::KEY_IN_USE, 1)));
}

/// Step 9 of a member approval (rule 2): V signs with U's phone, the
/// address of U, a member with wallet rules, so step 9 reads U's record to
/// see whether U is plain. U's record that can't be read refuses V's
/// approval 0x0219, free; readable again, V's approval counts.
#[test]
fn a_members_record_read_for_its_address_that_cant_be_read_refuses_at_step_9() {
    let (mut c, _, [_, u, v], id, exp) = held_world();
    let ap = tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), v.w(), &v.b);
    for bad in SPOILS {
        let whole = spoil(&mut c, &u.w(), bad);
        assert_eq!(c.run(&ap, T0 + 4), Out::Refused(unreadable()), "free, at step 9");
        restore(&mut c, &u.w(), whole);
    }
    assert_eq!(c.run(&ap, T0 + 5), Out::Ran(0, 0, false));
    assert_eq!(c.proposal(&id).member_bits & 0b100, 0b100, "V's approval counts");
}

/// The execution's mark check (PROPOSAL_EXECUTE opVersion 3): W's bit is
/// set, so the execution reads W's record. Cut short or past 4,020 bytes,
/// the execution fails 0x1002, no detail, a handler's failure (never the
/// admission code 0x0219), charged: Z's fee is paid, the cancel stays OPEN
/// and S's recovery waits. Readable again, the execution cancels the
/// recovery.
#[test]
fn a_members_record_that_cant_be_read_fails_execute_3_charged() {
    let (mut c, z, [w, ..], id, _) = held_world();
    let zk = Key::Eth(z.clone());
    let ex = tx(execute(id, pa::PAIR_POLICY_CANCEL), z.address(), &zk);
    for bad in SPOILS {
        let whole = spoil(&mut c, &w.w(), bad);
        let before = c.balance(&z.address());
        assert!(matches!(c.run(&ex, T0 + 4), Out::Ran(0x1002, 0, _)), "charged, 0x1002 and not 0x0219");
        assert!(c.balance(&z.address()) < before, "Z paid the failure");
        assert_eq!(c.proposal(&id).status, Proposal::OPEN);
        assert_eq!(c.s_record().pending.map(|p| p.kind), Some(PendingPolicy::RECOVERY));
        restore(&mut c, &w.w(), whole);
    }
    assert!(matches!(c.run(&ex, T0 + 5), Out::Ran(0, 0, _)));
    assert_eq!(c.s_record().pending, None, "the recovery cancelled");
    assert_eq!(c.proposal(&id).status, Proposal::EXECUTED);
}

/// The same mark check at PROPOSAL_EXECUTE opVersion 1 of a schemaVersion 2
/// payment: member 0's record that can't be read fails it 0x1002, no detail,
/// charged, the payment unpaid; readable again, S pays.
#[test]
fn a_members_record_that_cant_be_read_fails_execute_1_charged() {
    let plain = Wallet::from_seed(b"rv15 unreadable payment plain");
    let mut c = Chain::new(rv15(), vec![member(0), member(1)], std::slice::from_ref(&plain), 9);
    bind_x(&mut c, &plain);
    let pay = Action::Transfer(BalanceTransfer {
        asset_id: cur(&c.rules),
        amount: 25 * ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    });
    let exp = T0 + 10 * DAY_MS;
    let pk = Key::Eth(plain.clone());
    let id = pid(&c.ok(&tx(create(S, exp, pay.clone()), plain.address(), &pk).principal(X), T0));
    let ms = c.ms.clone();
    c.ok(&tx(approve(id, exp, pay.clone(), ACT_APPROVE), ms[0].w(), &ms[0].p).co(&ms[0].b), T0 + 1);
    c.ok(&tx(approve(id, exp, pay.clone(), ACT_APPROVE), plain.address(), &pk), T0 + 2);
    let e1 = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
    let ex = tx(e1, plain.address(), &pk).principal(X);
    let s_balance = |c: &Chain| money::balance(&c.s, HolderKind::Principal, &S, &cur(&c.rules)).unwrap();
    let s_before = s_balance(&c);
    for bad in SPOILS {
        let whole = spoil(&mut c, &ms[0].w(), bad);
        assert!(matches!(c.run(&ex, T0 + 3), Out::Ran(0x1002, 0, _)), "charged, 0x1002 and not 0x0219");
        assert_eq!(c.proposal(&id).status, Proposal::OPEN);
        restore(&mut c, &ms[0].w(), whole);
    }
    assert_eq!(s_balance(&c), s_before, "unpaid");
    assert!(matches!(c.run(&ex, T0 + 4), Out::Ran(0, 0, _)));
    assert_eq!(s_before - s_balance(&c), 25 * ONE);
}

/// PROPOSAL_EXECUTE opVersion 1 of a schemaVersion 2 payment runs 1.12's
/// checks 2 to 4 before the marks, each charged as made (the rule version 15
/// section, "At every execution"; N3.9). S's MONEY rule is ANY [two of its
/// three members, REP_SUM over a category]; member 0 and X, the identity of
/// the plain member's wallet, with three `mergedFrom` aliases, approve; then
/// member 0's record can't be read. The execution fails 0x1002, no detail,
/// at the marks, with a REP read of X's approval or without: the one with
/// it is charged the REP read and an alias read for each of X's three
/// aliases more, both before the marks. Member 0's record readable again,
/// the execution with the REP read pays.
#[test]
fn execute_1_charges_the_rep_reads_and_aliases_before_the_marks() {
    let plain = Wallet::from_seed(b"rv15 rep reads plain member");
    let mut c = Chain::new(rv15(), vec![member(0), member(1)], std::slice::from_ref(&plain), 2);
    bind_x(&mut c, &plain);
    bind_member(&mut c, 0);
    let merged_from = vec![[0xe1; 32], [0xe2; 32], [0xe3; 32]];
    let x = Principal { kind: 1, status: 1, anchor: plain.address(), merged_from, ..Principal::default() };
    typed::put(&mut c.s, &keys::principal(&X), &x).unwrap();
    let category = [0xca; 32];
    let total = keys::rating_total(chain_tx::ops::TARGET_PRINCIPAL, &X, chain_exec::ratings::REP, &category);
    typed::put(&mut c.s, &total, &RatingTotal { sum: 150, raters: 1 }).unwrap();
    // The day's binding and rating scans have finished, so REP reads are
    // settled (1.12's check 3).
    let bound = BindingScan { finished_day: DAY, ..BindingScan::default() };
    typed::put(&mut c.s, &keys::binding_scan(), &bound).unwrap();
    let rated = RatingScan { finished_day: DAY, ..RatingScan::default() };
    typed::put(&mut c.s, &keys::rating_scan(), &rated).unwrap();
    // REP_SUM: a sum of at least 120, each approver counted from 100 and
    // capped at 120.
    let mut arg = category.to_vec();
    arg.extend(120u64.to_be_bytes());
    arg.extend(10_000u16.to_be_bytes());
    arg.extend(100u64.to_be_bytes());
    let rep = PolicyNode::new(node::REP_SUM, vec![], arg);
    let ws = [c.ms[0].w(), c.ms[1].w(), plain.address()];
    let members = ws.iter().map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(w) }).collect();
    let n_of = |k: u8| -> Vec<PolicyNode> { (0..3).map(m).chain(std::iter::once(at_least(3, k))).collect() };
    let mut money = n_of(2);
    money.extend([rep, any(&[3, 4])]);
    let rules = vec![(class::MONEY, money), (class::POLICY, n_of(2)), (class::RECOVERY, n_of(2))];
    let mut rec = c.s_record();
    rec.policy = Policy::from_rules(members, rules);
    policy::put(&mut c.s, &S, &rec).unwrap();
    let pay = Action::Transfer(BalanceTransfer {
        asset_id: cur(&c.rules),
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    });
    let exp = T0 + 10 * DAY_MS;
    let pk = Key::Eth(plain.clone());
    let id = pid(&c.ok(&tx(create(S, exp, pay.clone()), plain.address(), &pk).principal(X), T0));
    let m0 = c.ms[0].clone();
    c.ok(&tx(approve(id, exp, pay.clone(), ACT_APPROVE), m0.w(), &m0.p).co(&m0.b), T0 + 1);
    c.ok(&tx(approve(id, exp, pay.clone(), ACT_APPROVE), plain.address(), &pk), T0 + 2);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0b101);
    let at = |j: u32| typed::get::<ApprovalAt, _>(&c.s, &keys::approval_at(&id, j)).unwrap().principal_id;
    let approver = (0..p.approvals).find(|j| at(*j) == X).expect("X's approval");
    let ex = |rep_reads| tx(Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads }), plain.address(), &pk);
    let with_rep = ex(vec![RepRead { node: 4, approver }]).principal(X);
    let without = ex(vec![]).principal(X);
    let whole = spoil(&mut c, &m0.w(), cut_short);
    assert!(matches!(c.run(&without, T0 + 3), Out::Ran(0x1002, 0, _)), "the marks: member 0's record");
    let bare = c.last.op_work;
    assert!(matches!(c.run(&with_rep, T0 + 3), Out::Ran(0x1002, 0, _)), "the marks, after the REP read");
    let prices = c.rules.prices();
    let more = prices.rep_read() + 3 * prices.alias();
    assert_eq!(c.last.op_work - bare, more, "the REP read and X's three aliases, before the marks");
    assert_eq!(c.proposal(&id), p, "the proposal as it was");
    restore(&mut c, &m0.w(), whole);
    assert!(matches!(c.run(&with_rep, T0 + 4), Out::Ran(0, 0, _)), "S pays");
}

/// Step 9 with S's record that can't be read (the rule version 15 section,
/// "S's own record"): it applies neither rule 2 nor rule 3 and reads no
/// member's record for them. U's approval with K, which W holds, is refused
/// 0x2217 while S's record reads; and V's with U's phone, U's record cut
/// short, is refused 0x0219. With S's record spoilt as well, each is
/// admitted, no member's record read, and fails 0x1002 at its handler.
#[test]
fn step_9_applies_neither_rule_while_s_cant_be_read() {
    let (mut c, _, [w, u, v], id, exp) = held_world();
    let by_u = tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), u.w(), &u.b);
    let by_v = tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), v.w(), &v.b);
    let t = T0 + 4;
    // An approval admitted over a view keeping the keys read: the refusal,
    // and whether W's and U's records were read.
    let admit = |c: &Chain, x: &Tx| {
        let (bytes, _) = c.bytes(x, t);
        let view = Reads { s: &c.s, keys: RefCell::new(Vec::new()) };
        let out = match tx::admit_signed_at(&view, &bytes, &c.rules, &Block { height: 9, time_ms: t }, &Native) {
            Ok(_) => None,
            Err(Fail::Rule(r)) => Some(r),
            Err(Fail::Stop(e)) => panic!("{e}"),
        };
        let read = view.keys.into_inner();
        (out, [&w, &u].map(|m| read.contains(&wallet::key(&m.w()))))
    };
    assert_eq!(admit(&c, &by_u), (Some(Reject::signatures(codes::KEY_IN_USE, 1)), [true, true]), "rule 3");
    let u_whole = spoil(&mut c, &u.w(), cut_short);
    assert_eq!(admit(&c, &by_v), (Some(unreadable()), [false, true]), "rule 2");
    for bad in S_SPOILS {
        let s_whole = spoil_s(&mut c, bad);
        // U's own record reads (step 8 reads it): rule 3 not applied, W's
        // record unread.
        restore(&mut c, &u.w(), u_whole.clone());
        assert_eq!(admit(&c, &by_u), (None, [false, true]), "rule 3 not applied, W's record unread");
        spoil(&mut c, &u.w(), cut_short);
        assert_eq!(admit(&c, &by_v), (None, [false, false]), "rule 2 not applied, U's record unread");
        assert_eq!(c.run(&by_v, t), Out::Ran(0x1002, 0, true), "the handler fails");
        restore_s(&mut c, s_whole);
    }
}

/// Whether `code`, executing `a` under `rules`, is an admission code
/// (`codes::is_inadmissible_for`) from a rule version 15 proposal handler:
/// none may be. A handler fails with its own codes, 0x1002 for a record that
/// can't be read (1.9); an admission code is step 9's, never charged.
fn admission_code(rules: &Rules, a: &chain_tx::envelope::Admitted, code: u16) -> bool {
    use chain_tx::ops::code as op;
    rules.proposal_actions()
        && matches!(a.tx.op_type, op::PROPOSAL_CREATE | op::PROPOSAL_APPROVE | op::PROPOSAL_EXECUTE)
        && code != 0
        && codes::is_inadmissible_for(a.tx.op_type, code)
}

/// What a block made of one transaction (5.1 step 4, as chain-block's
/// frame runs TXS): `None` for one the proposer leaves out (step 9's
/// refusal), its code and detail for one executed, a handler's failure
/// included.
type Placed = Option<(u16, u32)>;

impl Chain {
    /// `txs` at block time `t` as one block's TXS: each admitted on the
    /// block's state so far, then executed with section 6's fee step and the
    /// block's RU so far, its writes kept. `Err` is a stop: the block can't
    /// be judged.
    fn block(&mut self, txs: &[Tx], t: u64) -> Result<Vec<Placed>, String> {
        let block = Block { height: 9, time_ms: t };
        let fee_rules = FeeRules::v1();
        let params = Params::new(self.rules.clone());
        let mut ru_so_far = 0u64;
        let mut out = Vec::new();
        for x in txs {
            let (bytes, _) = self.bytes(x, t);
            let (a, signers) = match tx::admit_signed_at(&self.s, &bytes, &self.rules, &block, &Native) {
                Ok(v) => v,
                Err(Fail::Rule(_)) => {
                    out.push(None);
                    continue;
                }
                Err(Fail::Stop(e)) => return Err(format!("stopped at admission: {e}")),
            };
            let fees = BlockFees {
                fee_rules: &fee_rules,
                base_fees: vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)],
                ru_so_far,
                proposer: ([0xb0; 32], [0xb1; 32]),
            };
            let step = FeeStep::new(&fees, signers.fee_allowance, &self.rules);
            let env = Env { block, params: &params, tdh: &self.held, entry_ordinal: &EntryOrdinal::new() };
            match tx::execute_charged(&self.s, &env, &a, &signers.cosigners, &step) {
                Ok(TxOutcome::Executed(e)) => {
                    assert!(!admission_code(&self.rules, &a, e.code), "{:#06x}: a handler's admission code", e.code);
                    ru_so_far += e.fee.map_or(0, |f| f.ru_used);
                    self.s.apply(&e.diff).unwrap();
                    out.push(Some((e.code, e.detail)));
                }
                Ok(TxOutcome::Inadmissible(_)) => out.push(None),
                Err(e) => return Err(format!("stopped at execution: {e}")),
            }
        }
        Ok(out)
    }
}

/// One block holding, with W's record cut short, or past 4,020 bytes
/// though it decodes: Z's payment to U, Z's execution of the cancel (its
/// mark check reads W's record), U's approval with K (step 9 reads W's
/// record) and Z's second payment to U. The block forms: both payments
/// apply, the execution is in it, failed 0x1002 and charged, and U's
/// approval is left out, refused at step 9; nothing stops.
#[test]
fn a_block_with_a_member_record_that_cant_be_read_still_forms() {
    for bad in SPOILS {
        let (mut c, z, [w, u, _], id, exp) = held_world();
        let zk = Key::Eth(z.clone());
        let currency = cur(&c.rules);
        let to_u = address_word(&u.w());
        let pay = |amount| {
            Op::BalanceTransfer(BalanceTransfer {
                asset_id: currency,
                amount,
                recipient_kind: RECIPIENT_ADDRESS,
                recipient: to_u,
                memo: ZERO32,
            })
        };
        let txs = [
            tx(pay(ONE), z.address(), &zk),
            tx(execute(id, pa::PAIR_POLICY_CANCEL), z.address(), &zk),
            tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), u.w(), &u.b),
            tx(pay(2 * ONE), z.address(), &zk),
        ];
        spoil(&mut c, &w.w(), bad);
        let u_before = c.balance(&u.w());
        let placed = c.block(&txs, T0 + 4).expect("the block forms");
        assert_eq!(placed, vec![Some((0, 0)), Some((0x1002, 0)), None, Some((0, 0))]);
        assert_eq!(c.balance(&u.w()) - u_before, 3 * ONE, "both payments applied");
        assert_eq!(c.proposal(&id).status, Proposal::OPEN);
        assert_eq!(c.s_record().pending.map(|p| p.kind), Some(PendingPolicy::RECOVERY));
    }
}

/// What a failed execution is charged (1.9, 5.4): S's cancel proposal with
/// W's, V's and Z's bits set (members 0, 2 and 3), executed by U's phone.
/// The execution reads the set bits' records in ascending member index, each
/// charged as made, the first that can't be read refused before its read is
/// charged and nothing after it read. So with W's record (member 0) the
/// failing one, cut short or past 4,020 bytes alike (4,021 and 4,096), the
/// mark checks add nothing; with V's (member 2), W's read is charged, 12 RU
/// a byte, and V's is not, whatever V's length. W's record of exactly 4,020
/// bytes is read and charged in full, 48,240: nothing caps a read the
/// strict reading has let through, and nothing past it is ever priced.
#[test]
fn a_failed_execution_is_charged_for_the_reads_before_the_record_that_cant_be_read() {
    let op_work = |failing: usize, bad: Spoil, w_at_the_bound: bool| -> (u64, usize) {
        let (mut c, _, ms, id, exp) = held_world();
        let [w, u, v] = &ms;
        // V approves too, signing with U's phone, its recovery code.
        let by_v = tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), v.w(), &v.b);
        assert_eq!(c.run(&by_v, T0 + 3), Out::Ran(0, 0, false));
        assert_eq!(c.proposal(&id).member_bits, 0b1101);
        if w_at_the_bound {
            spoil(&mut c, &w.w(), |b| decodes_at(b, 4_020));
        }
        let w_bytes = c.s.get(&wallet::key(&w.w())).unwrap().unwrap().len();
        spoil(&mut c, &ms[failing].w(), bad);
        let ex = tx(execute(id, pa::PAIR_POLICY_CANCEL), u.w(), &u.p);
        assert!(matches!(c.run(&ex, T0 + 4), Out::Ran(0x1002, 0, _)), "charged, 0x1002");
        (c.last.op_work, w_bytes)
    };
    let (lowest, w_bytes) = op_work(0, cut_short, false);
    let (second, _) = op_work(2, cut_short, false);
    for bad in SPOILS {
        assert_eq!(op_work(0, bad, false).0, lowest, "W's record uncharged, whatever its length");
        assert_eq!(op_work(2, bad, false).0, second, "V's record uncharged, whatever its length");
    }
    assert_eq!(second - lowest, chain_tx::work::policy_read(w_bytes), "W's read charged before V's failed");
    let (edge, w_edge) = op_work(2, cut_short, true);
    assert_eq!(w_edge, 4_020);
    assert_eq!(WALLET_POLICY_READ_MAX, 48_240);
    assert_eq!(edge - lowest, WALLET_POLICY_READ_MAX, "W's 4,020 bytes read and charged in full");
}

/// A member's record of exactly 4,020 bytes, 1.29's bound, decoding: read
/// as the member's at step 9 and at the execution. U's approval with K,
/// which W holds, is refused 0x2217 (W's mark holds); Z's execution counts
/// W's bit and cancels S's recovery.
#[test]
fn a_members_record_at_the_bound_is_read() {
    let (mut c, z, [w, u, _], id, exp) = held_world();
    spoil(&mut c, &w.w(), |b| decodes_at(b, 4_020));
    let ap = tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), u.w(), &u.b);
    assert_eq!(c.run(&ap, T0 + 4), Out::Refused(Reject::signatures(codes::KEY_IN_USE, 1)));
    let zk = Key::Eth(z.clone());
    let ex = tx(execute(id, pa::PAIR_POLICY_CANCEL), z.address(), &zk);
    assert!(matches!(c.run(&ex, T0 + 5), Out::Ran(0, 0, _)));
    assert_eq!(c.s_record().pending, None, "the recovery cancelled");
}

// ------------------------------------------------------------ rule 3's order

/// A view of a state that keeps every key read.
struct Reads<'a> {
    s: &'a State,
    keys: RefCell<Vec<Vec<u8>>>,
}

impl StateView for Reads<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.keys.borrow_mut().push(key.to_vec());
        self.s.get(key)
    }
    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        self.s.range_counted(prefix, count)
    }
}

/// Rule 3's walk (the rule version 15 section's step 9): U (member 1) holds
/// W's recovery code B, W's co-signer, and V (member 2) W's phone P, entry
/// 0's. W's approval with P and B walks the other members with a set bit
/// and a marks entry in ascending member index, reading a member's record
/// where its ApprovalKeys list one of W's keys. U's record that can't be
/// read refuses W 0x0219 before V's is read; V's that can't be read
/// refuses W 0x0219 though U's mark holds, the walk going on past a holder;
/// both readable, 0x2217 names entry 0's P, the lowest of W's keys a holder
/// lists, though U, the holder of the later key, is met first.
#[test]
fn rule_3_walks_the_holders_in_member_order() {
    let w = member(0);
    let mut u = member(1);
    u.b = w.b.clone();
    let mut v = member(2);
    v.b = w.p.clone();
    let mut c = Chain::new(rv15(), vec![w.clone(), u.clone(), v.clone(), member(3)], &[], 2);
    let ws: Vec<[u8; 20]> = c.ms.iter().map(Member::w).collect();
    let new = Action::PolicySet(s_policy(&ws, 3));
    let exp = T0 + 10 * DAY_MS;
    let m3 = c.ms[3].clone();
    let id = pid(&c.ok(&tx(create(S, exp, new.clone()), m3.w(), &m3.p).co(&m3.b), T0));
    for x in [&u, &v] {
        c.ok(&tx(approve(id, exp, new.clone(), ACT_APPROVE), x.w(), &x.p).co(&x.b), T0 + 1_000);
    }
    let by_w = tx(approve(id, exp, new.clone(), ACT_APPROVE), w.w(), &w.p).co(&w.b);
    let t = T0 + 2_000;
    // W's approval admitted over a view keeping the keys read: the refusal,
    // and whether U's and V's records were read.
    let admit = |c: &Chain| {
        let (bytes, _) = c.bytes(&by_w, t);
        let view = Reads { s: &c.s, keys: RefCell::new(Vec::new()) };
        let out = match tx::admit_signed_at(&view, &bytes, &c.rules, &Block { height: 9, time_ms: t }, &Native) {
            Ok(_) => None,
            Err(Fail::Rule(r)) => Some(r),
            Err(Fail::Stop(e)) => panic!("{e}"),
        };
        let read = view.keys.into_inner();
        (out, [&u, &v].map(|x| read.contains(&wallet::key(&x.w()))))
    };
    let held = Reject::signatures(codes::KEY_IN_USE, 1);
    assert_eq!(admit(&c), (Some(held), [true, true]), "both read, entry 0's P named");
    for bad in SPOILS {
        let whole = spoil(&mut c, &u.w(), bad);
        assert_eq!(admit(&c), (Some(unreadable()), [true, false]), "U's refuses before V's is read");
        restore(&mut c, &u.w(), whole);
        let whole = spoil(&mut c, &v.w(), bad);
        assert_eq!(admit(&c), (Some(unreadable()), [true, true]), "past U, a holder, to V's");
        restore(&mut c, &v.w(), whole);
    }
    assert_eq!(admit(&c), (Some(held), [true, true]));
}

/// Each member's record read at most once across rules 2 and 3 (the rule
/// version 15 section's step 9, 5.4): V's recovery code is U's phone, U's
/// own address, and U approved S's payment with its phone and its recovery
/// code. V's approval with its phone and that code reads U's record for
/// rule 2 (U is no plain member), then meets U again in rule 3, U's
/// ApprovalKeys listing the code. U has since changed its rules, so its
/// mark no longer holds and V's approval is admitted. Step 9's reads: the
/// Proposal, S's policy at 12 RU a byte, U's ApprovalKeys, and U's record
/// once.
#[test]
fn a_members_record_met_by_both_rules_is_read_once() {
    let plain = Wallet::from_seed(b"rv15 read once plain member");
    let u = member(1);
    let mut v = member(2);
    v.b = u.p.clone();
    let mut c = Chain::new(rv15(), vec![member(0), u.clone(), v.clone()], std::slice::from_ref(&plain), 3);
    bind_x(&mut c, &plain);
    let pay = Action::Transfer(BalanceTransfer {
        asset_id: cur(&c.rules),
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    });
    let exp = T0 + 10 * DAY_MS;
    let pk = Key::Eth(plain.clone());
    let id = pid(&c.ok(&tx(create(S, exp, pay.clone()), plain.address(), &pk).principal(X), T0));
    c.ok(&tx(approve(id, exp, pay.clone(), ACT_APPROVE), u.w(), &u.p).co(&u.b), T0 + 1);
    let mut rec = wallet::record(&c.s, &u.w()).unwrap().unwrap();
    rec.seq += 1;
    wallet::put(&mut c.s, &u.w(), &rec, false).unwrap();
    let by_v = tx(approve(id, exp, pay.clone(), ACT_APPROVE), v.w(), &v.p).co(&v.b);
    let t = T0 + 2;
    let (bytes, _) = c.bytes(&by_v, t);
    let (a, _) = tx::admit_signed_at(&c.s, &bytes, &c.rules, &Block { height: 9, time_ms: t }, &Native).unwrap();
    let Op::ProposalApprove3(o) = &a.op else { panic!("an approval") };
    let verdict = Verdict { path: Path::Approve, set: 0b11, helpers: false, everyday_spend: None, counts: true };
    let signers = [v.p.address(), v.b.address()];
    let step = pa_exec::step9_approve3(&c.s, &c.rules, &a, o, &v.w(), &signers, &verdict, t).unwrap();
    let read = c.rules.prices().read();
    let s_bytes = chain_exec::tx::policy_read_bytes(&c.s, &S).unwrap().unwrap();
    let u_bytes = wallet::record_bytes(&c.s, &u.w()).unwrap().unwrap();
    let once = read + chain_tx::work::policy_read(s_bytes) + read + chain_tx::work::policy_read(u_bytes);
    assert_eq!(step, pa_exec::Approve3Step { safety: false, reads: once }, "U's record read once");
    assert!(matches!(c.run(&by_v, t), Out::Ran(0, 0, _)), "V's approval admitted");
}

// ------------------------------------------------------------ S's record that can't be read

/// S's record bytes `v` as a value of exactly `n` bytes that still decodes
/// as S's AccountPolicy at `schemaVersion` 1: its waiting recovery's policy
/// given nodes, never run before the recovery is due, as long as it takes.
/// The policy in force and `seq`, so the policy's hash, stay S's.
fn s_decodes_at(v: &[u8], n: usize) -> Vec<u8> {
    let rec = policy::record(&OneValue(v), &S).unwrap().unwrap();
    let with = |args: &[usize]| {
        let mut r = rec.clone();
        let pending = r.pending.as_mut().expect("a waiting recovery");
        pending.policy.nodes.extend(args.iter().map(|&len| PolicyNode {
            class: class::RECOVERY,
            op: node::MEMBER,
            inputs: vec![],
            arg: vec![0; len],
        }));
        let mut scratch = State::new();
        policy::put(&mut scratch, &S, &r).unwrap();
        scratch.get(&keys::account_policy(&S)).unwrap().unwrap()
    };
    let bare = with(&[]).len();
    let per_node = with(&[0]).len() - bare;
    let k = (n - bare).div_ceil(per_node + 64);
    let mut left = n - bare - k * per_node;
    let args: Vec<usize> = (0..k)
        .map(|_| {
            let a = left.min(64);
            left -= a;
            a
        })
        .collect();
    let bytes = with(&args);
    assert_eq!(bytes.len(), n, "S's record of {n} bytes");
    let back = policy::record(&OneValue(&bytes), &S).unwrap().unwrap();
    assert_eq!((back.policy, back.seq), (rec.policy, rec.seq), "it decodes, its policy in force unchanged");
    bytes
}

/// S's record past 1.9's bound for a principal's record, 4,022 bytes,
/// though it decodes: 4,023 bytes.
fn s_past_the_bound(v: &[u8]) -> Vec<u8> {
    s_decodes_at(v, 4_023)
}

/// S's record at 4.1's 4,096, decoding.
fn s_at_4_096(v: &[u8]) -> Vec<u8> {
    s_decodes_at(v, 4_096)
}

/// The ways S's record can't be read, for each test.
const S_SPOILS: [Spoil; 3] = [cut_short, s_past_the_bound, s_at_4_096];

/// S's record replaced by `bad` of its bytes; the bytes it had.
fn spoil_s(c: &mut Chain, bad: Spoil) -> Vec<u8> {
    let k = keys::account_policy(&S);
    let whole = c.s.get(&k).unwrap().unwrap();
    c.s.set(&k, bad(&whole)).unwrap();
    whole
}

fn restore_s(c: &mut Chain, whole: Vec<u8>) {
    c.s.set(&keys::account_policy(&S), whole).unwrap();
}

/// PROPOSAL_CREATE opVersion 2 with S's record that can't be read: check 1
/// fails 0x1002 naming field 1 (1.9), its read uncharged, cut short or past
/// the bound alike; readable again, the create runs.
#[test]
fn an_unreadable_s_fails_create_2_at_check_1() {
    let z = Wallet::from_seed(b"rv15 unreadable S creator");
    let zk = Key::Eth(z.clone());
    let mut c = Chain::new(rv15(), vec![member(0), member(1)], std::slice::from_ref(&z), 2);
    let w0 = c.ms[0].w();
    pending_recovery(&mut c, s_policy(&[w0], 1), T0);
    let cr = tx(create(S, T0 + 20 * DAY_MS, cancel_recovery()), z.address(), &zk);
    let mut op_work = Vec::new();
    for bad in S_SPOILS {
        let whole = spoil_s(&mut c, bad);
        assert!(matches!(c.run(&cr, T0 + 1), Out::Ran(0x1002, 0x0001_0000, _)), "0x1002, field 1");
        op_work.push(c.last.op_work);
        restore_s(&mut c, whole);
    }
    assert!(op_work.iter().all(|w| *w == op_work[0]), "S's read uncharged, whatever its length: {op_work:?}");
    c.ok(&cr, T0 + 2);
}

/// APPROVE and EXECUTE at opVersions 3 and 1 with S's record that can't be
/// read: step 9 takes no approval (V's approval, which reads members'
/// records at step 9, is admitted), and each handler fails 0x1002, no
/// detail, charged, S's read uncharged; the proposal stays as it was.
/// Readable again, each runs.
#[test]
fn an_unreadable_s_fails_approve_and_execute_at_both_versions() {
    let (mut c, z, [_, _, v], id, exp) = held_world();
    let zk = Key::Eth(z.clone());
    let e = Wallet::from_seed(b"rv15 unreadable S identity wallet");
    let ek = Key::Eth(e.clone());
    bind_x(&mut c, &e);
    let approve3 = tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), v.w(), &v.b);
    let execute3 = tx(execute(id, pa::PAIR_POLICY_CANCEL), z.address(), &zk);
    let a1 = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals: vec![vec![0; 65]] });
    let approve1 = tx(a1, e.address(), &ek).principal(X);
    let e1 = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
    let execute1 = tx(e1, e.address(), &ek).principal(X);
    let before = c.proposal(&id);
    let cases = [("approve3", &approve3), ("execute3", &execute3), ("approve1", &approve1), ("execute1", &execute1)];
    for (name, x) in cases {
        let mut op_work = Vec::new();
        for bad in S_SPOILS {
            let whole = spoil_s(&mut c, bad);
            assert!(matches!(c.run(x, T0 + 4), Out::Ran(0x1002, 0, _)), "{name}: 0x1002, no detail");
            op_work.push(c.last.op_work);
            restore_s(&mut c, whole);
        }
        assert!(
            op_work.iter().all(|w| *w == op_work[0]),
            "{name}: S's read uncharged, whatever its length: {op_work:?}"
        );
        assert_eq!(c.proposal(&id), before, "{name}: the proposal as it was");
    }
    // Readable again: V's approval counts and Z's execution cancels the
    // recovery.
    assert_eq!(c.run(&approve3, T0 + 5), Out::Ran(0, 0, false));
    assert!(matches!(c.run(&execute3, T0 + 6), Out::Ran(0, 0, _)));
    assert_eq!(c.s_record().pending, None);
}

/// One block holding, with S's record cut short: Z's payment to U, Z's
/// execution of the cancel, V's approval of it and Z's second payment. The
/// block forms: both payments apply, the execution and the approval are in
/// it, each failed 0x1002 and charged; nothing stops.
#[test]
fn a_block_with_an_unreadable_s_still_forms() {
    let (mut c, z, [_, u, v], id, exp) = held_world();
    let zk = Key::Eth(z.clone());
    let currency = cur(&c.rules);
    let to_u = address_word(&u.w());
    let pay = |amount| {
        Op::BalanceTransfer(BalanceTransfer {
            asset_id: currency,
            amount,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: to_u,
            memo: ZERO32,
        })
    };
    let txs = [
        tx(pay(ONE), z.address(), &zk),
        tx(execute(id, pa::PAIR_POLICY_CANCEL), z.address(), &zk),
        tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), v.w(), &v.b),
        tx(pay(2 * ONE), z.address(), &zk),
    ];
    spoil_s(&mut c, cut_short);
    let u_before = c.balance(&u.w());
    let placed = c.block(&txs, T0 + 4).expect("the block forms");
    assert_eq!(placed, vec![Some((0, 0)), Some((0x1002, 0)), Some((0x1002, 0)), Some((0, 0))]);
    assert_eq!(c.balance(&u.w()) - u_before, 3 * ONE, "both payments applied");
    assert_eq!(c.proposal(&id).status, Proposal::OPEN);
}

/// Step 9 of V's approval of S's cancel (rule version 15's "S's own
/// record"): S's record is checked before its read is priced. One that
/// can't be read, cut short or past 4,022 bytes though it decodes, prices
/// nothing for S: step 9's reads are the Proposal's alone, rules 2 and 3
/// read nothing, and there is no safety approval, so the approval is
/// admitted as any approval, its charge counting against V's allowance,
/// and fails 0x1002 at its handler. S's record of exactly 4,022 bytes is
/// read and priced at 12 RU a byte, as at its own length, and V's approval
/// is the safety approval it is.
#[test]
fn step_9_prices_s_only_once_it_reads() {
    // Step 9's reads for V's approval, its outcome, and S's record's length,
    // S's record made `bad` of its bytes.
    let case = |bad: Spoil| -> (pa_exec::Approve3Step, Out, usize) {
        let (mut c, _, [_, _, v], id, exp) = held_world();
        spoil_s(&mut c, bad);
        let s_bytes = c.s.get(&keys::account_policy(&S)).unwrap().unwrap().len();
        let x = tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), v.w(), &v.b);
        let t = T0 + 4;
        let (bytes, _) = c.bytes(&x, t);
        let (a, _) = tx::admit_signed_at(&c.s, &bytes, &c.rules, &Block { height: 9, time_ms: t }, &Native).unwrap();
        let Op::ProposalApprove3(o) = &a.op else { panic!("an approval") };
        // V signs with its recovery code B, member 1 of its rules (STOP).
        let verdict = Verdict { path: Path::Approve, set: 0b10, helpers: false, everyday_spend: None, counts: true };
        let step = pa_exec::step9_approve3(&c.s, &c.rules, &a, o, &v.w(), &[v.b.address()], &verdict, t).unwrap();
        (step, c.run(&x, t), s_bytes)
    };
    let read = rv15().prices().read();
    for bad in S_SPOILS {
        let (step, out, _) = case(bad);
        assert_eq!(step, pa_exec::Approve3Step { safety: false, reads: read }, "nothing priced for S");
        assert_eq!(out, Out::Ran(0x1002, 0, true), "admitted as any approval, then 0x1002");
    }
    let (own, out, own_bytes) = case(|v| v.to_vec());
    assert_eq!(out, Out::Ran(0, 0, false), "the safety approval");
    assert!(own.safety);
    let (edge, out, edge_bytes) = case(|v| s_decodes_at(v, 4_022));
    assert_eq!((edge_bytes, out), (4_022, Out::Ran(0, 0, false)));
    let policy_read = chain_tx::work::policy_read;
    assert_eq!(edge.reads - own.reads, policy_read(4_022) - policy_read(own_bytes), "S's 4,022 bytes priced");
}

/// Step 9's charge when the proposal takes no approvals (the rule version 15
/// section, "What step 9 reads for rules 2 and 3" and "When the proposal no
/// longer takes approvals"): the Proposal, 3,700, then S's policy, the
/// body's `account`, at 12 RU a byte, both read before step 9 finds the
/// proposal takes nothing, and nothing after; a record of that account that
/// can't be read, cut short or 4,023 bytes, checked first and not charged.
/// V's approval of S's cancel, through step 9 alone:
/// (a) the proposal expired, S readable: 3,700 + 12 x S's bytes;
/// (b) expired, S's record cut short or past its bound: 3,700;
/// (c) open, the body naming Y, another shared account: 3,700 + 12 x Y's
///     bytes; and 3,700 with Y's record cut short.
#[test]
fn step_9_charges_the_proposal_and_s_when_the_proposal_takes_nothing() {
    let (mut c, _, [_, _, v], id, exp) = held_world();
    let read = c.rules.prices().read();
    assert_eq!(read, 3_700);
    // Step 9's reads of V's approval naming `account`, at `t`: V signs with
    // its recovery code B, member 1 of its rules.
    let reads = |c: &Chain, account: B32, t: u64| -> u64 {
        let body =
            ProposalApprove3 { proposal_id: id, account, action: cancel_recovery(), expires_at: exp, act: ACT_APPROVE };
        let x = tx(Op::ProposalApprove3(Box::new(body)), v.w(), &v.b);
        let (bytes, _) = c.bytes(&x, t);
        let a = chain_tx::envelope::admit(&bytes, &c.rules).unwrap();
        let Op::ProposalApprove3(o) = &a.op else { panic!("an approval") };
        let verdict = Verdict { path: Path::Approve, set: 0b10, helpers: false, everyday_spend: None, counts: true };
        let step = pa_exec::step9_approve3(&c.s, &c.rules, &a, o, &v.w(), &[v.b.address()], &verdict, t).unwrap();
        assert!(!step.safety, "no safety approval");
        step.reads
    };
    let bytes_of = |c: &Chain, account: &B32| chain_exec::tx::policy_read_bytes(&c.s, account).unwrap().unwrap() as u64;
    // (a) Expired, S readable.
    let s_bytes = bytes_of(&c, &S);
    assert_eq!(reads(&c, S, exp), read + 12 * s_bytes, "the Proposal and S, {s_bytes} bytes");
    // (b) Expired, S's record that can't be read.
    for bad in S_SPOILS {
        let whole = spoil_s(&mut c, bad);
        assert_eq!(reads(&c, S, exp), read, "the Proposal alone, S not charged");
        restore_s(&mut c, whole);
    }
    // (c) Open, the body naming Y.
    const Y: B32 = [0x5c; 32];
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut c.s, &keys::principal(&Y), &sp).unwrap();
    let y_policy = s_policy(&[c.ms[0].w(), c.ms[2].w()], 1);
    policy::put(&mut c.s, &Y, &AccountPolicy { policy: y_policy, pending: None, seq: 0 }).unwrap();
    let y_bytes = bytes_of(&c, &Y);
    assert_ne!(y_bytes, s_bytes, "Y's record and S's tell apart");
    assert_eq!(reads(&c, Y, T0 + 4), read + 12 * y_bytes, "the Proposal and Y, {y_bytes} bytes");
    let k = keys::account_policy(&Y);
    let whole = c.s.get(&k).unwrap().unwrap();
    c.s.set(&k, cut_short(&whole)).unwrap();
    assert_eq!(reads(&c, Y, T0 + 4), read, "the Proposal alone, Y not charged");
}

/// The handlers' order (the reference's `takes`): a proposal that takes
/// nothing more fails 0x2208 naming field 1 before S's record is read, so
/// with S's record that can't be read too, APPROVE and EXECUTE at
/// opVersions 3 and 1 on a proposal past its `expiresMs` fail 0x2208, not
/// 0x1002; S's record readable again, the same.
#[test]
fn a_closed_proposal_fails_0x2208_before_s_is_read() {
    let (mut c, z, [_, _, v], id, exp) = held_world();
    let zk = Key::Eth(z.clone());
    let e = Wallet::from_seed(b"rv15 closed before S identity wallet");
    let ek = Key::Eth(e.clone());
    bind_x(&mut c, &e);
    let approve3 = tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), v.w(), &v.b);
    let execute3 = tx(execute(id, pa::PAIR_POLICY_CANCEL), z.address(), &zk);
    let a1 = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals: vec![vec![0; 65]] });
    let approve1 = tx(a1, e.address(), &ek).principal(X);
    let e1 = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
    let execute1 = tx(e1, e.address(), &ek).principal(X);
    let cases = [("approve3", &approve3), ("execute3", &execute3), ("approve1", &approve1), ("execute1", &execute1)];
    for (name, x) in cases {
        for bad in S_SPOILS {
            let whole = spoil_s(&mut c, bad);
            assert!(matches!(c.run(x, exp), Out::Ran(0x2208, 0x0001_0000, _)), "{name}: 0x2208 first");
            restore_s(&mut c, whole);
        }
        assert!(matches!(c.run(x, exp + 1), Out::Ran(0x2208, 0x0001_0000, _)), "{name}: closed");
    }
}
