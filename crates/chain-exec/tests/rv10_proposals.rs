//! Proposal mode on the first chain (P61 1.12 with the proposals row's
//! definition, `chain_tx::proposals::open`, over the shared accounts row's),
//! from signed bytes to state with section 6's fee step, under
//! `Rules::proposals_preview` and rule version 6's price table (`W1`):
//! - a proposal's life: PROPOSAL_CREATE, PROPOSAL_APPROVE and
//!   PROPOSAL_EXECUTE by an identity's wallet, each metered at the row's
//!   `W1` prices, the action moving the shared account's own balance and
//!   the fee the submitter's (rule version 7's payer);
//! - PROPOSAL_END and PROPOSAL_PURGE at the row's item prices, and 1.12's
//!   three cases against the system budget's share of the RU target;
//! - the worst PROPOSAL_APPROVE, 44 entries each counted, at its ruUsed;
//! - a proposal across rule versions, until the switch to $6529; closed
//!   while a definition's `maxAmount` is below its action's amount and
//!   reopened by a later one, with approvals under that later rule version;
//! - the identity's leftover as payer, the daily fee allowance only when
//!   the identity pays, an EXECUTE whose transfer fails, a REP-weighted rule
//!   with a creator no rule names and its aliases, and a TDH-weighted rule's
//!   sums;
//! - POLICY_CANCEL kind 3 of a non-member's proposal, then its PROPOSAL_END;
//! - step 6's order on an approval batch;
//! - the shared accounts row alone (no `proposals::open`) refuses the three
//!   operations at step 1.

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::tdh::{HeldLists, Lists, TdhLeaf};
use chain_exec::typed::{
    self, AccountPolicy, BindingScan, FeeSpend, IdentityImport, Meta, Principal, Proposal, ProposalCount, RatingScan,
    RatingTotal, TdhDay,
};
use chain_exec::{items, membership, policy, tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::{records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{
    BalanceTransfer, Op, PolicyCancel, ProposalApprove, ProposalCreate, ProposalExecute, RepRead, RECIPIENT_ADDRESS,
    RECIPIENT_PRINCIPAL,
};
use chain_tx::rules::Rules;
use chain_tx::shared::{self, Policy, PolicyMember, PolicyNode};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;

const NETWORK: B32 = [0x7a; 32];
const X: B32 = [0xa1; 32];
const S: B32 = [0x5a; 32];
const T0: u64 = 1_800_000_000_000;
const DAY: u32 = 20_833;
const ONE: u128 = 1_000_000_000_000_000_000;

fn wallet(name: &str) -> Wallet {
    Wallet::from_seed(format!("rv10 proposals wallet {name}").as_bytes())
}
fn a() -> Wallet {
    wallet("A")
}
fn b() -> Wallet {
    wallet("B")
}
/// An address that never signed: the transfer's recipient.
const TO: [u8; 20] = [0x5e; 20];

fn cur() -> B32 {
    chain_tx::ids::asset_fake6529()
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(1, vec![], vec![i])
}

/// S's policy over A and B: MONEY `ANY [ALL [A, B], ALL [A, AFTER t]]`, a
/// proposal-mode rule A and B meet at once and A alone from t; POLICY
/// `ALL [A, B]`.
fn s_policy() -> Policy {
    let t = (T0 + 365 * 86_400_000).to_be_bytes().to_vec();
    let money = vec![
        m(0),
        m(1),
        PolicyNode::new(2, vec![0, 1], vec![]),
        PolicyNode::new(5, vec![], t),
        PolicyNode::new(2, vec![0, 3], vec![]),
        PolicyNode::new(3, vec![2, 4], vec![]),
    ];
    let both = vec![m(0), m(1), PolicyNode::new(2, vec![0, 1], vec![])];
    let members = [a(), b()].iter().map(|w| PolicyMember { kind: 1, id: w.key_id() }).collect();
    Policy::from_rules(members, vec![(1, money), (2, both)])
}

/// X of A and B, both imports done, day DAY applied with an empty wallet
/// list; shared account S under `s_policy` with 10 coins; A's address 50.
fn world(rules: &Rules) -> (State, HeldLists) {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: a().address(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&X), &pr).unwrap();
    for w in [a(), b()] {
        membership::bind(&mut s, &X, &w.address(), membership::VIA_JOINED, 0, 1, rules.ptdh()).unwrap();
        records::write(&mut s, &keys::receivable(&w.address()), vec![]).unwrap();
    }
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &sp).unwrap();
    policy::put(&mut s, &S, &AccountPolicy { policy: s_policy(), pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Principal, &S, &cur(), 10 * ONE).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Address, &a().key_id(), &cur(), 50 * ONE).unwrap();
    let mut held = HeldLists::new();
    let lists = held.insert_lists(DAY, Lists::default()).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
    let td = TdhDay { wallet_root: lists.wallet_root, ..TdhDay::default() };
    typed::put(&mut s, &keys::tdh_day(DAY), &td).unwrap();
    (s, held)
}

fn signed(op: &Op, by: &Wallet, nonce: u64) -> Vec<u8> {
    signed_as(op, by, X, nonce, 3_000_000)
}

/// `op` for `principal`, signed by `by` at `nonce` with `max_work`, and a
/// `max_fee` of 20 coins.
fn signed_as(op: &Op, by: &Wallet, principal: B32, nonce: u64, max_work: u64) -> Vec<u8> {
    signed_with(op, by, None, principal, nonce, max_work)
}

/// `signed_as` with a co-signer after entry 0.
fn signed_with(op: &Op, by: &Wallet, co: Option<&Wallet>, principal: B32, nonce: u64, max_work: u64) -> Vec<u8> {
    signed_by(op, by.key_id(), by, co.as_slice(), principal, nonce, max_work)
}

/// `op` for `principal` with header `key_id`, entry 0 signed by `by` (a
/// wallet with a policy's member key when `key_id` names the wallet), then
/// `co` as co-signers in ascending address order, as step 8 asks.
fn signed_by(op: &Op, key_id: B32, by: &Wallet, co: &[&Wallet], principal: B32, nonce: u64, max_work: u64) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal,
        key_type: 1,
        key_id,
        nonce,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_fee: 20 * ONE,
        max_work,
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
    let mut co: Vec<&&Wallet> = co.iter().collect();
    co.sort_by_key(|w| w.address());
    tx.signatures = vec![by.entry(&id)];
    tx.signatures.extend(co.iter().map(|w| w.cosigner_entry(&id)));
    tx.encode().unwrap()
}

/// Steps 1 to 10 with section 6's fee step at rule version 1's base fees:
/// the outcome, the txId and the wallet fee coverage chose.
fn charged(
    s: &State,
    held: &HeldLists,
    rules: &Rules,
    bytes: &[u8],
) -> (Result<Executed, Reject>, B32, Option<[u8; 20]>) {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let (adm, signers) = match tx::admit_signed_at(s, bytes, rules, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return (Err(r), [0; 32], None),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let fee_rules = FeeRules::v1();
    let base = vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees: base, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, rules);
    let params = Params::new(rules.clone());
    let env = Env { block, params: &params, tdh: held, entry_ordinal: &EntryOrdinal::new() };
    let out = match tx::execute_charged(s, &env, &adm, &signers.cosigners, &step).unwrap() {
        TxOutcome::Executed(e) => Ok(e),
        TxOutcome::Inadmissible(r) => Err(r),
    };
    (out, adm.tx_id, step.wallet())
}

fn holding(s: &State, kind: HolderKind, holder: &B32) -> u128 {
    chain_exec::money::balance(s, kind, holder, &cur()).unwrap()
}

fn s_policy_read(s: &State) -> u64 {
    chain_exec::work::policy_read(tx::policy_read_bytes(s, &S).unwrap().unwrap())
}

/// 1.12's bound under rule set `r`: the system budget's share of the RU
/// target, in basis points. On the first chain systemWorkBps 1,000 of maxRu
/// 20,000,000 is 2,000,000 RU of the 10,000,000 target: 2,000. Rule set
/// L's is 500.
fn share_bps(r: &Rules) -> u64 {
    let ru = r.fee_resources.iter().find(|(_, f)| f.kind == chain_tx::rules::KIND_RU);
    r.system_work_ru() * 10_000 / ru.expect("an RU fee resource").1.target_per_slot
}

/// A transfer of `amount` from the account to TO's address.
fn to(amount: u128) -> BalanceTransfer {
    BalanceTransfer {
        asset_id: cur(),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: [0; 32],
    }
}

/// S's proposal of `action`, expiring in 10 days.
fn terms_of(action: BalanceTransfer) -> ProposalCreate {
    ProposalCreate { account: S, expires_at: T0 + 10 * 86_400_000, op_type: 0x0901, action }
}

/// The queue run at the end of the day `expires_at` falls in, once its
/// bucket has passed.
fn end_of(s: &mut State, held: &HeldLists, r: &Rules, expires_at: u64) -> items::QueueRun {
    let after = (expires_at / chain_state::queue::BUCKET_MS + 1) * chain_state::queue::BUCKET_MS;
    let params = Params::new(r.clone());
    let env = Env {
        block: Block { height: 99, time_ms: after },
        params: &params,
        tdh: held,
        entry_ordinal: &EntryOrdinal::new(),
    };
    items::run_queue(s, &env, 64, 1_000_000).unwrap()
}

/// S's proposal of `action`, created by A at nonce `n` and approved by A
/// and B at `n + 1`: its id.
fn approved(s: &mut State, held: &HeldLists, r: &Rules, action: BalanceTransfer, n: u64) -> B32 {
    let terms = terms_of(action);
    let (out, tx_id, _) = charged(s, held, r, &signed(&Op::ProposalCreate(terms.clone()), &a(), n));
    let e = out.expect("CREATE admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    let id = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PROPOSAL);
    let digest = shared::approve_digest(&NETWORK, &id, &terms);
    let approvals = vec![a().sign(&digest).to_vec(), b().sign(&digest).to_vec()];
    let op = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals });
    let (out, _, _) = charged(s, held, r, &signed(&op, &a(), n + 1));
    let e = out.expect("APPROVE admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    id
}

/// The principal `identities` makes for its `i`th wallet.
fn identity_of(i: u64) -> B32 {
    let mut p = [0xc0; 32];
    p[24..].copy_from_slice(&i.to_be_bytes());
    p
}

/// `n` identities of one bound wallet each: their wallets.
fn identities(s: &mut State, rules: &Rules, n: usize) -> Vec<Wallet> {
    (0..n)
        .map(|i| {
            let w = wallet(&format!("approver {i}"));
            let p = identity_of(i as u64);
            let pr = Principal { kind: 1, status: 1, anchor: w.address(), ..Principal::default() };
            typed::put(s, &keys::principal(&p), &pr).unwrap();
            membership::bind(s, &p, &w.address(), membership::VIA_JOINED, 0, 1, rules.ptdh()).unwrap();
            w
        })
        .collect()
}

/// What one proposal of S costs and causes: its PROPOSAL_CREATE's ruUsed,
/// its one PROPOSAL_APPROVE's (0 with none), the queue's work at the end of
/// expiry's day, and the approvers counted.
struct Case {
    create: u64,
    approve: u64,
    items: u64,
    counted: u32,
}

/// A creates a proposal of S; with `n` above 0 A then submits one
/// PROPOSAL_APPROVE carrying `n` approvals (A's own for 1, else one from
/// each of `n` identities); the queue then runs it to its end.
fn case(r: &Rules, n: usize) -> Case {
    let (mut s, held) = world(r);
    let ws = if n == 1 { vec![a()] } else { identities(&mut s, r, n) };
    let terms = terms_of(to(ONE));
    let (out, tx_id, _) = charged(&s, &held, r, &signed(&Op::ProposalCreate(terms.clone()), &a(), 0));
    let e = out.expect("CREATE admitted");
    assert_eq!(e.code, 0);
    let create = e.ru_used;
    s.apply(&e.diff).unwrap();
    let id = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PROPOSAL);
    let mut approve = 0;
    if n > 0 {
        let digest = shared::approve_digest(&NETWORK, &id, &terms);
        let approvals = ws.iter().map(|w| w.sign(&digest).to_vec()).collect();
        let op = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals });
        let (out, _, _) = charged(&s, &held, r, &signed_as(&op, &a(), X, 1, 6_000_000));
        let e = out.expect("APPROVE admitted");
        assert_eq!(e.code, 0);
        approve = e.ru_used;
        s.apply(&e.diff).unwrap();
    }
    let counted = typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap().approvals;
    let items = end_of(&mut s, &held, r, terms.expires_at).work;
    assert!(!records::exists(&s, &keys::proposal(&id)).unwrap(), "the Proposal is gone");
    Case { create, approve, items, counted }
}

#[test]
fn a_proposals_life_at_the_rows_prices() {
    let r = Rules::proposals_preview(NETWORK);
    assert!(r.proposals());
    let p = r.prices();
    let (mut s, held) = world(&r);
    let action = BalanceTransfer {
        asset_id: cur(),
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: [0; 32],
    };
    let terms = ProposalCreate { account: S, expires_at: T0 + 10 * 86_400_000, op_type: 0x0901, action };
    // CREATE by A, a member: X's leftover is 0, so A's address pays.
    let (out, tx_id, payer) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms.clone()), &a(), 0));
    let e = out.expect("CREATE admitted");
    let create_ru = e.ru_used;
    assert_eq!((e.code, payer), (0, Some(a().address())));
    assert_eq!(e.op_work, 108_600 + s_policy_read(&s), "CREATE: the row's opWork and S's policy read");
    s.apply(&e.diff).unwrap();
    let id = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PROPOSAL);
    let pr = typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap();
    assert_eq!((pr.status, pr.account, pr.rule_version, pr.snapshot_day), (Proposal::OPEN, S, r.version, DAY));
    // APPROVE by A with A's and B's approvals: both bits; X counts once.
    let digest = shared::approve_digest(&NETWORK, &id, &terms);
    let approvals = vec![a().sign(&digest).to_vec(), b().sign(&digest).to_vec()];
    let approve = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals });
    let (out, _, _) = charged(&s, &held, &r, &signed(&approve, &a(), 1));
    let e = out.expect("APPROVE admitted");
    let approve_ru = e.ru_used;
    assert_eq!(e.code, 0);
    assert_eq!(e.op_work, 30_700 + s_policy_read(&s) + 2 * p.approval(), "APPROVE: two entries at 106,800");
    s.apply(&e.diff).unwrap();
    let pr = typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap();
    assert_eq!((pr.member_bits, pr.approvals), (0b11, 1));
    // EXECUTE: ALL [A, B] holds; the transfer leaves S's own balance.
    let (s_before, a_before) =
        (holding(&s, HolderKind::Principal, &S), holding(&s, HolderKind::Address, &a().key_id()));
    let execute = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
    let (out, _, payer) = charged(&s, &held, &r, &signed(&execute, &a(), 2));
    let e = out.expect("EXECUTE admitted");
    let execute_ru = e.ru_used;
    assert_eq!((e.code, payer), (0, Some(a().address())));
    let transfer = chain_tx::work::base_op_work_in(0x0901, &r).unwrap();
    assert_eq!(e.op_work, 62_900 + s_policy_read(&s) + transfer, "EXECUTE: the row's opWork and the action's");
    let fee = e.fee.as_ref().expect("charged").charge;
    s.apply(&e.diff).unwrap();
    assert_eq!(holding(&s, HolderKind::Principal, &S), s_before - ONE, "the action moves S's balance alone");
    assert_eq!(holding(&s, HolderKind::Address, &address_word(&TO)), ONE);
    assert_eq!(holding(&s, HolderKind::Address, &a().key_id()), a_before - fee, "the submitter pays the fee");
    let pr = typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap();
    assert_eq!(pr.status, Proposal::EXECUTED);
    // At the end of expiry's bucket: PROPOSAL_END (27,200) and its
    // PROPOSAL_PURGE of the one approver (16,100 + 14,100) under W1. A
    // bucket runs once its day has passed.
    let ran = end_of(&mut s, &held, &r, terms.expires_at);
    assert_eq!(ran.ran.len(), 2, "END, then its PURGE");
    assert_eq!(ran.work, 27_200 + 16_100 + 14_100);
    assert!(!records::exists(&s, &keys::proposal(&id)).unwrap(), "the Proposal is gone");
    // 1.12's bound: the items' work against the RU the proposal's
    // transactions used (ruUsed), below the system budget's share of the RU
    // target, 2,000 basis points on the first chain.
    let share = share_bps(&r);
    assert_eq!(share, 2_000);
    assert_eq!(share_bps(&Rules::with_later_ops(NETWORK)), 500, "1.12's 5% under rule set L");
    let user = create_ru + approve_ru + execute_ru;
    let life = ran.work * 10_000 / user;
    println!("rv10 ruUsed: create {create_ru}, approve {approve_ru}, execute {execute_ru}; items {}", ran.work);
    println!("rv10 system work: the life {life} of {share} basis points");
    assert_eq!((create_ru, approve_ru, execute_ru, life), (250_626, 358_676, 238_776, 676), "the section's figures");
    assert!(life < share, "{life} basis points of a proposal's life");
}

/// 1.12's three cases under W1 (5.4), through the handlers: the system work
/// a proposal causes stays below the system budget's share of the RU
/// target, 2,000 basis points, of the user RU that paid for it. A proposal
/// created and never approved runs its PROPOSAL_END alone; one approver
/// adds a PROPOSAL_PURGE of one; 16, a full chunk, a PROPOSAL_PURGE of 16.
#[test]
fn the_three_cases_of_1_12_stay_under_the_system_share() {
    let r = Rules::proposals_preview(NETWORK);
    let (p, share) = (r.prices(), share_bps(&r));
    // The section's table: each case's APPROVE and basis points, after a
    // CREATE of 250,626 RU.
    for (n, items, approve_ru, bps_want) in [
        (0usize, p.proposal_end(), 0, 1_085),
        (1, p.proposal_end() + p.purge_base() + p.purge_per_approver(), 251_876, 1_142),
        (16, p.proposal_end() + p.purge_base() + 16 * p.purge_per_approver(), 2_183_876, 1_104),
    ] {
        let c = case(&r, n);
        assert_eq!((c.items, c.counted), (items, n as u32), "{n} approvers");
        let (create, approve, work) = (c.create, c.approve, c.items);
        let bps = work * 10_000 / (create + approve);
        println!("rv10 case {n}: create {create}, approve {approve}, items {work}: {bps} of {share} basis points");
        assert_eq!((create, approve, bps), (250_626, approve_ru, bps_want), "{n} approvers");
        assert!(bps < share, "{n} approvers: {bps} basis points");
    }
}

/// The row's worst PROPOSAL_APPROVE through the handlers: 44 approvals, each
/// from an identity of its own, so each is counted. Its ruUsed stays within
/// the row's floor on `maxTxWork` (5,896,228 at `stateRuPerByte` 50, with
/// both policy reads at their CE maximum) and `maxTxWork` itself.
#[test]
fn a_44_entry_approve_runs_within_the_rows_floor() {
    let r = Rules::proposals_preview(NETWORK);
    let c = case(&r, chain_tx::proposals::MAX_APPROVALS_PER_TX);
    assert_eq!(c.counted, 44);
    println!("rv10 a 44-entry APPROVE: ruUsed {}", c.approve);
    assert_eq!(c.approve, 5_790_276, "the section's figure");
    assert!(c.approve <= r.proposals_min_max_tx_work(), "{}", c.approve);
    assert!(c.approve <= r.max_tx_work, "{}", c.approve);
}

/// A proposal outlives the rule version it was made under (rule versions
/// change daily on the first chain): it executes under the next day's rule
/// version, whose definition opens one more operation. At the switch to
/// $6529, or once the definition stops running BALANCE_TRANSFER at
/// opVersion 1, an open proposal closes: 0x2208, field 1.
#[test]
fn a_proposal_outlives_its_rule_version_until_the_switch() {
    use chain_tx::ops::code;
    use chain_tx::versions::Definition;
    let r = Rules::proposals_preview(NETWORK);
    let (mut s, held) = world(&r);
    let id = approved(&mut s, &held, &r, to(ONE), 0);
    let execute = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
    let later = |f: &dyn Fn(&mut Rules)| {
        let mut x = r.clone();
        x.version = r.version + 1;
        f(&mut x);
        x
    };
    let next = later(&|x| {
        let mut d = Definition::of(x);
        assert!(!d.ops.contains(&(code::PAYOUT_SET, 1)));
        d.ops.push((code::PAYOUT_SET, 1));
        x.define(&d);
    });
    let switched = later(&|x| x.currency_asset = chain_tx::ids::asset_6529());
    let stopped = later(&|x| {
        let mut d = Definition::of(x);
        d.ops.retain(|o| *o != (code::BALANCE_TRANSFER, 1));
        x.define(&d);
    });
    assert!(next.runs(code::PAYOUT_SET, 1) && !stopped.runs(code::BALANCE_TRANSFER, 1));
    // After the switch A pays its fee in $6529.
    chain_exec::money::credit(&mut s, HolderKind::Address, &a().key_id(), &chain_tx::ids::asset_6529(), 50 * ONE)
        .unwrap();
    for (rules, what) in [(&switched, "at the switch"), (&stopped, "BALANCE_TRANSFER stopped")] {
        let (out, _, _) = charged(&s, &held, rules, &signed(&execute, &a(), 2));
        let e = out.expect(what);
        assert_eq!((e.code, e.detail), (codes::PROPOSAL_CLOSED, 1 << 16), "{what}");
    }
    let (out, _, _) = charged(&s, &held, &next, &signed(&execute, &a(), 2));
    let e = out.expect("EXECUTE under the next rule version");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    assert_eq!(typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap().status, Proposal::EXECUTED);
    assert_eq!(holding(&s, HolderKind::Address, &address_word(&TO)), ONE);
}

/// The action passes BALANCE_TRANSFER's step-6 rules in force, as
/// PROPOSAL_CREATE's did. At the next rule version, a definition that
/// lowers `maxAmount` below the action's amount closes the proposal to
/// approvals and executions (0x2208, field 1), its status still OPEN; one
/// whose `maxAmount` covers the action again reopens it before
/// `expiresMs`: approvals in two PROPOSAL_APPROVEs under that rule version,
/// then the execution. Both definitions use the same next rule version
/// (11) to isolate the effect of maxAmount from other version changes.
#[test]
fn a_lower_max_amount_closes_a_proposal_until_a_later_definition_raises_it() {
    let r = Rules::proposals_preview(NETWORK);
    let (mut s, held) = world(&r);
    let terms = terms_of(to(2 * ONE));
    let (out, tx_id, _) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms.clone()), &a(), 0));
    let e = out.expect("CREATE admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    let id = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PROPOSAL);
    let later = |max_amount: u128| {
        let mut x = r.clone();
        x.version = r.version + 1;
        x.max_amount = max_amount;
        x
    };
    let (lowered, raised) = (later(ONE), later(r.max_amount));
    assert!(lowered.proposals() && 2 * ONE <= raised.max_amount);
    assert_eq!((r.version, lowered.version, raised.version), (10, 11, 11));
    let switch = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    assert_eq!(r.version + 10, switch, "rows 11 to 19 next, then the switch");
    assert!(chain_tx::params::is_known_version(switch));
    assert!(!chain_tx::params::is_known_version(switch + 1), "no row after the switch yet");
    let digest = shared::approve_digest(&NETWORK, &id, &terms);
    let approve = |w: &Wallet| {
        Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals: vec![w.sign(&digest).to_vec()] })
    };
    let execute = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
    let status = |s: &State| typed::get::<Proposal, _>(s, &keys::proposal(&id)).unwrap().status;
    for (op, what) in [(approve(&a()), "APPROVE"), (execute.clone(), "EXECUTE")] {
        let (out, _, _) = charged(&s, &held, &lowered, &signed(&op, &a(), 1));
        let e = out.expect(what);
        assert_eq!((e.code, e.detail), (codes::PROPOSAL_CLOSED, 1 << 16), "{what} under the lower maxAmount");
    }
    assert_eq!(status(&s), Proposal::OPEN, "closing leaves the status");
    // Under a later rule version whose maxAmount covers the action again.
    for (n, w) in [(1, a()), (2, b())] {
        let (out, _, _) = charged(&s, &held, &raised, &signed(&approve(&w), &a(), n));
        let e = out.expect("APPROVE under a later rule version");
        assert_eq!(e.code, 0);
        s.apply(&e.diff).unwrap();
    }
    let pr = typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap();
    assert_eq!((pr.member_bits, pr.approvals, pr.rule_version), (0b11, 1, r.version));
    let (out, _, _) = charged(&s, &held, &raised, &signed(&execute, &a(), 3));
    let e = out.expect("EXECUTE reopened");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    assert_eq!(status(&s), Proposal::EXECUTED);
    assert_eq!(holding(&s, HolderKind::Address, &address_word(&TO)), 2 * ONE);
}

/// S3, a shared account whose MONEY rule weighs TDH.
const S3: B32 = [0x5c; 32];

/// S3 under MONEY `ANY [ALL [A, B], TDH_SUM]`, the TDH_SUM at least 1,000,
/// an approver below 100 adding nothing and one adding at most 6,000 bp of
/// the 1,000, so 600; POLICY `ALL [A, B]`; 10 coins. Three identities of
/// one wallet each hold 900, 50 and 500 TDH on day DAY, which they may
/// spend fees from: their wallets.
fn tdh_world(r: &Rules) -> (State, HeldLists, Vec<Wallet>) {
    let (mut s, _) = world(r);
    let ws = identities(&mut s, r, 3);
    let mut leaves: Vec<TdhLeaf> = ws
        .iter()
        .zip([900u64, 50, 500])
        .enumerate()
        .map(|(i, (w, t))| TdhLeaf {
            wallet: w.address(),
            cid: [0xc1 + i as u8; 32],
            identity_tdh: t,
            wallet_tdh: t,
            wallet_count: 1,
        })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    let mut held = HeldLists::new();
    let lists = held.insert_lists(DAY, Lists { leaves, ..Lists::default() }).unwrap();
    typed::put(&mut s, &keys::tdh_day(DAY), &lists.tdh_day()).unwrap();
    for w in &ws {
        records::write(&mut s, &keys::receivable(&w.address()), vec![]).unwrap();
        chain_exec::money::credit(&mut s, HolderKind::Address, &w.key_id(), &cur(), 50 * ONE).unwrap();
    }
    let mut arg = 1_000u64.to_be_bytes().to_vec();
    arg.extend(6_000u16.to_be_bytes());
    arg.extend(100u64.to_be_bytes());
    let both = || vec![m(0), m(1), PolicyNode::new(2, vec![0, 1], vec![])];
    let mut money = both();
    money.push(PolicyNode::new(shared::node::TDH_SUM, vec![], arg));
    money.push(PolicyNode::new(3, vec![2, 3], vec![]));
    let members = [a(), b()].iter().map(|w| PolicyMember { kind: 1, id: w.key_id() }).collect();
    let pol = Policy::from_rules(members, vec![(1, money), (2, both())]);
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S3), &sp).unwrap();
    policy::put(&mut s, &S3, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Principal, &S3, &cur(), 10 * ONE).unwrap();
    (s, held, ws)
}

/// A TDH-weighted MONEY rule under W1 through the handlers. A, a member,
/// creates a proposal of S3; three identities approve in turn, each in a
/// PROPOSAL_APPROVE of its own. The 900 adds its cap, 600; the 50 is below
/// the floor, so it is an approver but adds nothing; the 500 adds 500.
/// Below 1,000 an EXECUTE fails 0x220D; at 1,100 it moves S3's balance.
#[test]
fn a_tdh_rule_sums_its_approvers_and_holds_at_execute() {
    let r = Rules::proposals_preview(NETWORK);
    let (mut s, held, ws) = tdh_world(&r);
    let terms = ProposalCreate { account: S3, ..terms_of(to(ONE)) };
    let (out, tx_id, _) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms.clone()), &a(), 0));
    let e = out.expect("CREATE admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    let id = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PROPOSAL);
    let digest = shared::approve_digest(&NETWORK, &id, &terms);
    let execute = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
    let sums = |s: &State| {
        let p = typed::get::<Proposal, _>(s, &keys::proposal(&id)).unwrap();
        assert_eq!(p.sums.len(), 1, "one TDH node");
        (p.sums[0].sum, p.sums[0].count, p.approvals)
    };
    assert_eq!(sums(&s), (0, 0, 0));
    let mut n = 1;
    for (w, want) in ws.iter().zip([(600, 1, 1), (600, 1, 2), (1_100, 2, 3)]) {
        let op = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals: vec![w.sign(&digest).to_vec()] });
        let (out, _, _) = charged(&s, &held, &r, &signed(&op, &a(), n));
        let e = out.expect("APPROVE admitted");
        assert_eq!(e.code, 0);
        s.apply(&e.diff).unwrap();
        n += 1;
        assert_eq!(sums(&s), want);
        if want.0 < 1_000 {
            let (out, _, _) = charged(&s, &held, &r, &signed(&execute, &a(), n));
            let e = out.expect("EXECUTE admitted");
            assert_eq!(e.code, codes::RULE_NOT_MET, "at {want:?}");
            s.apply(&e.diff).unwrap();
            n += 1;
        }
    }
    let before = holding(&s, HolderKind::Principal, &S3);
    let (out, _, _) = charged(&s, &held, &r, &signed(&execute, &a(), n));
    let e = out.expect("EXECUTE admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    assert_eq!(typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap().status, Proposal::EXECUTED);
    assert_eq!(holding(&s, HolderKind::Principal, &S3), before - ONE);
}

/// POLICY_CANCEL kind 3 of a proposal a non-member created, then its
/// PROPOSAL_END. The identity of 900 TDH, which no rule names, creates a
/// proposal of S3: the account's, the non-members' and its own count each
/// read 1. S3's POLICY rule, A and B, cancels it: the first two fall at
/// once and the creator's waits. The END at expiry's day finds it
/// CANCELLED, lowers the creator's count and deletes the Proposal, which
/// has no approver, at PROPOSAL_END's price.
#[test]
fn a_cancelled_proposal_of_a_non_member_ends_its_creators_count() {
    let r = Rules::proposals_preview(NETWORK);
    let (mut s, held, ws) = tdh_world(&r);
    let creator = identity_of(0);
    let terms = ProposalCreate { account: S3, ..terms_of(to(ONE)) };
    let create = Op::ProposalCreate(terms.clone());
    let (out, tx_id, _) = charged(&s, &held, &r, &signed_as(&create, &ws[0], creator, 0, 3_000_000));
    let e = out.expect("CREATE admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    let id = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PROPOSAL);
    let pr = typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap();
    assert_eq!(pr.non_member_creator, creator);
    let ph = pr.policy_hash;
    let counts = |s: &State| {
        let open = |h: &B32, party: &B32| {
            typed::get::<ProposalCount, _>(s, &keys::proposal_count(&S3, h, party)).unwrap().open
        };
        (open(&ph, &[0; 32]), open(&ph, &[0xff; 32]), open(&[0; 32], &creator))
    };
    assert_eq!(counts(&s), (1, 1, 1));
    let cancel = Op::PolicyCancel(PolicyCancel { kind: 3, proposal_id: id });
    let (out, _, _) = charged(&s, &held, &r, &signed_with(&cancel, &a(), Some(&b()), S3, 0, 3_000_000));
    let e = out.expect("POLICY_CANCEL admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    assert_eq!(typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap().status, Proposal::CANCELLED);
    assert_eq!(counts(&s), (0, 0, 1), "the creator's count waits for the END");
    // A cancelled proposal takes no approval.
    let digest = shared::approve_digest(&NETWORK, &id, &terms);
    let approvals = vec![ws[0].sign(&digest).to_vec()];
    let approve = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals });
    let (out, _, _) = charged(&s, &held, &r, &signed_as(&approve, &ws[0], creator, 1, 3_000_000));
    assert_eq!(out.map(|e| (e.code, e.detail)), Ok((codes::PROPOSAL_CLOSED, 1 << 16)));
    let ran = end_of(&mut s, &held, &r, terms.expires_at);
    assert_eq!((ran.ran.len(), ran.work), (1, r.prices().proposal_end()), "the END alone");
    assert_eq!(counts(&s), (0, 0, 0));
    assert!(!records::exists(&s, &keys::proposal(&id)).unwrap(), "the Proposal is gone");
}

/// The daily fee allowance on a proposal's operation (P61 1.9 as rule
/// version 9 has it). X's policy, MONEY `ALL [A, B]`, is not met by A
/// alone, so A's PROPOSAL_CREATE for X counts against X's allowance, but
/// only when X's leftover pays. When A pays from its own address FeeSpend
/// is neither checked nor written; with X paying it is written, and once
/// the day's allowance is spent the next fails 0x0214, while with X's
/// leftover short A pays and is admitted.
#[test]
fn the_allowance_counts_a_proposals_fee_only_when_the_identity_pays() {
    let r = Rules::proposals_preview(NETWORK);
    let (mut s, held) = world(&r);
    let both = || vec![m(0), m(1), PolicyNode::new(2, vec![0, 1], vec![])];
    let members = [a(), b()].iter().map(|w| PolicyMember { kind: 1, id: w.key_id() }).collect();
    let pol = Policy::from_rules(members, vec![(1, both()), (2, both())]);
    policy::put(&mut s, &X, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    let fee_spend = |s: &State| chain_state::state::StateView::get(s, &keys::fee_spend(&X)).unwrap();
    let create = |n: u64| signed(&Op::ProposalCreate(terms_of(to(ONE))), &a(), n);
    // X's leftover is 0: A pays from its own address; nothing counted.
    let (out, _, payer) = charged(&s, &held, &r, &create(0));
    let e = out.expect("CREATE admitted");
    assert_eq!((e.code, payer), (0, Some(a().address())));
    s.apply(&e.diff).unwrap();
    assert_eq!(fee_spend(&s), None, "a wallet's own money is not X's allowance");
    // X can pay: the charge counts.
    chain_exec::money::credit(&mut s, HolderKind::Principal, &X, &cur(), 100 * ONE).unwrap();
    let (out, _, payer) = charged(&s, &held, &r, &create(1));
    let e = out.expect("CREATE admitted");
    assert_eq!((e.code, payer), (0, None));
    s.apply(&e.diff).unwrap();
    assert!(fee_spend(&s).is_some(), "X's own balance paid: counted");
    // The day's allowance spent: with X paying, the next fails 0x0214 ...
    let spent = FeeSpend { day: ((T0 + 1_000) / 86_400_000) as u32, spent: r.policy_fee_per_day };
    typed::put(&mut s, &keys::fee_spend(&X), &spent).unwrap();
    let (out, _, _) = charged(&s, &held, &r, &create(2));
    assert_eq!(out.map(|e| e.code), Err(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
    // ... and with X's leftover short, A pays and is admitted.
    let x_all = holding(&s, HolderKind::Principal, &X);
    chain_exec::money::debit(&mut s, HolderKind::Principal, &X, &cur(), x_all).unwrap();
    let (out, _, payer) = charged(&s, &held, &r, &create(2));
    let e = out.expect("CREATE admitted");
    assert_eq!((e.code, payer), (0, Some(a().address())));
}

/// A PROPOSAL_CREATE whose `account` is no shared account fails as a rule,
/// 0x1002 naming field 1, its fee charged, before any AccountPolicy is
/// read: an address account with a wallet policy, whose record is a
/// version-2 one the shared accounts' reader doesn't decode, a plain
/// address with no AccountPolicy record at all, and X, an identity. Each
/// is charged the row's opWork alone (its Principal read among it), no
/// policy read. Each is an outcome, not a stop (`charged` unwraps
/// execution, so an ExecError would end the test as it would the block),
/// and the block goes on: the next transaction, S's proposal, applies.
/// Under the proposals preview, which has no wallet rules, W's record is
/// put in state; under rule version 10's composition W sets it with its
/// own first POLICY_SET at opVersion 2, as a wallet does.
#[test]
fn a_proposal_naming_no_shared_account_fails_as_a_rule() {
    use chain_exec::wallet::{self, WalletRecord};
    use chain_tx::wallet_rules::WalletPolicy;
    let create = chain_tx::ops::code::PROPOSAL_CREATE;
    assert_eq!(chain_tx::work::base_op_work_in(create, &Rules::proposals_preview(NETWORK)), Some(108_600));
    for r in [Rules::proposals_preview(NETWORK), rv10_wallet_rules()] {
        let what = if r.wallet_policies() { "rule version 10" } else { "the proposals preview" };
        let (mut s, held) = world(&r);
        let w = if r.wallet_policies() {
            let w = wallet("W");
            wallet_sets_its_rules(&mut s, &held, &r, &w);
            w.address()
        } else {
            let w = [0x77; 20];
            let member = |x: &[u8; 20]| PolicyMember { kind: 1, id: address_word(x) };
            let rules = vec![(1, vec![m(0)]), (2, vec![m(0)])];
            let pol = WalletPolicy::from_rules(vec![member(&w), member(&[0x78; 20])], rules, 0, 7);
            wallet::put(&mut s, &w, &WalletRecord::first(pol), false).unwrap();
            w
        };
        assert!(wallet::record(&s, &w).unwrap().is_some(), "{what}: W's version-2 record");
        assert_eq!(policy::held(&s, &address_word(&w)).unwrap(), policy::Held::WalletRules, "{what}");
        assert!(policy::record(&s, &address_word(&w)).is_err(), "{what}: the record reader stops on it, as ever");
        let below = policy::in_force_to_check(&s, false, &address_word(&w), T0);
        assert!(below.is_err(), "{what}: below rule version 11 a check that refuses stops, as before");
        let from = policy::in_force_to_check(&s, true, &address_word(&w), T0).unwrap();
        assert_eq!(from, None, "{what}: from rule version 11 it finds no policy");
        assert!(wallet::record(&s, &TO).unwrap().is_none(), "{what}: TO has no record");
        let base = chain_tx::work::base_op_work_in(create, &r).expect("the row prices it");
        for (n, account) in [(0u64, address_word(&w)), (1, address_word(&TO)), (2, X)] {
            let terms = ProposalCreate { account, ..terms_of(to(ONE)) };
            let (out, _, _) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms), &a(), n));
            let e = out.expect("CREATE admitted");
            assert_eq!((e.code, e.detail), (codes::NOT_FOUND, 1 << 16), "{what}, account {account:02x?}");
            assert_eq!(e.op_work, base, "{what}, account {account:02x?}: the row's opWork, no policy read");
            assert!(e.fee.as_ref().expect("charged").charge > 0);
            s.apply(&e.diff).unwrap();
        }
        let (out, _, _) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms_of(to(ONE))), &a(), 3));
        assert_eq!(out.expect("CREATE admitted").code, 0, "{what}: the next transaction applies");
    }
}

/// Wallet `w`'s first rules by its own transaction: POLICY_SET at
/// opVersion 2 for its address account (principal zero), entry 0 `w`'s own
/// key, over keys K1 and K2, each proving itself in a NEW_SIGNER entry;
/// MONEY and POLICY both keys. `w` holds 50 coins for its fee.
fn wallet_sets_its_rules(s: &mut State, held: &HeldLists, r: &Rules, w: &Wallet) {
    use chain_tx::header::SigEntry;
    use chain_tx::wallet_rules::{WalletPolicy, ROLE_NEW_SIGNER};
    let (k1, k2) = (wallet("K1"), wallet("K2"));
    chain_exec::money::credit(s, HolderKind::Address, &w.key_id(), &cur(), 50 * ONE).unwrap();
    let pol = WalletPolicy::from_rules(vec![key_member(&k1), key_member(&k2)], vec![(1, all2()), (2, all2())], 0, 7);
    let op = Op::PolicySet2(pol);
    let header = TxHeader {
        rule_version: 1,
        principal: [0; 32],
        key_type: 1,
        key_id: w.key_id(),
        nonce: 0,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_fee: 20 * ONE,
        max_work: 3_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NETWORK,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    let mut news = [&k1, &k2];
    news.sort_by_key(|k| k.address());
    tx.signatures = std::iter::once(w.entry(&id))
        .chain(news.iter().map(|k| SigEntry { role: ROLE_NEW_SIGNER, ..k.entry(&id) }))
        .collect();
    let (out, _, _) = charged(s, held, r, &tx.encode().unwrap());
    let e = out.expect("W's POLICY_SET admitted");
    assert_eq!((e.code, e.detail), (0, 0), "W's first rules");
    s.apply(&e.diff).unwrap();
}

/// An open proposal whose account holds no AccountPolicy (no transaction
/// reaches this today: SHARED_CREATE writes the record and POLICY_SET and
/// RECOVERY_START replace it; the two code paths that remove records,
/// bindings/merge.rs's of the merging q and bindings/mod.rs's unbinding
/// rule, remove only identities' records, never a shared account's; built
/// here in state) takes nothing: APPROVE
/// and EXECUTE fail as rules, 0x2208 PROPOSAL_CLOSED naming field 1, their
/// fees charged, never a stop, each at its base opWork alone (an absent
/// record reads 0). Beside it the existing 0x2208 of a policy that no
/// longer hashes to `policyHash` (S's policy under another `seq`): the same
/// outcome, at the base and the record's read. The block goes on: the next
/// transaction, a proposal of S once its policy is back, applies.
#[test]
fn an_open_proposal_whose_account_has_no_policy_takes_nothing() {
    let r = Rules::proposals_preview(NETWORK);
    let (mut s, held) = world(&r);
    let terms = terms_of(to(ONE));
    let (out, tx_id, _) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms.clone()), &a(), 0));
    let e = out.expect("CREATE admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    let id = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PROPOSAL);
    assert_eq!(typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap().status, Proposal::OPEN);
    let digest = shared::approve_digest(&NETWORK, &id, &terms);
    let approve = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals: vec![a().sign(&digest).to_vec()] });
    let execute = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
    let base = |op: &Op| chain_tx::work::base_op_work_in(op.code(), &r).expect("the row prices it");
    assert_eq!((base(&approve), base(&execute)), (30_700, 62_900), "5.4 under W1");
    // S's policy under another seq: it no longer hashes to policyHash.
    policy::put(&mut s, &S, &AccountPolicy { policy: s_policy(), pending: None, seq: 1 }).unwrap();
    let read = s_policy_read(&s);
    assert!(read > 0);
    for (n, op) in [(1u64, &approve), (2, &execute)] {
        let (out, _, _) = charged(&s, &held, &r, &signed(op, &a(), n));
        let e = out.expect("admitted");
        assert_eq!((e.code, e.detail), (codes::PROPOSAL_CLOSED, 1 << 16), "another seq: 0x{:04X}", op.code());
        assert_eq!(e.op_work, base(op) + read, "another seq: 0x{:04X}, the base and the record's read", op.code());
        assert!(e.fee.as_ref().expect("charged").charge > 0);
        s.apply(&e.diff).unwrap();
    }
    records::remove(&mut s, &keys::account_policy(&S)).unwrap();
    assert!(policy::in_force(&s, &S, T0).unwrap().is_none(), "S holds no policy");
    for (n, op) in [(3u64, &approve), (4, &execute)] {
        let (out, _, _) = charged(&s, &held, &r, &signed(op, &a(), n));
        let e = out.expect("admitted");
        assert_eq!((e.code, e.detail), (codes::PROPOSAL_CLOSED, 1 << 16), "no policy: 0x{:04X}", op.code());
        assert_eq!(e.op_work, base(op), "no policy: 0x{:04X}, the base alone", op.code());
        assert!(e.fee.as_ref().expect("charged").charge > 0);
        s.apply(&e.diff).unwrap();
    }
    policy::put(&mut s, &S, &AccountPolicy { policy: s_policy(), pending: None, seq: 0 }).unwrap();
    let (out, _, _) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms_of(to(ONE))), &a(), 5));
    assert_eq!(out.expect("CREATE admitted").code, 0, "the next transaction applies");
}

/// An open proposal whose account's key holds a wallet's own rules
/// (schemaVersion 2). No transaction reaches this: only PROPOSAL_CREATE
/// writes a proposal, and always for a shared account. The test builds it
/// by rewriting a proposal's account. From rule version 11 (`fail_closed`)
/// APPROVE and EXECUTE find no policy in force there
/// (`policy::in_force_to_check`): 0x2208 PROPOSAL_CLOSED, field 1, at the
/// base opWork plus the record's read, never a stop, and the next
/// transaction applies. Below it, as before, execution stops.
#[test]
fn an_open_proposal_whose_account_holds_a_wallets_rules_is_closed() {
    use chain_exec::wallet::{self, WalletRecord};
    use chain_tx::wallet_rules::WalletPolicy;
    let ten = Rules::proposals_preview(NETWORK);
    for (r, on) in [(ten.clone(), false), (ten.with_fail_closed(), true)] {
        let (mut s, held) = world(&r);
        let terms = terms_of(to(ONE));
        let (out, tx_id, _) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms.clone()), &a(), 0));
        let e = out.expect("CREATE admitted");
        assert_eq!(e.code, 0);
        s.apply(&e.diff).unwrap();
        let id = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PROPOSAL);
        let w = [0x77; 20];
        let pol = WalletPolicy::from_rules(vec![key_member(&a())], vec![(1, vec![m(0)]), (2, vec![m(0)])], 0, 7);
        wallet::put(&mut s, &w, &WalletRecord::first(pol), false).unwrap();
        let p = typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap();
        typed::put(&mut s, &keys::proposal(&id), &Proposal { account: address_word(&w), ..p }).unwrap();
        let read = chain_exec::work::policy_read(tx::policy_read_bytes(&s, &address_word(&w)).unwrap().unwrap());
        assert!(read > 0);
        let digest = shared::approve_digest(&NETWORK, &id, &terms);
        let approve =
            Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals: vec![a().sign(&digest).to_vec()] });
        let execute = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
        if !on {
            // below rule version 11, as before: execution stops, the state
            // unchanged, so each runs at nonce 1
            for op in [&approve, &execute] {
                let got = executed(&s, &held, &r, &signed(op, &a(), 1));
                assert!(got.is_err(), "0x{:04X} below rule version 11 stops: {got:?}", op.code());
            }
            continue;
        }
        let base = |op: &Op| chain_tx::work::base_op_work_in(op.code(), &r).expect("the row prices it");
        for (n, op) in [(1u64, &approve), (2, &execute)] {
            let (out, _, _) = charged(&s, &held, &r, &signed(op, &a(), n));
            let e = out.expect("admitted");
            assert_eq!((e.code, e.detail), (codes::PROPOSAL_CLOSED, 1 << 16), "0x{:04X}", op.code());
            assert_eq!(e.op_work, base(op) + read, "0x{:04X}: the base and the record's read", op.code());
            assert!(e.fee.as_ref().expect("charged").charge > 0);
            s.apply(&e.diff).unwrap();
        }
        let (out, _, _) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms_of(to(ONE))), &a(), 3));
        assert_eq!(out.expect("CREATE admitted").code, 0, "the next transaction applies");
    }
}

/// `charged`'s steps, returning execution's result as it comes: an
/// ExecError is the block's stop.
fn executed(s: &State, held: &HeldLists, rules: &Rules, bytes: &[u8]) -> Result<TxOutcome, chain_exec::ExecError> {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let (adm, signers) = match tx::admit_signed_at(s, bytes, rules, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
        Err(Fail::Stop(e)) => return Err(e),
    };
    let fee_rules = FeeRules::v1();
    let base = vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees: base, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, rules);
    let params = Params::new(rules.clone());
    let env = Env { block, params: &params, tdh: held, entry_ordinal: &EntryOrdinal::new() };
    tx::execute_charged(s, &env, &adm, &signers.cosigners, &step)
}

/// A shared account's Principal at an address account whose key holds a
/// wallet's own rules (crafted: no Principal sits at an address word).
/// From rule version 11 (`fail_closed`) its transaction is refused 0x0209,
/// naming header field 2, at step 9's signer check, and its members' read
/// reads none; below it both stop, as before.
#[test]
fn a_shared_principal_at_an_address_account_with_a_wallets_rules_from_rule_version_11() {
    use chain_exec::wallet::{self, WalletRecord};
    use chain_tx::wallet_rules::WalletPolicy;
    let ten = rv10_wallet_rules();
    for (r, on) in [(ten.clone(), false), (ten.with_fail_closed(), true)] {
        let (mut s, _held) = world(&r);
        let w = [0x77; 20];
        let pa = address_word(&w);
        let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&pa), &sp).unwrap();
        let pol = WalletPolicy::from_rules(vec![key_member(&a())], vec![(1, vec![m(0)]), (2, vec![m(0)])], 0, 7);
        wallet::put(&mut s, &w, &WalletRecord::first(pol), false).unwrap();
        let bytes = signed_as(&Op::BalanceTransfer(to(ONE)), &a(), pa, 0, 3_000_000);
        let block = Block { height: 9, time_ms: T0 + 1_000 };
        let got = tx::admit_signed_at(&s, &bytes, &r, &block, &Native).map(|_| ());
        let read = chain_exec::signer::member_wallets_read(&s, &r, &pa, T0);
        if on {
            assert_eq!(got, Err(Fail::Rule(Reject::header(codes::PRINCIPAL_INACTIVE, 2))));
            assert_eq!(read, Ok(0));
        } else {
            assert!(matches!(got, Err(Fail::Stop(_))), "below rule version 11, as before: {got:?}");
            assert!(read.is_err(), "below rule version 11, as before");
        }
    }
}

/// From rule version 10 a shared account's member that holds a wallet
/// policy counts by its own rule, not by its address. W's owner keeps W's
/// own key, which leaked, out of W's rules, where K1 alone meets MONEY; S4
/// needs ALL [A, W]. The leaked key co-signing as W counts toward no
/// member: 0x0205 at its entry. K1 co-signing for W makes W count, so A and
/// K1 move S4's money; K1 without A is 0x0212.
#[test]
fn a_member_with_a_wallet_policy_counts_by_its_own_rule() {
    use chain_exec::wallet::{self, WalletRecord};
    use chain_tx::versions::Definition;
    use chain_tx::wallet_rules::WalletPolicy;
    const S4: B32 = [0x5d; 32];
    let mut r = Rules::row9_preview(NETWORK);
    let mut d = Definition::of(&r);
    chain_tx::proposals::open(&mut d);
    r.define(&d);
    assert!(r.proposals() && r.wallet_policies());
    let (mut s, held) = world(&r);
    let (w, k1) = (wallet("W"), wallet("K1"));
    let member = |x: &Wallet| PolicyMember { kind: 1, id: x.key_id() };
    let one = || vec![m(0)];
    let rules = vec![(1, one()), (2, one())];
    let wp = WalletPolicy::from_rules(vec![member(&k1), member(&wallet("K2"))], rules, 0, 7);
    wallet::put(&mut s, &w.address(), &WalletRecord::first(wp), false).unwrap();
    let both = || vec![m(0), m(1), PolicyNode::new(2, vec![0, 1], vec![])];
    let pol = Policy::from_rules(vec![member(&a()), member(&w)], vec![(1, both()), (2, both())]);
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S4), &sp).unwrap();
    policy::put(&mut s, &S4, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Principal, &S4, &cur(), 50 * ONE).unwrap();
    let pay = Op::BalanceTransfer(to(ONE));
    let (out, _, _) = charged(&s, &held, &r, &signed_with(&pay, &a(), Some(&w), S4, 0, 3_000_000));
    assert_eq!(out.map(|e| e.code), Err(Reject::signatures(codes::KEY_NOT_BOUND, 2)), "W's leaked key");
    let before = holding(&s, HolderKind::Principal, &S4);
    let (out, _, _) = charged(&s, &held, &r, &signed_with(&pay, &a(), Some(&k1), S4, 0, 3_000_000));
    let e = out.expect("A and K1 admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    assert_eq!(holding(&s, HolderKind::Address, &address_word(&TO)), ONE);
    assert!(holding(&s, HolderKind::Principal, &S4) < before);
    let (out, _, _) = charged(&s, &held, &r, &signed_as(&pay, &k1, S4, 1, 3_000_000));
    assert_eq!(out.map(|e| e.code), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)), "K1 without A");
}

/// A key counts for one member only, and a shared account's fee falls back
/// to the member wallet its entry 0 counts for. A's own wallet, with no
/// policy, is S5's member and also a key of W's policy (`ANY [A, K2]`); S5
/// needs `ALL [A, W]`. A alone counts for A, not for W too: 0x0212. K2 as
/// entry 0 with A counts for W, so the transfer runs, and S5, short of the
/// reservation, has W's address pay, not K2's; K2 meets W's MONEY, so W's
/// own allowance doesn't count it.
#[test]
fn a_key_counts_for_one_member_and_the_fee_falls_back_to_its_wallet() {
    use chain_exec::wallet::{self, WalletRecord};
    use chain_tx::versions::Definition;
    use chain_tx::wallet_rules::WalletPolicy;
    const S5: B32 = [0x5e; 32];
    let mut r = Rules::row9_preview(NETWORK);
    let mut d = Definition::of(&r);
    chain_tx::proposals::open(&mut d);
    r.define(&d);
    let (mut s, held) = world(&r);
    let (w, k2) = (wallet("W2"), wallet("K2b"));
    let member = |x: &Wallet| PolicyMember { kind: 1, id: x.key_id() };
    let any = || vec![m(0), m(1), PolicyNode::new(3, vec![0, 1], vec![])];
    let wp = WalletPolicy::from_rules(vec![member(&a()), member(&k2)], vec![(1, any()), (2, any())], 0, 7);
    wallet::put(&mut s, &w.address(), &WalletRecord::first(wp), false).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Address, &w.key_id(), &cur(), 50 * ONE).unwrap();
    let both = || vec![m(0), m(1), PolicyNode::new(2, vec![0, 1], vec![])];
    let pol = Policy::from_rules(vec![member(&a()), member(&w)], vec![(1, both()), (2, both())]);
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S5), &sp).unwrap();
    policy::put(&mut s, &S5, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Principal, &S5, &cur(), 2 * ONE).unwrap();
    let pay = Op::BalanceTransfer(to(ONE));
    let (out, _, _) = charged(&s, &held, &r, &signed_as(&pay, &a(), S5, 0, 3_000_000));
    assert_eq!(out.map(|e| e.code), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)), "A counts for A alone");
    let w_before = holding(&s, HolderKind::Address, &w.key_id());
    let (out, _, payer) = charged(&s, &held, &r, &signed_with(&pay, &k2, Some(&a()), S5, 0, 3_000_000));
    let e = out.expect("K2 and A admitted");
    assert_eq!((e.code, payer), (0, Some(w.address())), "W's address pays, not K2's");
    s.apply(&e.diff).unwrap();
    assert_eq!(holding(&s, HolderKind::Address, &address_word(&TO)), ONE);
    assert!(holding(&s, HolderKind::Address, &w.key_id()) < w_before, "W paid the fee");
    let fee_spend = chain_state::state::StateView::get(&s, &keys::fee_spend(&w.key_id())).unwrap();
    assert_eq!(fee_spend, None, "K2 meets W's MONEY: W's allowance doesn't count it");
}

/// Rule version 10's rule set with the wallet rules: row 9's preview
/// (shared accounts, passkeys, wallet rules) with `proposals::open`.
fn rv10_wallet_rules() -> Rules {
    let mut r = Rules::row9_preview(NETWORK);
    let mut d = chain_tx::versions::Definition::of(&r);
    chain_tx::proposals::open(&mut d);
    r.define(&d);
    assert!(r.shared_signers_by_wallet_rules());
    r
}

/// Shared account `id` of `members` under `rules` (MONEY and POLICY), holding
/// `balance`.
fn shared_account(s: &mut State, id: B32, members: Vec<PolicyMember>, rule: Vec<PolicyNode>, balance: u128) {
    let pol = Policy::from_rules(members, vec![(1, rule.clone()), (2, rule)]);
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(s, &keys::principal(&id), &sp).unwrap();
    policy::put(s, &id, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(s, HolderKind::Principal, &id, &cur(), balance).unwrap();
}

fn key_member(x: &Wallet) -> PolicyMember {
    PolicyMember { kind: 1, id: x.key_id() }
}

/// Wallet `w`'s own rules: MONEY and POLICY `rule` over `keys`, and
/// EVERYDAY `everyday` within 100 coins a day when given.
fn wallet_rules(s: &mut State, w: &Wallet, keys: &[&Wallet], rule: Vec<PolicyNode>, everyday: Option<Vec<PolicyNode>>) {
    use chain_exec::wallet::{self, WalletRecord};
    let mut rules = vec![(1, rule.clone()), (2, rule)];
    rules.extend(everyday.map(|e| (4, e)));
    let members = keys.iter().map(|k| key_member(k)).collect();
    let wp = chain_tx::wallet_rules::WalletPolicy::from_rules(members, rules, 100 * ONE, 7);
    wallet::put(s, &w.address(), &WalletRecord::first(wp), false).unwrap();
}

fn all2() -> Vec<PolicyNode> {
    vec![m(0), m(1), PolicyNode::new(2, vec![0, 1], vec![])]
}

fn any2() -> Vec<PolicyNode> {
    vec![m(0), m(1), PolicyNode::new(3, vec![0, 1], vec![])]
}

/// From rule version 10 every transaction of a shared account takes its
/// one check, a wallet with a policy named by `keyId` included. S7 is
/// `ANY [W, X]`; W's own rules are MONEY `ALL [P, Q]` and EVERYDAY P alone.
/// P alone, as keyId W, moving S7's money within W's bucket: S7's payment
/// is MONEY for W, unmet, 0x0212, and no bucket is written (rule version
/// 9's path judged it W's EVERYDAY payment). R, which W's rules leave out,
/// as keyId W: 0x0205 at entry 0. P with Q as keyId W: W counts, and S7,
/// short of the reservation, has W pay, its allowance not counting it.
#[test]
fn every_shared_transaction_takes_the_one_check() {
    const S7: B32 = [0x61; 32];
    let r = rv10_wallet_rules();
    let (mut s, held) = world(&r);
    let (w, x, p, q, out) = (wallet("W7"), wallet("X7"), wallet("P7"), wallet("Q7"), wallet("R7"));
    wallet_rules(&mut s, &w, &[&p, &q], all2(), Some(vec![m(0)]));
    chain_exec::money::credit(&mut s, HolderKind::Address, &w.key_id(), &cur(), 50 * ONE).unwrap();
    shared_account(&mut s, S7, vec![key_member(&w), key_member(&x)], any2(), 2 * ONE);
    let pay = Op::BalanceTransfer(to(ONE));
    let as_w = |by: &Wallet, co: &[&Wallet]| signed_by(&pay, w.key_id(), by, co, S7, 0, 3_000_000);
    let (o, _, _) = charged(&s, &held, &r, &as_w(&p, &[]));
    assert_eq!(o.map(|e| e.code), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)), "P alone as W");
    let (o, _, _) = charged(&s, &held, &r, &as_w(&out, &[]));
    assert_eq!(o.map(|e| e.code), Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)), "a key W's rules leave out");
    let (o, _, payer) = charged(&s, &held, &r, &as_w(&p, &[&q]));
    let e = o.expect("P and Q as W admitted");
    assert_eq!((e.code, payer), (0, Some(w.address())), "W pays the short account's fee");
    s.apply(&e.diff).unwrap();
    assert_eq!(holding(&s, HolderKind::Address, &address_word(&TO)), ONE);
    let view = |k: Vec<u8>| chain_state::state::StateView::get(&s, &k).unwrap();
    assert_eq!(view(keys::everyday_spend(&w.key_id())), None, "no bucket for S7's money");
    assert_eq!(view(keys::fee_spend(&w.key_id())), None, "P and Q meet W's MONEY");
}

/// Inside a member with a wallet policy the minimal-set rule holds too, so
/// no relay can add a key or drop one and leave a valid transaction (1.9).
/// S8 is `ANY [A, W]` with W's MONEY `ALL [K1, K2]`: A with K1, a key for W
/// whose rule it doesn't meet, is 0x0212 (A alone passes). S9 is
/// `ALL [A, V]` with V's MONEY `ANY [K3, K4]`: A, K3 and K4, a key V does
/// not need, is 0x0212; A with K3 passes.
#[test]
fn a_members_keys_meet_its_rule_by_the_minimal_set() {
    const S8: B32 = [0x62; 32];
    const S9: B32 = [0x63; 32];
    let r = rv10_wallet_rules();
    let (mut s, held) = world(&r);
    let (w, v) = (wallet("W8"), wallet("V9"));
    let (k1, k2, k3, k4) = (wallet("K1-8"), wallet("K2-8"), wallet("K3-9"), wallet("K4-9"));
    wallet_rules(&mut s, &w, &[&k1, &k2], all2(), None);
    wallet_rules(&mut s, &v, &[&k3, &k4], any2(), None);
    shared_account(&mut s, S8, vec![key_member(&a()), key_member(&w)], any2(), 10 * ONE);
    shared_account(&mut s, S9, vec![key_member(&a()), key_member(&v)], all2(), 10 * ONE);
    let pay = Op::BalanceTransfer(to(ONE));
    let tx = |p: B32, co: &[&Wallet]| signed_by(&pay, a().key_id(), &a(), co, p, 0, 3_000_000);
    let threshold = Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    let (o, _, _) = charged(&s, &held, &r, &tx(S8, &[&k1]));
    assert_eq!(o.map(|e| e.code), threshold.clone(), "K1 for W, whose rule it doesn't meet");
    let (o, _, _) = charged(&s, &held, &r, &tx(S8, &[]));
    assert_eq!(o.map(|e| e.code), Ok(0), "A alone meets ANY [A, W]");
    let (o, _, _) = charged(&s, &held, &r, &tx(S9, &[&k3, &k4]));
    assert_eq!(o.map(|e| e.code), threshold, "K4 is a key V does not need");
    let (o, _, _) = charged(&s, &held, &r, &tx(S9, &[&k3]));
    assert_eq!(o.map(|e| e.code), Ok(0), "A and K3");
}

/// A member whose wallet rules name another member's address never pays
/// for that member's transaction: S10 is `ANY [V, W]`, V's rules name W's
/// address and V2, W's name P. P as keyId W counts for W, and S10, short
/// of the reservation, has W pay, not V.
#[test]
fn a_wallet_naming_another_members_address_never_pays_for_it() {
    const S10: B32 = [0x64; 32];
    let r = rv10_wallet_rules();
    let (mut s, held) = world(&r);
    let (v, v2, w, p, p2) = (wallet("V10"), wallet("V2-10"), wallet("W10"), wallet("P10"), wallet("P2-10"));
    wallet_rules(&mut s, &v, &[&w, &v2], any2(), None);
    wallet_rules(&mut s, &w, &[&p, &p2], any2(), None);
    for x in [&v, &w] {
        chain_exec::money::credit(&mut s, HolderKind::Address, &x.key_id(), &cur(), 50 * ONE).unwrap();
    }
    shared_account(&mut s, S10, vec![key_member(&v), key_member(&w)], any2(), 2 * ONE);
    let pay = Op::BalanceTransfer(to(ONE));
    let (o, _, payer) = charged(&s, &held, &r, &signed_by(&pay, w.key_id(), &p, &[], S10, 0, 3_000_000));
    let e = o.expect("P as W admitted");
    assert_eq!((e.code, payer), (0, Some(w.address())), "W pays, not V");
}

/// `keyId` binds: when it names a member, entry 0's key counts for that
/// member, so the member a short account's fee falls back to, entry 0's,
/// pays only for what its own keys signed. S11 is `ANY [W, W2, A]`; W's
/// rules name P, W2's name Q, and A is a plain wallet. Q, W2's key, with
/// keyId W, and A's own key with keyId W, would each have W pay for
/// another member's signature: 0x0205 at entry 0, nothing charged. A
/// `keyId` naming W3, a wallet with a policy outside S11, is no key that
/// signed: 0x0205 too. Q with keyId W2 runs, and W2 pays, W nothing.
#[test]
fn a_key_id_naming_a_member_binds_entry_0_to_it() {
    const S11: B32 = [0x65; 32];
    let r = rv10_wallet_rules();
    let (mut s, held) = world(&r);
    let (w, w2, p, p2, q, q2) =
        (wallet("W11"), wallet("W2-11"), wallet("P11"), wallet("P2-11"), wallet("Q11"), wallet("Q2-11"));
    wallet_rules(&mut s, &w, &[&p, &p2], any2(), None);
    wallet_rules(&mut s, &w2, &[&q, &q2], any2(), None);
    let w3 = wallet("W3-11");
    wallet_rules(&mut s, &w3, &[&a(), &q2], any2(), None);
    for x in [&w, &w2] {
        chain_exec::money::credit(&mut s, HolderKind::Address, &x.key_id(), &cur(), 50 * ONE).unwrap();
    }
    let any3 = vec![m(0), m(1), m(2), PolicyNode::new(3, vec![0, 1, 2], vec![])];
    shared_account(&mut s, S11, vec![key_member(&w), key_member(&w2), key_member(&a())], any3, 2 * ONE);
    let pay = Op::BalanceTransfer(to(ONE));
    let w_before = holding(&s, HolderKind::Address, &w.key_id());
    let aw = a();
    let cases = [
        (w.key_id(), &q, "Q is no key of W"),
        (w.key_id(), &aw, "A is no key of W"),
        (w3.key_id(), &aw, "W3 is no member and no key that signed"),
    ];
    for (key_id, by, what) in cases {
        let (o, _, _) = charged(&s, &held, &r, &signed_by(&pay, key_id, by, &[], S11, 0, 3_000_000));
        assert_eq!(o.map(|e| e.code), Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)), "{what}");
    }
    let (o, _, payer) = charged(&s, &held, &r, &signed_by(&pay, w2.key_id(), &q, &[], S11, 0, 3_000_000));
    let e = o.expect("Q as W2 admitted");
    assert_eq!((e.code, payer), (0, Some(w2.address())), "W2 pays for its own key");
    s.apply(&e.diff).unwrap();
    assert_eq!(holding(&s, HolderKind::Address, &w.key_id()), w_before, "W pays nothing");
}

/// One key named by two members' wallet policies counts for the first of
/// them only, so it cannot stand for two members of a 2-of-3. S6's members
/// are W1 and W2, each with a wallet policy naming K (MONEY: K alone), and
/// A. K alone counts for W1 and not W2: one of three, 0x0212. K with A
/// meets 2-of-3 (W1 and A) and the transfer runs.
#[test]
fn a_key_in_two_members_policies_counts_for_the_first_only() {
    use chain_exec::wallet::{self, WalletRecord};
    use chain_tx::versions::Definition;
    use chain_tx::wallet_rules::WalletPolicy;
    const S6: B32 = [0x5f; 32];
    let mut r = Rules::row9_preview(NETWORK);
    let mut d = Definition::of(&r);
    chain_tx::proposals::open(&mut d);
    r.define(&d);
    let (mut s, held) = world(&r);
    let (w1, w2, k) = (wallet("W1"), wallet("W2b"), wallet("K"));
    let member = |x: &Wallet| PolicyMember { kind: 1, id: x.key_id() };
    for w in [&w1, &w2] {
        let rules = vec![(1, vec![m(0)]), (2, vec![m(0)])];
        let wp = WalletPolicy::from_rules(vec![member(&k), member(&wallet("spare"))], rules, 0, 7);
        wallet::put(&mut s, &w.address(), &WalletRecord::first(wp), false).unwrap();
    }
    let two_of_three = || vec![m(0), m(1), m(2), PolicyNode::new(4, vec![0, 1, 2], vec![2])];
    let members = vec![member(&w1), member(&w2), member(&a())];
    let pol = Policy::from_rules(members, vec![(1, two_of_three()), (2, two_of_three())]);
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S6), &sp).unwrap();
    policy::put(&mut s, &S6, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Principal, &S6, &cur(), 50 * ONE).unwrap();
    let pay = Op::BalanceTransfer(to(ONE));
    let (out, _, _) = charged(&s, &held, &r, &signed_as(&pay, &k, S6, 0, 3_000_000));
    assert_eq!(out.map(|e| e.code), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)), "K stands for W1 alone");
    let (out, _, _) = charged(&s, &held, &r, &signed_with(&pay, &k, Some(&a()), S6, 0, 3_000_000));
    let e = out.expect("K and A admitted");
    assert_eq!(e.code, 0, "W1 and A meet 2-of-3");
    s.apply(&e.diff).unwrap();
    assert_eq!(holding(&s, HolderKind::Address, &address_word(&TO)), ONE);
}

/// Rule version 7's payer for a proposal's operations: an identity's
/// leftover from before rule version 7 pays when it covers the whole
/// reservation, and the signing wallet's address otherwise.
#[test]
fn the_identitys_leftover_pays_when_it_covers_the_reservation() {
    let r = Rules::proposals_preview(NETWORK);
    let (mut s, held) = world(&r);
    chain_exec::money::credit(&mut s, HolderKind::Principal, &X, &cur(), 20 * ONE).unwrap();
    let a_before = holding(&s, HolderKind::Address, &a().key_id());
    let (out, _, payer) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms_of(to(ONE))), &a(), 0));
    let e = out.expect("CREATE admitted");
    assert_eq!((e.code, payer), (0, None), "X's leftover pays");
    let fee = e.fee.as_ref().expect("charged").charge;
    s.apply(&e.diff).unwrap();
    assert_eq!(holding(&s, HolderKind::Principal, &X), 20 * ONE - fee);
    assert_eq!(holding(&s, HolderKind::Address, &a().key_id()), a_before);
}

/// An EXECUTE whose action fails as its BALANCE_TRANSFER would, with no
/// detail and the fee charged, leaves the proposal open: to an identity, a
/// PRINCIPAL that is not a shared account, 0x100F; for more than S holds,
/// 0x1007.
#[test]
fn an_execute_whose_transfer_fails_leaves_the_proposal_open() {
    let r = Rules::proposals_preview(NETWORK);
    let (mut s, held) = world(&r);
    let to_x = BalanceTransfer { recipient_kind: RECIPIENT_PRINCIPAL, recipient: X, ..to(ONE) };
    for (n, action, code) in [(0, to_x, 0x100F), (3, to(100 * ONE), 0x1007)] {
        let id = approved(&mut s, &held, &r, action, n);
        let execute = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
        let (out, _, _) = charged(&s, &held, &r, &signed(&execute, &a(), n + 2));
        let e = out.expect("EXECUTE admitted");
        assert_eq!((e.code, e.detail), (code, 0), "0x{code:04X}");
        assert!(e.fee.as_ref().expect("charged").charge > 0);
        s.apply(&e.diff).unwrap();
        assert_eq!(typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap().status, Proposal::OPEN);
    }
    assert_eq!(holding(&s, HolderKind::Principal, &S), 10 * ONE, "S keeps its balance");
}

/// A REP-weighted MONEY rule under W1 through the handlers. S2's MONEY rule
/// is `ANY [ALL [A, B], REP_SUM (category C: a sum of at least 120, each
/// approver counted from 100 REP and capped at 120)]`. N, an identity no
/// rule names, holds 150 REP in C through itself (100) and the first of
/// its two aliases (50), so it may create, and its approval alone adds 120. N creates a proposal,
/// paying an alias read per `mergedFrom` entry for the rule's one REP
/// node; approves it, counted; and executes it, paying the REP read of
/// its one approver and that approver's two alias reads.
#[test]
fn a_rep_rule_through_its_reads_and_aliases() {
    const S2: B32 = [0x5b; 32];
    const N: B32 = [0xd1; 32];
    let r = Rules::proposals_preview(NETWORK);
    let p = r.prices();
    let (mut s, held) = world(&r);
    let cat = [0xca; 32];
    let mut arg = cat.to_vec();
    arg.extend(120u64.to_be_bytes());
    arg.extend(10_000u16.to_be_bytes());
    arg.extend(100u64.to_be_bytes());
    let both = || vec![m(0), m(1), PolicyNode::new(2, vec![0, 1], vec![])];
    let mut money = both();
    money.push(PolicyNode::new(19, vec![], arg));
    money.push(PolicyNode::new(3, vec![2, 3], vec![]));
    let members = [a(), b()].iter().map(|w| PolicyMember { kind: 1, id: w.key_id() }).collect();
    let pol = Policy::from_rules(members, vec![(1, money), (2, both())]);
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S2), &sp).unwrap();
    policy::put(&mut s, &S2, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Principal, &S2, &cur(), 10 * ONE).unwrap();
    let nw = wallet("N");
    let aliases = vec![[0xe1; 32], [0xe2; 32]];
    let pr =
        Principal { kind: 1, status: 1, anchor: nw.address(), merged_from: aliases.clone(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&N), &pr).unwrap();
    membership::bind(&mut s, &N, &nw.address(), membership::VIA_JOINED, 0, 1, r.ptdh()).unwrap();
    records::write(&mut s, &keys::receivable(&nw.address()), vec![]).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Address, &nw.key_id(), &cur(), 50 * ONE).unwrap();
    let total = |t: &B32| keys::rating_total(chain_tx::ops::TARGET_PRINCIPAL, t, chain_exec::ratings::REP, &cat);
    typed::put(&mut s, &total(&N), &RatingTotal { sum: 100, raters: 1 }).unwrap();
    typed::put(&mut s, &total(&aliases[0]), &RatingTotal { sum: 50, raters: 1 }).unwrap();
    // The day's binding and rating scans have finished, so REP reads are
    // settled (1.12's check 3).
    let bound = BindingScan { finished_day: DAY, ..BindingScan::default() };
    typed::put(&mut s, &keys::binding_scan(), &bound).unwrap();
    typed::put(&mut s, &keys::rating_scan(), &RatingScan { finished_day: DAY, ..RatingScan::default() }).unwrap();
    let read = |s: &State| chain_exec::work::policy_read(tx::policy_read_bytes(s, &S2).unwrap().unwrap());
    // CREATE by N: no rule names it, its REP makes it eligible.
    let terms = ProposalCreate { account: S2, ..terms_of(to(ONE)) };
    let create = Op::ProposalCreate(terms.clone());
    let (out, tx_id, _) = charged(&s, &held, &r, &signed_as(&create, &nw, N, 0, 3_000_000));
    let e = out.expect("CREATE admitted");
    assert_eq!(e.code, 0);
    assert_eq!(e.op_work, 108_600 + read(&s) + 2 * p.alias(), "CREATE: two aliases for one REP node");
    s.apply(&e.diff).unwrap();
    let id = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PROPOSAL);
    assert_eq!(typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap().non_member_creator, N);
    // N approves: counted, no member's bit.
    let digest = shared::approve_digest(&NETWORK, &id, &terms);
    let approve = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals: vec![nw.sign(&digest).to_vec()] });
    let (out, _, _) = charged(&s, &held, &r, &signed_as(&approve, &nw, N, 1, 3_000_000));
    let e = out.expect("APPROVE admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    let pr = typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap();
    assert_eq!((pr.member_bits, pr.approvals), (0, 1));
    // EXECUTE by N reading approver 0's REP for node 3: 150, capped at 120,
    // meets the sum.
    let rep_reads = vec![RepRead { node: 3, approver: 0 }];
    let execute = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads });
    let before = holding(&s, HolderKind::Principal, &S2);
    let (out, _, _) = charged(&s, &held, &r, &signed_as(&execute, &nw, N, 2, 3_000_000));
    let e = out.expect("EXECUTE admitted");
    assert_eq!(e.code, 0);
    let transfer = chain_tx::work::base_op_work_in(0x0901, &r).unwrap();
    assert_eq!(e.op_work, 62_900 + read(&s) + p.rep_read() + 2 * p.alias() + transfer, "a REP read and its aliases");
    s.apply(&e.diff).unwrap();
    assert_eq!(holding(&s, HolderKind::Principal, &S2), before - ONE);
}

/// The shared accounts row alone, with no `proposals::open`, refuses each of
/// the three operations at step 1 (0x0107).
#[test]
fn the_shared_accounts_row_alone_runs_no_proposal() {
    let r = Rules::multisig_preview(NETWORK);
    assert!(!r.proposals());
    let (s, held) = world(&r);
    let approvals = vec![vec![0; 65]];
    for op in [
        Op::ProposalCreate(terms_of(to(ONE))),
        Op::ProposalApprove(ProposalApprove { proposal_id: [9; 32], approvals }),
        Op::ProposalExecute(ProposalExecute { proposal_id: [9; 32], rep_reads: vec![] }),
    ] {
        let (out, _, _) = charged(&s, &held, &r, &signed(&op, &a(), 0));
        assert_eq!(out.map(|e| e.code), Err(Reject::new(codes::UNKNOWN_VERSION)), "0x{:04X}", op.code());
    }
}

#[test]
fn an_approval_batch_holds_to_the_rows_cap() {
    // Step 6 under the row without the wallet rules: at most
    // `proposals::MAX_APPROVALS_PER_TX`, 44 (43 under them, chain-tx's
    // `under_the_wallet_rules_an_entry_reads_its_wallets_record`); rule set
    // L takes the CE maximum, 48.
    let r = Rules::proposals_preview(NETWORK);
    let h = TxHeader { principal: X, key_type: 1, key_id: a().key_id(), ..TxHeader::default() };
    let n = chain_tx::proposals::MAX_APPROVALS_PER_TX;
    let batch =
        |k: usize| Op::ProposalApprove(ProposalApprove { proposal_id: [9; 32], approvals: vec![vec![0; 65]; k] });
    assert_eq!(n, 44);
    assert_eq!(batch(n).check(&h, &r), Ok(()));
    assert_eq!(batch(n + 1).check(&h, &r), Err(Reject::field(codes::FIELD_RULE, 2, 0)));
    assert_eq!(batch(48).check(&h, &Rules::with_later_ops(NETWORK)), Ok(()), "rule set L takes 48");
    // The order the section gives: not empty, at most 44, then each entry
    // 65 bytes. 45 entries with one of 64 bytes fail on the count, naming no
    // item; 44 with the same entry name its item.
    let short = |k: usize, at: usize| {
        let mut approvals = vec![vec![0; 65]; k];
        approvals[at] = vec![0; 64];
        Op::ProposalApprove(ProposalApprove { proposal_id: [9; 32], approvals })
    };
    assert_eq!(short(n + 1, 7).check(&h, &r), Err(Reject::field(codes::FIELD_RULE, 2, 0)), "the count first");
    assert_eq!(short(n, 7).check(&h, &r), Err(Reject::field(codes::FIELD_RULE, 2, 8)), "the entry's item");
    let empty = Op::ProposalApprove(ProposalApprove { proposal_id: [9; 32], approvals: vec![] });
    assert_eq!(empty.check(&h, &r), Err(Reject::field(codes::FIELD_RULE, 2, 0)));
    // Through admission, 45 entries with a short one are inadmissible on
    // the count, before any state is read.
    let (s, held) = world(&r);
    let (out, _, _) = charged(&s, &held, &r, &signed_as(&short(n + 1, 7), &a(), X, 0, 6_000_000));
    assert_eq!(out.map(|e| e.code), Err(Reject::field(codes::FIELD_RULE, 2, 0)));
}

/// From rule version 10, under the wallet rules, an approval whose wallet
/// holds an AccountPolicy record of its own fails the whole
/// PROPOSAL_APPROVE 0x220C, naming body field 2 and its entry, member or
/// not: one signature of its own key may no longer meet its rules (the
/// section "Proposals: rule version 10", "An approval by a wallet with
/// rules of its own"). S's members are A and B. B's wallet takes rules of
/// its own: B's approval is refused, no bit; A and B in one batch are
/// refused at entry 2, A's approval counting no more than B's. A bound
/// non-member with a record is refused, nothing counted; B's record with a
/// weakening pending is refused too. A's approval (no record of its own,
/// though its identity X's policy names it) sets its bit, and a bound
/// non-member with no record counts its identity. Each
/// entry costs 3,700 more for the record's presence: a duplicate entry
/// adds 110,500.
#[test]
fn an_approval_by_a_wallet_with_rules_of_its_own_fails_the_batch() {
    use chain_exec::typed::PendingPolicy;
    use chain_exec::wallet::{self, WalletPending, WalletRecord};
    use chain_tx::wallet_rules::WalletPolicy;
    let r = rv10_wallet_rules();
    let (mut s, held) = world(&r);
    let outsiders = identities(&mut s, &r, 2);
    let terms = terms_of(to(ONE));
    let (out, tx_id, _) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms.clone()), &a(), 0));
    let e = out.expect("CREATE admitted");
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    let id = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PROPOSAL);
    let digest = shared::approve_digest(&NETWORK, &id, &terms);
    let key = |x: &Wallet| PolicyMember { kind: 1, id: x.key_id() };
    let one = || vec![m(0)];
    let wp = WalletPolicy::from_rules(vec![key(&wallet("K1")), key(&wallet("K2"))], vec![(1, one()), (2, one())], 0, 7);
    wallet::put(&mut s, &b().address(), &WalletRecord::first(wp.clone()), false).unwrap();
    wallet::put(&mut s, &outsiders[0].address(), &WalletRecord::first(wp.clone()), false).unwrap();
    let held_ref = &held;
    let approve = |s: &State, n: u64, ws: &[&Wallet]| {
        let approvals = ws.iter().map(|w| w.sign(&digest).to_vec()).collect();
        let op = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals });
        charged(s, held_ref, &r, &signed(&op, &a(), n)).0.expect("APPROVE admitted")
    };
    let state_of = |s: &State| {
        let p = typed::get::<Proposal, _>(s, &keys::proposal(&id)).unwrap();
        (p.member_bits, p.approvals)
    };
    let refused = |i: u32| (codes::PROPOSAL_APPROVAL_INVALID, 2 << 16 | i);
    let (aw, bw) = (a(), b());
    let mut n = 1;
    let batches: [(Vec<&Wallet>, u32); 3] = [(vec![&bw], 1), (vec![&aw, &bw], 2), (vec![&outsiders[0]], 1)];
    for (ws, at) in batches {
        let e = approve(&s, n, &ws);
        assert_eq!((e.code, e.detail), refused(at), "entry {at}");
        assert!(e.fee.as_ref().expect("charged").charge > 0, "the submitter pays for the failed batch");
        s.apply(&e.diff).unwrap();
        n += 1;
        assert_eq!(state_of(&s), (0, 0), "nothing counted");
    }
    // a record with a weakening pending is still a record
    let pending = WalletPending { kind: PendingPolicy::WEAKENING, policy: wp.clone(), applies_at_ms: u64::MAX / 2 };
    let rec = WalletRecord { pending: Some(pending), ..WalletRecord::first(wp) };
    wallet::put(&mut s, &b().address(), &rec, false).unwrap();
    let e = approve(&s, n, &[&bw]);
    assert_eq!((e.code, e.detail), refused(1), "a weakening pending");
    s.apply(&e.diff).unwrap();
    n += 1;
    // A is named by its identity X's own policy (AccountPolicy[X]) and has
    // no wallet record: it still approves
    let x_policy = Policy::from_rules(vec![key(&aw), key(&bw)], vec![(1, all2()), (2, all2())]);
    policy::put(&mut s, &X, &AccountPolicy { policy: x_policy, pending: None, seq: 0 }).unwrap();
    // the record's presence costs 3,700 an entry: a duplicate entry adds 110,500
    let once = approve(&s, n, &[&aw]);
    let twice = approve(&s, n, &[&aw, &aw]);
    assert_eq!((once.code, twice.code), (0, 0));
    assert_eq!(twice.ru_used - once.ru_used, 106_800 + 3_700, "the section's 110,500 an entry");
    // with no record of their own, a member and a bound non-member count
    s.apply(&once.diff).unwrap();
    n += 1;
    assert_eq!(state_of(&s), (0b01, 1), "A's bit, A's identity: a wallet its identity's policy names counts");
    let e = approve(&s, n, &[&outsiders[1]]);
    assert_eq!(e.code, 0);
    s.apply(&e.diff).unwrap();
    assert_eq!(state_of(&s), (0b01, 2), "the non-member's identity counts");
}

/// Without the wallet rules (the proposals row over the shared accounts
/// row, no wallet rules) no record is read: B's wallet, with a record of
/// its own, approves and sets its bit, and an entry costs 106,800.
#[test]
fn without_the_wallet_rules_no_record_is_read() {
    use chain_exec::wallet::{self, WalletRecord};
    use chain_tx::wallet_rules::WalletPolicy;
    let r = Rules::proposals_preview(NETWORK);
    assert!(!r.shared_signers_by_wallet_rules());
    let (mut s, held) = world(&r);
    let terms = terms_of(to(ONE));
    let (out, tx_id, _) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms.clone()), &a(), 0));
    let e = out.expect("CREATE admitted");
    s.apply(&e.diff).unwrap();
    let id = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PROPOSAL);
    let digest = shared::approve_digest(&NETWORK, &id, &terms);
    let key = |x: &Wallet| PolicyMember { kind: 1, id: x.key_id() };
    let wp = WalletPolicy::from_rules(vec![key(&wallet("K1"))], vec![(1, vec![m(0)]), (2, vec![m(0)])], 0, 7);
    wallet::put(&mut s, &b().address(), &WalletRecord::first(wp), false).unwrap();
    let approve = |ws: Vec<Vec<u8>>| {
        let op = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals: ws });
        charged(&s, &held, &r, &signed(&op, &a(), 1)).0.expect("APPROVE admitted")
    };
    let one = approve(vec![b().sign(&digest).to_vec()]);
    let two = approve(vec![b().sign(&digest).to_vec(); 2]);
    assert_eq!((one.code, two.code), (0, 0));
    assert_eq!(two.ru_used - one.ru_used, 106_800, "no record read");
    s.apply(&one.diff).unwrap();
    assert_eq!(typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap().member_bits, 0b10, "B's bit");
}

// ---------------------------------------------------------------- the strict reading over rule version 11's

/// `r` with the strict reading of an account's record (rule version 12,
/// chain-tx's `wallet_record`) over its definition as well.
fn strict(r: Rules) -> Rules {
    let mut d = chain_tx::versions::Definition::of(&r);
    chain_tx::wallet_record::open(&mut d);
    let mut r = r;
    r.define(&d);
    assert!(r.wallet_record_strict);
    r
}

/// APPROVE and EXECUTE of a proposal whose account's record is a wallet's
/// own (schemaVersion 2, built here as in
/// `an_open_proposal_whose_account_holds_a_wallets_rules_is_closed`), then
/// with no record. Under rule version 11 (`fail_closed`) the present record
/// is no policy: 0x2208, the record's read charged. Under the strict
/// reading it is a record that can't be the account's: 0x1002, no field,
/// before its read is charged, the base opWork alone. An absent record
/// takes rule version 11's path under both: 0x2208 at the base. Each is a
/// handler's failure, its fee charged, and the next transaction applies.
#[test]
fn approve_and_execute_over_an_unreadable_record_under_the_strict_reading() {
    use chain_exec::wallet::{self, WalletRecord};
    use chain_tx::wallet_rules::WalletPolicy;
    let eleven = Rules::proposals_preview(NETWORK).with_fail_closed();
    for (r, on) in [(eleven.clone(), false), (strict(eleven), true)] {
        let (mut s, held) = world(&r);
        let terms = terms_of(to(ONE));
        let (out, tx_id, _) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms.clone()), &a(), 0));
        let e = out.expect("CREATE admitted");
        assert_eq!(e.code, 0);
        s.apply(&e.diff).unwrap();
        let id = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PROPOSAL);
        let w = [0x77; 20];
        let pol = WalletPolicy::from_rules(vec![key_member(&a())], vec![(1, vec![m(0)]), (2, vec![m(0)])], 0, 7);
        wallet::put(&mut s, &w, &WalletRecord::first(pol), false).unwrap();
        let p = typed::get::<Proposal, _>(&s, &keys::proposal(&id)).unwrap();
        typed::put(&mut s, &keys::proposal(&id), &Proposal { account: address_word(&w), ..p }).unwrap();
        let read = chain_exec::work::policy_read(tx::policy_read_bytes(&s, &address_word(&w)).unwrap().unwrap());
        assert!(read > 0);
        let digest = shared::approve_digest(&NETWORK, &id, &terms);
        let approve =
            Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals: vec![a().sign(&digest).to_vec()] });
        let execute = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
        let base = |op: &Op| chain_tx::work::base_op_work_in(op.code(), &r).expect("the row prices it");
        for (n, op) in [(1u64, &approve), (2, &execute)] {
            let (out, _, _) = charged(&s, &held, &r, &signed(op, &a(), n));
            let e = out.expect("admitted");
            let want = match on {
                true => ((codes::NOT_FOUND, 0), base(op)),
                false => ((codes::PROPOSAL_CLOSED, 1 << 16), base(op) + read),
            };
            assert_eq!(((e.code, e.detail), e.op_work), want, "present: 0x{:04X}, strict {on}", op.code());
            assert!(e.fee.as_ref().expect("charged").charge > 0);
            s.apply(&e.diff).unwrap();
        }
        records::remove(&mut s, &keys::account_policy(&address_word(&w))).unwrap();
        for (n, op) in [(3u64, &approve), (4, &execute)] {
            let (out, _, _) = charged(&s, &held, &r, &signed(op, &a(), n));
            let e = out.expect("admitted");
            let want = ((codes::PROPOSAL_CLOSED, 1 << 16), base(op));
            assert_eq!(((e.code, e.detail), e.op_work), want, "absent: 0x{:04X}, strict {on}", op.code());
            s.apply(&e.diff).unwrap();
        }
        let (out, _, _) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms_of(to(ONE))), &a(), 5));
        assert_eq!(out.expect("CREATE admitted").code, 0, "strict {on}: the next transaction applies");
    }
}

/// PROPOSAL_CREATE for shared account S whose record can't be read (a
/// wallet's schemaVersion 2 value written at S's key). Under rule version
/// 11 the reader stops, as shipped: S is no address account, so rule
/// version 11 reads the value as a policy. Under the strict reading the
/// CREATE fails as for an absent record, 0x1002 naming field 1, before
/// the record's read is charged, its fee charged; the next transaction
/// applies.
#[test]
fn create_over_an_unreadable_record_under_the_strict_reading() {
    use chain_exec::wallet::{self, WalletRecord};
    use chain_state::state::{StateView, StateWrite};
    use chain_tx::wallet_rules::WalletPolicy;
    let eleven = Rules::proposals_preview(NETWORK).with_fail_closed();
    for (r, on) in [(eleven.clone(), false), (strict(eleven), true)] {
        let (mut s, held) = world(&r);
        let w = [0x77; 20];
        let pol = WalletPolicy::from_rules(vec![key_member(&a())], vec![(1, vec![m(0)]), (2, vec![m(0)])], 0, 7);
        wallet::put(&mut s, &w, &WalletRecord::first(pol), false).unwrap();
        let v2 = s.get(&wallet::key(&w)).unwrap().expect("W's record");
        s.set(&keys::account_policy(&S), v2).unwrap();
        let create = signed(&Op::ProposalCreate(terms_of(to(ONE))), &a(), 0);
        if !on {
            let got = executed(&s, &held, &r, &create);
            assert!(got.is_err(), "rule version 11 stops on it, as shipped: {got:?}");
            continue;
        }
        let (out, _, _) = charged(&s, &held, &r, &create);
        let e = out.expect("CREATE admitted");
        let base = chain_tx::work::base_op_work_in(chain_tx::ops::code::PROPOSAL_CREATE, &r).expect("priced");
        assert_eq!(((e.code, e.detail), e.op_work), ((codes::NOT_FOUND, 1 << 16), base));
        assert!(e.fee.as_ref().expect("charged").charge > 0);
        s.apply(&e.diff).unwrap();
        policy::put(&mut s, &S, &AccountPolicy { policy: s_policy(), pending: None, seq: 0 }).unwrap();
        let (out, _, _) = charged(&s, &held, &r, &signed(&Op::ProposalCreate(terms_of(to(ONE))), &a(), 1));
        assert_eq!(out.expect("CREATE admitted").code, 0, "the next transaction applies");
    }
}

/// Rule version 11's case (a shared Principal at an address account whose
/// key holds a wallet's own rules, crafted) under the strict reading: its
/// transaction is refused 0x0219 at step 9's signer check, free, and its
/// members' read refuses the same, where rule version 11 refuses 0x0209
/// and reads none.
#[test]
fn a_shared_principal_at_an_address_account_with_a_wallets_rules_under_the_strict_reading() {
    use chain_exec::wallet::{self, WalletRecord};
    use chain_tx::wallet_rules::WalletPolicy;
    let eleven = rv10_wallet_rules().with_fail_closed();
    let unreadable = Reject::new(codes::WALLET_POLICY_UNREADABLE);
    for (r, on) in [(eleven.clone(), false), (strict(eleven), true)] {
        let (mut s, _held) = world(&r);
        let w = [0x77; 20];
        let pa = address_word(&w);
        let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&pa), &sp).unwrap();
        let pol = WalletPolicy::from_rules(vec![key_member(&a())], vec![(1, vec![m(0)]), (2, vec![m(0)])], 0, 7);
        wallet::put(&mut s, &w, &WalletRecord::first(pol), false).unwrap();
        let bytes = signed_as(&Op::BalanceTransfer(to(ONE)), &a(), pa, 0, 3_000_000);
        let block = Block { height: 9, time_ms: T0 + 1_000 };
        let got = tx::admit_signed_at(&s, &bytes, &r, &block, &Native).map(|_| ());
        let read = chain_exec::signer::member_wallets_read(&s, &r, &pa, T0);
        if on {
            assert_eq!(got, Err(Fail::Rule(unreadable)));
            assert_eq!(read, Err(Fail::Rule(unreadable)));
        } else {
            assert_eq!(got, Err(Fail::Rule(Reject::header(codes::PRINCIPAL_INACTIVE, 2))));
            assert_eq!(read, Ok(0));
        }
    }
}

/// A shared account's member readers with a member whose record can't be
/// read under the strict reading, each called directly: one too long (a
/// schemaVersion 2 record padded past 4,020 bytes) and one that isn't a
/// wallet's (an identity's schemaVersion 1 record at the wallet's key).
/// Under the strict reading each reader refuses, 0x1009 or 0x0219, a
/// rule's refusal and never a stop, whatever path reaches it first. Under
/// the rows before it they read as shipped: the long record reads, and
/// the schemaVersion 1 one stops each reader that decodes it while the
/// members' read meters its bytes.
#[test]
fn the_shared_member_readers_refuse_an_unreadable_member_record_under_the_strict_reading() {
    use chain_exec::wallet::{self, WalletRecord};
    use chain_state::state::StateWrite;
    use chain_tx::wallet_rules::WalletPolicy;
    let ten = rv10_wallet_rules();
    let s4: B32 = [0x5f; 32];
    let w = wallet("a member whose record can't be read");
    let member_rules = |pad: usize| {
        let mut stop = vec![m(0)];
        stop.extend((0..pad).map(|_| PolicyNode::new(1, vec![], vec![0; 64])));
        WalletPolicy::from_rules(vec![key_member(&w)], vec![(1, vec![m(0)]), (2, vec![m(0)]), (5, stop)], 100 * ONE, 7)
    };
    let v2 = |pad: usize| {
        let fields = WalletRecord::first(member_rules(pad)).to_fields();
        records::encode_value_in(keys::family::ACCOUNT_POLICY, wallet::SCHEMA_VERSION, fields).unwrap()
    };
    let too_long = (0..96).map(v2).find(|v| v.len() > 4_020).expect("a padding past 4,020 bytes");
    let identity_record = AccountPolicy { policy: s_policy(), pending: None, seq: 0 };
    let version_1 =
        records::encode_value(keys::family::ACCOUNT_POLICY, typed::Record::to_fields(&identity_record)).unwrap();
    let cases = [
        ("too long", too_long, Reject::header(codes::WORK_EXHAUSTED, 14), true),
        ("schemaVersion 1", version_1, Reject::new(codes::WALLET_POLICY_UNREADABLE), false),
    ];
    for (name, value, want, reads_as_shipped) in cases {
        for (r, on) in [(ten.clone(), false), (strict(ten.clone()), true)] {
            let (mut s, _held) = world(&r);
            shared_account(&mut s, s4, vec![key_member(&a()), key_member(&w)], vec![m(0)], 10 * ONE);
            s.set(&wallet::key(&w.address()), value.clone()).unwrap();
            let op = Op::BalanceTransfer(to(ONE));
            let adm = chain_tx::envelope::admit(&signed_as(&op, &a(), s4, 0, 3_000_000), &r).expect("admitted");
            let code = op.code();
            let fee_wallet = chain_exec::signer::shared_fee_wallet(&s, &r, &s4, Some(a().address()), code, T0);
            let key = chain_exec::signer::shared_key_for_member(&s, &r, &s4, &w.address(), code, T0);
            let counts = chain_exec::signer::shared_fee_counts(&s, &r, &adm, &[], T0, &w.address());
            let read = chain_exec::signer::member_wallets_read(&s, &r, &s4, T0);
            if on {
                assert_eq!(fee_wallet, Err(Fail::Rule(want)), "{name}: shared_fee_wallet");
                assert_eq!(key, Err(Fail::Rule(want)), "{name}: shared_key_for_member");
                assert_eq!(counts, Err(Fail::Rule(want)), "{name}: shared_fee_counts");
                assert_eq!(read, Err(Fail::Rule(want)), "{name}: member_wallets_read");
            } else if reads_as_shipped {
                assert!(fee_wallet.is_ok() && key.is_ok() && counts.is_ok() && read.is_ok(), "{name}: read as shipped");
            } else {
                assert!(matches!(fee_wallet, Err(Fail::Stop(_))), "{name}: shared_fee_wallet stops, as shipped");
                assert!(matches!(key, Err(Fail::Stop(_))), "{name}: shared_key_for_member stops, as shipped");
                assert!(matches!(counts, Err(Fail::Stop(_))), "{name}: shared_fee_counts stops, as shipped");
                assert!(read.is_ok(), "{name}: the members' read meters the bytes, as shipped");
            }
        }
    }
}

/// Row 9's wallet rules as `rv10_wallet_rules`, with rule version 17's
/// section open (`holds::open`).
fn holds_rules() -> Rules {
    let mut r = rv10_wallet_rules();
    let mut d = chain_tx::versions::Definition::of(&r);
    chain_tx::holds::open(&mut d);
    r.define(&d);
    assert!(r.payments_held() && !rv10_wallet_rules().payments_held());
    r
}

/// What `tx_at(maxWork)` costs under `r`, with no fee step: the least
/// `maxWork` step 9 admits (5.4's bound, found by bisection over 1 to
/// 3,000,000), and the ruUsed and opWork of its run at 3,000,000, which
/// must succeed. Nothing is written.
fn costs(s: &State, held: &HeldLists, r: &Rules, tx_at: &dyn Fn(u64) -> Vec<u8>) -> (u64, u64, u64) {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let run = |max_work: u64| -> Option<Executed> {
        let (a, signers) = tx::admit_signed_at(s, &tx_at(max_work), r, &block, &Native).ok()?;
        let params = Params::new(r.clone());
        let env = Env { block, params: &params, tdh: held, entry_ordinal: &EntryOrdinal::new() };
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

/// S17's payment of one coin under rule set `r`, as costed by `costs`,
/// signed as keyId W by W's own key and by P, a member key of W. S17's one
/// member is W, whose own rules are MONEY and POLICY any of W's own key
/// and P.
fn shared_member_costs(r: &Rules) -> ((u64, u64, u64), (u64, u64, u64)) {
    const S17: B32 = [0x66; 32];
    let (mut s, held) = world(r);
    let (w, p) = (wallet("W16"), wallet("P16"));
    wallet_rules(&mut s, &w, &[&w, &p], any2(), None);
    shared_account(&mut s, S17, vec![key_member(&w)], vec![m(0)], 10 * ONE);
    let pay = Op::BalanceTransfer(to(ONE));
    let own = costs(&s, &held, r, &|mw| signed_by(&pay, w.key_id(), &w, &[], S17, 0, mw));
    let member = costs(&s, &held, r, &|mw| signed_by(&pay, w.key_id(), &p, &[], S17, 0, mw));
    (own, member)
}

/// From rule version 17 the envelope's Receivable check of entry 0's key,
/// when the key is not W's own, costs 3,700 (P61 5.4 [16]; 1.29
/// "Receivables"), and a shared account's operation builds no wallet step
/// to count it: S17's payment signed by P as keyId W runs and costs 3,700
/// more than the same payment signed by W's own key, in its least
/// `maxWork`, its ruUsed and its opWork alike.
#[test]
fn a_shared_accounts_payment_by_a_member_key_pays_its_entry_0_check_from_rule_version_17() {
    let (own, member) = shared_member_costs(&holds_rules());
    let more = (member.0 - own.0, member.1 - own.1, member.2 - own.2);
    assert_eq!(more, (3_700, 3_700, 3_700), "W's own key {own:?}, P {member:?}");
}

/// Below rule version 17 the check is unpriced: the same two payments cost
/// the same, as this branch's base measured them.
#[test]
fn a_shared_accounts_payment_by_a_member_key_costs_as_before_below_rule_version_17() {
    let (own, member) = shared_member_costs(&rv10_wallet_rules());
    assert_eq!(member, own, "W's own key and P");
    assert_eq!(member, SHARED_BELOW_17, "as measured before");
}

/// S17's payment's least `maxWork`, ruUsed and opWork under
/// `rv10_wallet_rules`, signed by P or W's own key, as this branch's base
/// gives them.
const SHARED_BELOW_17: (u64, u64, u64) = (284_060, 190_736, 60_736);
