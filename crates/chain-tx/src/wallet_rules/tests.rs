//! Rules on any wallet, the parts with no state (DESIGN B4, B5): Policy
//! version 2's limits, the class table, the bucket, the lock, the
//! strengthening check, the recovery delay and step 9's judgement, over
//! the default personal wallet (P the everyday passkey, B the backup, R
//! the recovery contact, a HELPER) and its two-signer state before R.

use super::*;
use crate::envelope::SignedTx;
use crate::hash::{address_word, ZERO32};
use crate::ops::{BalanceTransfer, CapabilityRevoke, DelegationSet, HandleClaim, PolicyCancel, ProfileReplace};
use crate::shared::{PolicyMember, MEMBER_ACCOUNT, MEMBER_HELPER_ACCOUNT};

const P: [u8; 20] = [0x11; 20];
const B: [u8; 20] = [0x22; 20];
const R: [u8; 20] = [0x33; 20];
const W: [u8; 20] = [0x77; 20];
const ONE: u128 = 1_000_000_000_000_000_000;

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}
fn all(inputs: &[u8]) -> PolicyNode {
    PolicyNode::new(node::ALL, inputs.to_vec(), vec![])
}
fn any(inputs: &[u8]) -> PolicyNode {
    PolicyNode::new(node::ANY, inputs.to_vec(), vec![])
}
fn member(a: [u8; 20], kind: u8) -> PolicyMember {
    PolicyMember { kind, id: address_word(&a) }
}

/// The default personal wallet (B4): EVERYDAY P with a limit of 100;
/// MONEY ALL [P, B]; POLICY ANY [ALL [P, B], ALL [P, R]], written ALL [P,
/// ANY [B, R]] since a rule names a member once; RECOVERY ANY [B, R],
/// recoveryDelayDays 7; STOP ANY [B, ALL [P, R]].
fn default_wallet() -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![member(P, MEMBER_WALLET), member(B, MEMBER_WALLET), member(R, MEMBER_HELPER)],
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

/// Before the recovery contact is added: EVERYDAY P; MONEY, POLICY and
/// STOP ALL [P, B]; RECOVERY B.
fn two_signers() -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![member(P, MEMBER_WALLET), member(B, MEMBER_WALLET)],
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
}

fn rules() -> Rules {
    Rules::wallet_preview([1; 32])
}

/// `op` for wallet W, principal zero, on `lane` with `tip`.
fn adm(op: Op, lane: u32, tip: u128) -> Admitted {
    let header = TxHeader {
        rule_version: 9,
        key_type: 1,
        key_id: address_word(&W),
        nonce_lane: lane,
        expires_at: 1,
        tip_per_ru: tip,
        ..TxHeader::default()
    };
    let tx = SignedTx {
        network_id: [1; 32],
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    Admitted { tx, op, tx_id: [9; 32], size: 0 }
}

fn pay(amount: u128) -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id: rules().currency_asset,
        amount,
        recipient_kind: crate::ops::RECIPIENT_ADDRESS,
        recipient: address_word(&[0x99; 20]),
        memo: ZERO32,
    })
}

fn profile() -> Op {
    Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: vec![1] })
}

fn lock(action: u8) -> Op {
    Op::WalletLock(WalletLock { action })
}

fn cancel() -> Op {
    Op::PolicyCancel(PolicyCancel { kind: crate::ops::CANCEL_WEAKENING, proposal_id: ZERO32 })
}

fn recovery(starters: &[usize]) -> Op {
    let s = starters.iter().fold(0u16, |s, &i| s | 1 << i);
    Op::RecoveryStart2(RecoveryStart2 { policy: two_signers(), starters: s })
}

fn state(pol: &WalletPolicy) -> WalletState<'_> {
    WalletState {
        policy: pol,
        pending: None,
        locked: false,
        bucket_left: 100 * ONE,
        spendable: 1_000 * ONE,
        solo_ok: true,
        escrow: EscrowRead::NotRead,
        named_pending: None,
        control_waits: false,
        control_senior: false,
    }
}

fn judged(st: &WalletState<'_>, op: Op, signers: &[[u8; 20]]) -> Result<Verdict, Reject> {
    judge(st, &adm(op, 0, 0), signers, 1_000, &rules())
}

/// `rules()` with the market's `open` over its definition, as rule version
/// 14 has it over the wallet rules: the heir rule set and holder kind 5
/// open. The class files judge their rule version 14 cases under it.
fn rules_14() -> Rules {
    let mut r = rules();
    let mut d = crate::versions::Definition::of(&r);
    crate::market::open(&mut d);
    r.define(&d);
    assert!(r.heirs && !rules().heirs, "the heir rule comes with the market");
    r
}

/// `judged` under the rule set of a class file's case, rule version 12's
/// or 14's.
fn judged_at(st: &WalletState<'_>, op: Op, signers: &[[u8; 20]], rule_version: u64) -> Result<Verdict, Reject> {
    match rule_version {
        12 => judged(st, op, signers),
        14 => judge(st, &adm(op, 0, 0), signers, 1_000, &rules_14()),
        v => panic!("a class file's case at rule version {v}"),
    }
}

fn code_of(r: Result<Verdict, Reject>) -> u16 {
    r.err().map_or(0, |e| e.code)
}

/// The strict reading's cancel rule (`wallet_record`), on the default
/// wallet, where B alone meets STOP: a POLICY_CANCEL of kind 1 or 2 takes
/// the STOP path only when a change of its kind waits in the record of the
/// account it names, W's own (`pending`) with principal zero, else the
/// principal's (`named_pending`), and is otherwise refused with its
/// handler's 0x1002 naming field 1; kind 3 is refused, field 2, with
/// principal zero, and for a principal stays admitted but counted. The
/// soloStop path is W's own cancel's alone. Without the flag every one of
/// them passes, uncounted, as shipped.
#[test]
fn the_strict_cancel_rule_reads_the_account_the_cancel_names() {
    let pol = default_wallet();
    let strict = crate::wallet_record::opened(rules());
    let plain = rules();
    let p: B32 = [0x51; 32];
    let tx = |kind: u8, principal: B32| {
        let proposal_id = if kind == crate::ops::CANCEL_PROPOSAL { [0x3c; 32] } else { ZERO32 };
        let mut a = adm(Op::PolicyCancel(PolicyCancel { kind, proposal_id }), 0, 0);
        a.tx.header.principal = principal;
        a
    };
    let field = |f: u32| -> Result<(Path, bool), Reject> { Err(Reject::field(codes::NOT_FOUND, f, 0)) };
    let verdict = |st: &WalletState<'_>, a: &Admitted, signer: [u8; 20], r: &Rules| {
        judge(st, a, &[signer], 1_000, r).map(|v| (v.path, v.counts))
    };
    let stop: Result<(Path, bool), Reject> = Ok((Path::Stop, false));
    // W's own: W's record decides; a principal's record is not read.
    let own_nothing = WalletState { named_pending: Some(1), ..state(&pol) };
    let own_waits = WalletState { pending: Some(1), ..state(&pol) };
    assert_eq!(verdict(&own_nothing, &tx(1, ZERO32), B, &strict), field(1));
    assert_eq!(verdict(&own_waits, &tx(1, ZERO32), B, &strict), stop);
    assert_eq!(verdict(&own_waits, &tx(2, ZERO32), B, &strict), field(1), "a weakening is no recovery");
    assert_eq!(verdict(&own_waits, &tx(3, ZERO32), B, &strict), field(2));
    // For p: p's record decides, whatever W's own holds. This is the rule
    // alone: in a block, when p has a policy, p's side refuses W's cancel
    // first, 0x0205, since 1.29 lets no identity's policy name a wallet
    // with rules; only p with no policy (nothing waits) reaches it there.
    // Nor does a block reach it for a shared account S at rule version 12,
    // whose transaction goes through chain-exec's `signer::check_shared`:
    // the p_waits rows test the rule alone.
    let p_nothing = WalletState { pending: Some(2), named_pending: None, ..state(&pol) };
    let p_waits = WalletState { pending: None, named_pending: Some(2), ..state(&pol) };
    assert_eq!(verdict(&p_nothing, &tx(1, p), B, &strict), field(1));
    assert_eq!(verdict(&p_nothing, &tx(2, p), B, &strict), field(1), "W's own recovery is not p's");
    assert_eq!(verdict(&p_waits, &tx(2, p), B, &strict), stop);
    assert_eq!(verdict(&p_waits, &tx(1, p), B, &strict), field(1));
    assert_eq!(verdict(&p_nothing, &tx(3, p), B, &strict), Ok((Path::Stop, true)), "kind 3: counted");
    // Without the flag, as shipped: all on the STOP path, uncounted.
    for (st, k, who) in [(&own_nothing, 1, ZERO32), (&own_waits, 3, ZERO32), (&p_nothing, 1, p), (&p_nothing, 3, p)] {
        assert_eq!(verdict(st, &tx(k, who), B, &plain), stop, "kind {k}");
    }
    // The soloStop member alone (P): W's own recovery waiting lets it stop
    // W's own; for p it meets no rule under the flag, 0x0212, while without
    // it the shipped arm read W's record and passed it.
    let solo = two_signers().with_solo_stop(0);
    let w_recovery = WalletState { pending: Some(2), named_pending: Some(2), ..state(&solo) };
    assert_eq!(verdict(&w_recovery, &tx(2, ZERO32), P, &strict), Ok((Path::SoloStop, false)));
    assert_eq!(code_of(judge(&w_recovery, &tx(2, p), &[P], 1_000, &strict)), codes::SIGNER_THRESHOLD);
    assert_eq!(verdict(&w_recovery, &tx(2, p), P, &plain), Ok((Path::SoloStop, false)));
}

/// The strict reading's cancel rule for kind 4 (P61 1.29, the network
/// draft A), the control rule's cancel of a pending change of identity p,
/// on the default wallet, where B alone meets STOP: for p it takes the STOP
/// path only when its handler finds a change to cancel (`control_waits`:
/// ControlChange[proposalId] present, p's and PENDING), admitted then free;
/// else it is refused with the handler's 0x1002 naming field 2, uncharged.
/// Without the flag it passes, uncounted, as shipped. Kind 4 with principal
/// zero is not this rule's: from rule version 11 step 6 refuses it, and
/// here it takes the STOP path as before.
#[test]
fn the_strict_cancel_rule_takes_a_control_cancel_only_with_its_change_pending() {
    let pol = default_wallet();
    let strict = crate::wallet_record::opened(rules());
    let plain = rules();
    let p: B32 = [0x51; 32];
    let tx = |principal: B32| {
        let op = Op::PolicyCancel(PolicyCancel { kind: crate::ops::CANCEL_CONTROL, proposal_id: [0x4d; 32] });
        let mut a = adm(op, 0, 0);
        a.tx.header.principal = principal;
        a
    };
    let verdict =
        |st: &WalletState<'_>, a: &Admitted, r: &Rules| judge(st, a, &[B], 1_000, r).map(|v| (v.path, v.counts));
    let stop: Result<(Path, bool), Reject> = Ok((Path::Stop, false));
    let none = state(&pol);
    let waits = WalletState { control_waits: true, control_senior: true, ..state(&pol) };
    let refused: Result<(Path, bool), Reject> = Err(Reject::field(codes::NOT_FOUND, 2, 0));
    assert_eq!(verdict(&none, &tx(p), &strict), refused, "nothing of p's pending");
    assert_eq!(verdict(&waits, &tx(p), &strict), stop, "p's change pending: admitted, free");
    // W's own record and a principal's pending policy change don't count.
    let others = WalletState { pending: Some(1), named_pending: Some(2), ..state(&pol) };
    assert_eq!(verdict(&others, &tx(p), &strict), refused, "W's or p's policy change");
    // Without the flag, as shipped: on the STOP path, uncounted.
    assert_eq!(verdict(&none, &tx(p), &plain), stop);
    // Principal zero: the STOP path as before; step 6 refuses it first.
    assert_eq!(verdict(&none, &tx(ZERO32), &strict), stop);
}

/// Kind 4 for p, its change pending, on the same wallet: with p holding no
/// policy its handler also needs W Senior (`control_senior`), so under
/// the strict reading a W that isn't is refused with the handler's 0x2116
/// naming the signatures at 1, uncharged; with nothing pending the change's
/// refusal comes first, as in the handler. Without the flag it passes,
/// uncounted, as shipped.
#[test]
fn the_strict_cancel_rule_takes_a_control_cancel_only_from_a_senior_wallet() {
    let pol = default_wallet();
    let strict = crate::wallet_record::opened(rules());
    let op = Op::PolicyCancel(PolicyCancel { kind: crate::ops::CANCEL_CONTROL, proposal_id: [0x4d; 32] });
    let mut a = adm(op, 0, 0);
    a.tx.header.principal = [0x51; 32];
    let verdict = |st: &WalletState<'_>, r: &Rules| judge(st, &a, &[B], 1_000, r).map(|v| (v.path, v.counts));
    let not_senior = WalletState { control_waits: true, control_senior: false, ..state(&pol) };
    let neither = WalletState { control_waits: false, control_senior: false, ..state(&pol) };
    let senior = WalletState { control_waits: true, control_senior: true, ..state(&pol) };
    assert_eq!(verdict(&not_senior, &strict), Err(Reject::signatures(codes::NOT_SENIOR, 1)));
    assert_eq!(verdict(&neither, &strict), Err(Reject::field(codes::NOT_FOUND, 2, 0)), "the change first");
    assert_eq!(verdict(&senior, &strict), Ok((Path::Stop, false)));
    assert_eq!(verdict(&not_senior, &rules()), Ok((Path::Stop, false)), "as shipped");
}

#[test]
fn the_default_wallet_and_its_two_signer_state_pass_step_6() {
    let r = rules();
    assert_eq!(default_wallet().check(&r), Ok(()));
    assert_eq!(two_signers().check(&r), Ok(()));
    // The bytes: five fields, the last two the new ones.
    let p = default_wallet();
    let bytes = p.encode().unwrap();
    assert!(bytes.len() < 400, "the app's policies are under 400 bytes: {}", bytes.len());
    assert_eq!(WalletPolicy::from_value(&p.to_value()), Some(p.clone()));
    assert_eq!(p.fields().len(), 6);
    // Policy version 1 refuses classes 4 and 5: EVERYDAY and STOP are an
    // address account's.
    let mut v1 = p.policy.clone();
    v1.version = 1;
    v1.members.iter_mut().for_each(|m| m.kind = MEMBER_WALLET);
    assert_eq!(v1.check(&r), Err(PolicyFault::Classes));
}

#[test]
fn policy_version_2s_limits() {
    let r = rules();
    let fault = |f: &dyn Fn(&mut WalletPolicy)| {
        let mut p = default_wallet();
        f(&mut p);
        p.check(&r).err()
    };
    assert_eq!(fault(&|p| p.policy.version = 1), Some(WalletFault::Policy(PolicyFault::Version)));
    // Kinds 2 and 4 wait for rule version 10; kind 5 is none.
    for k in [MEMBER_ACCOUNT, MEMBER_HELPER_ACCOUNT, 5] {
        assert_eq!(fault(&|p| p.policy.members[1].kind = k), Some(WalletFault::Policy(PolicyFault::MemberKind)));
    }
    assert_eq!(fault(&|p| p.daily_limit = DAILY_LIMIT_BOUND), Some(WalletFault::DailyLimit));
    assert_eq!(fault(&|p| p.daily_limit = DAILY_LIMIT_BOUND - 1), None);
    for (days, ok) in [(1, false), (2, true), (30, true), (31, false), (0, false)] {
        let got = fault(&|p| p.recovery_delay_days = days);
        assert_eq!(got.is_none(), ok, "{days} days: {got:?}");
    }
    // A HELPER in MONEY or EVERYDAY: R as the everyday signer, or in
    // MONEY's ALL.
    assert_eq!(fault(&|p| p.policy.set_rule(class::EVERYDAY, vec![m(2)])), Some(WalletFault::HelperInMoney));
    let money_r = |p: &mut WalletPolicy| p.policy.set_rule(class::MONEY, vec![m(0), m(2), all(&[0, 1])]);
    assert_eq!(fault(&money_r), Some(WalletFault::HelperInMoney));
    // A POLICY rule only a helper meets: ALL [R, P].
    let policy_r = |p: &mut WalletPolicy| p.policy.set_rule(class::POLICY, vec![m(2), m(0), all(&[0, 1])]);
    assert_eq!(fault(&policy_r), Some(WalletFault::PolicyNeedsHelper));
    // B alone may still meet RECOVERY and STOP; a helper may be in them.
    // Direct mode: an AFTER node fails.
    let after = |p: &mut WalletPolicy| {
        let t = PolicyNode::new(node::AFTER, vec![], vec![0; 8]);
        p.policy.set_rule(class::STOP, vec![m(1), t, any(&[0, 1])]);
    };
    assert!(fault(&after).is_some());
    // No STOP and no EVERYDAY rule: both optional.
    let bare = |p: &mut WalletPolicy| p.policy.nodes.retain(|n| !matches!(n.class, class::STOP | class::EVERYDAY));
    assert_eq!(fault(&bare), None);
    // A class 6 node.
    assert_eq!(fault(&|p| p.policy.set_rule(6, vec![m(0)])), Some(WalletFault::Policy(PolicyFault::Classes)));
    // Step 6 through the operation: 0x010D with detail 0, and principal
    // zero only.
    let h = TxHeader::default();
    let mut bad = default_wallet();
    bad.recovery_delay_days = 1;
    assert_eq!(Op::PolicySet2(bad).check(&h, &r), Err(Reject::new(codes::FIELD_RULE)));
    let p = TxHeader { principal: [5; 32], ..TxHeader::default() };
    assert_eq!(Op::PolicySet2(default_wallet()).check(&p, &r), Err(Reject::header(codes::PRE_IDENTITY_OP, 2)));
    assert_eq!(Op::PolicySet2(default_wallet()).check(&h, &r), Ok(()));
    // POLICY_SET at opVersion 1 with principal zero, under the row.
    assert_eq!(Op::PolicySet(default_wallet().policy).check(&h, &r), Err(Reject::header(codes::PRE_IDENTITY_OP, 2)));
    // RECOVERY_START needs a starter; WALLET_LOCK an action of 1 or 2.
    let none = RecoveryStart2 { policy: default_wallet(), starters: 0 };
    assert_eq!(Op::RecoveryStart2(none).check(&h, &r), Err(Reject::field(codes::FIELD_RULE, 6, 0)));
    assert_eq!(lock(3).check(&h, &r), Err(Reject::field(codes::BAD_ENUM, 1, 0)));
    assert_eq!(lock(LOCK).check(&h, &r), Ok(()));
}

#[test]
fn the_bodies_round_trip_and_name_their_types() {
    let reg = registry();
    assert_eq!(reg.primary_type(code::POLICY_SET, 2), Some("PolicySet2"));
    assert_eq!(reg.primary_type(code::RECOVERY_START, 2), Some("RecoveryStart2"));
    assert_eq!(reg.primary_type(WALLET_LOCK, 1), Some("WalletLock"));
    assert_eq!(
        reg.encode_type("RecoveryStart2Body"),
        "RecoveryStart2Body(uint8 version,PolicyMember[] members,PolicyNode[] nodes,uint128 dailyLimit,\
         uint16 recoveryDelayDays,uint8 soloStop,uint16 starters)PolicyMember(uint8 kind,bytes32 id)\
         PolicyNode(uint8 class,uint8 op,uint8[] inputs,bytes arg)"
    );
    assert_eq!(reg.encode_type("WalletLockBody"), "WalletLockBody(uint8 action)");
    for op in [
        Op::PolicySet2(default_wallet()),
        Op::RecoveryStart2(RecoveryStart2 { policy: default_wallet(), starters: 0b110 }),
        lock(LOCK),
    ] {
        assert_eq!(Op::from_value(op.code(), &op.to_value()), Some(op.clone()));
        assert_eq!(op.version(), if matches!(op, Op::WalletLock(_)) { 1 } else { 2 });
    }
    // opVersion 1's body stays 1.9's three fields.
    let v1 = Op::PolicySet(default_wallet().policy);
    assert!(matches!(Op::from_value(code::POLICY_SET, &v1.to_value()), Some(Op::PolicySet(_))));
}

#[test]
fn the_class_table() {
    let cur = rules().currency_asset;
    let t = 1_000;
    assert_eq!(wallet_op(&pay(5), t, &cur), Some(WalletOp::Payment { amount: 5, field: 2 }));
    assert_eq!(wallet_op(&profile(), t, &cur), Some(WalletOp::Everyday));
    // A first claim is everyday; a rename is POLICY.
    let claim = Op::HandleClaim(HandleClaim { handle: "abc".into(), expected_current: String::new() });
    assert_eq!(wallet_op(&claim, t, &cur), Some(WalletOp::Everyday));
    let rename = Op::HandleClaim(HandleClaim { handle: "abd".into(), expected_current: "abc".into() });
    assert_eq!(wallet_op(&rename, t, &cur), Some(WalletOp::Policy));
    assert_eq!(wallet_op(&Op::PolicySet2(default_wallet()), t, &cur), Some(WalletOp::Policy));
    assert_eq!(wallet_op(&recovery(&[1]), t, &cur), Some(WalletOp::Recovery));
    assert_eq!(wallet_op(&cancel(), t, &cur), Some(WalletOp::Stop));
    assert_eq!(wallet_op(&lock(LOCK), t, &cur), Some(WalletOp::Lock));
    assert_eq!(wallet_op(&lock(UNLOCK), t, &cur), Some(WalletOp::Unlock));
    let revoke = Op::CapabilityRevoke(CapabilityRevoke { grant_id: [1; 32], expected_version: 1, p2p_seq_cutoff: 0 });
    assert_eq!(wallet_op(&revoke, t, &cur), Some(WalletOp::Revoke));
    let delegation = |use_case| {
        Op::DelegationSet(DelegationSet {
            collection: [1; 20],
            delegate: [2; 20],
            use_case,
            all_tokens: 1,
            token_id: ZERO32,
            expiry: 0,
        })
    };
    for (u, want) in [(1, WalletOp::Money), (2, WalletOp::Money), (997, WalletOp::Money), (3, WalletOp::Policy)] {
        assert_eq!(wallet_op(&delegation(u), t, &cur), Some(want), "use case {u}");
    }
    // A grant within the default bounds is EVERYDAY; beyond them POLICY.
    let grant = |ops: Vec<u16>, fee: u128, days: u64| CapabilityGrant {
        grantee_kind: crate::ops::GRANTEE_KEY,
        grantee: [3; 32],
        grantee_key_type: 2,
        grantee_public_key: vec![4; 32],
        ops,
        flags: 0,
        scopes: vec![],
        budgets: vec![crate::ops::BudgetLimit { kind: budget::FEE, asset_id: cur, limit: fee }],
        not_before: 0,
        expires_at: t + days * DAY_MS,
        accept_mode: 0,
    };
    let g = |ops, fee, days| wallet_op(&Op::CapabilityGrant(grant(ops, fee, days)), t, &cur).unwrap();
    assert_eq!(g(vec![code::RATING_SET, code::VOTE_SET], 10 * ONE, 90), WalletOp::Everyday);
    assert_eq!(g(vec![code::RATING_SET], 10 * ONE + 1, 90), WalletOp::Policy, "FEE budget over 10");
    assert_eq!(g(vec![code::RATING_SET], ONE, 91), WalletOp::Policy, "past 90 days");
    assert_eq!(g(vec![code::HANDLE_CLAIM], ONE, 1), WalletOp::Policy, "an operation outside the bounds");
}

#[test]
fn the_bucket_refills_over_a_day() {
    let limit = 100 * ONE;
    let empty = Bucket::default();
    // An absent record reads (0, 0): the full limit at once.
    assert_eq!(empty.left(limit, 5 * DAY_MS), limit);
    let t = 10 * DAY_MS;
    let b = empty.after(limit, t, 60 * ONE);
    assert_eq!(b, Bucket { used: 60 * ONE, at_ms: t });
    assert_eq!(b.left(limit, t), 40 * ONE);
    // Twelve hours refill half the limit: 60 - 50 = 10 used.
    assert_eq!(b.used_now(limit, t + DAY_MS / 2), 10 * ONE);
    assert_eq!(b.left(limit, t + DAY_MS / 2), 90 * ONE);
    // A day refills it all, and no more.
    assert_eq!(b.left(limit, t + DAY_MS), limit);
    assert_eq!(b.left(limit, t + 9 * DAY_MS), limit);
    // Floor division: one ms refills limit / 86,400,000, rounded down.
    assert_eq!(b.used_now(limit, t + 1), 60 * ONE - limit / u128::from(DAY_MS));
    // Over any 24 hours at most twice the limit leaves: spend all at t,
    // then all again at t + 1 day.
    let full = empty.after(limit, t, limit);
    assert_eq!(full.left(limit, t), 0);
    assert!(full.left(limit, t + DAY_MS - 1) < limit);
    assert_eq!(full.left(limit, t + DAY_MS), limit);
    // A limit lowered below what is used leaves nothing until a day after
    // the last payment, then the whole new limit (the spec writer's fix of
    // 30 Nov: before it, used - dailyLimit stayed used for ever). 100 used,
    // the limit lowered to 10: 5 is refused at +12 h and passes at +24 h.
    assert_eq!(b.left(10 * ONE, t), 0);
    let all = Bucket { used: 100 * ONE, at_ms: t };
    assert_eq!(all.used_now(10 * ONE, t + DAY_MS / 2), 95 * ONE);
    assert!(all.left(10 * ONE, t + DAY_MS / 2) < 5 * ONE);
    let almost = 100 * ONE - 10 * ONE * u128::from(DAY_MS - 1) / u128::from(DAY_MS);
    assert_eq!(all.used_now(10 * ONE, t + DAY_MS - 1), almost);
    assert_eq!(all.used_now(10 * ONE, t + DAY_MS), 0);
    assert_eq!(all.left(10 * ONE, t + DAY_MS), 10 * ONE);
    // The largest limit step 6 allows does not overflow.
    let big = DAILY_LIMIT_BOUND - 1;
    let most = Bucket { used: big, at_ms: 0 };
    assert_eq!(most.used_now(big, DAY_MS - 1), big - big * u128::from(DAY_MS - 1) / u128::from(DAY_MS));
}

#[test]
fn the_default_wallets_payments() {
    let pol = default_wallet();
    let st = state(&pol);
    // P alone within the bucket: EVERYDAY, the amount to the bucket, and
    // counted against the fee allowance.
    let v = judged(&st, pay(40 * ONE), &[P]).unwrap();
    assert_eq!((v.path, v.everyday_spend, v.counts), (Path::Everyday, Some(40 * ONE), true));
    // Over what the bucket holds: 0x0217 naming the amount, BALANCE_TRANSFER's
    // body field 2.
    assert_eq!(judged(&st, pay(100 * ONE + 1), &[P]), Err(Reject::field(OVER_DAILY_LIMIT, 2, 0)));
    // The reserve: W keeps EVERYDAY_RESERVE after the payment and its fee.
    let poor = WalletState { spendable: 5 * ONE, ..st };
    assert_eq!(judged(&poor, pay(6 * ONE), &[P]), Err(Reject::field(OVER_DAILY_LIMIT, 2, 0)));
    assert!(judged(&poor, pay(5 * ONE), &[P]).is_ok());
    // P and B: MONEY, any amount, the bucket untouched, not counted.
    let v = judged(&st, pay(10_000 * ONE), &[P, B]).unwrap();
    assert_eq!((v.path, v.everyday_spend, v.counts), (Path::Money, None, false));
    // Locked: P alone 0x0216; P and B still pay.
    let locked = WalletState { locked: true, ..st };
    assert_eq!(judged(&locked, pay(ONE), &[P]), Err(Reject::new(WALLET_LOCKED)));
    assert_eq!(judged(&locked, profile(), &[P]), Err(Reject::new(WALLET_LOCKED)));
    assert_eq!(judged(&locked, pay(ONE), &[P, B]).unwrap().path, Path::Money);
    // B alone meets neither MONEY nor EVERYDAY: 0x0212.
    assert_eq!(judged(&st, pay(ONE), &[B]), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
    // A HELPER never pays: R alone, or beside P and B, 0x0205 at its entry.
    assert_eq!(judged(&st, pay(ONE), &[R]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
    assert_eq!(judged(&st, pay(ONE), &[P, B, R]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 3)));
    // A key that is no member: 0x0205 at its entry.
    assert_eq!(judged(&st, pay(ONE), &[W]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
    // A tip needs MONEY.
    let tipped = judge(&st, &adm(pay(ONE), 0, 1), &[P], 1_000, &rules());
    assert_eq!(tipped, Err(Reject::header(codes::TIP_NEEDS_MONEY, 15)));
    assert!(judge(&st, &adm(pay(ONE), 0, 1), &[P, B], 1_000, &rules()).is_ok());
    // Lanes 8 to 15: P alone meets none of POLICY, RECOVERY and STOP.
    let lane8 = judge(&st, &adm(pay(ONE), 8, 0), &[P], 1_000, &rules());
    assert_eq!(lane8, Err(Reject::header(codes::SIGNER_THRESHOLD, 6)));
    assert!(judge(&st, &adm(lock(LOCK), 8, 0), &[B], 1_000, &rules()).is_ok(), "B's lock on lane 8");
    assert!(judge(&st, &adm(lock(LOCK), 15, 0), &[R], 1_000, &rules()).is_ok(), "R meets RECOVERY");
    // Draft 3: lanes 8 to 15 admit any WALLET_LOCK, the phone's included.
    assert!(judge(&st, &adm(lock(LOCK), 9, 0), &[P], 1_000, &rules()).is_ok());
    assert!(judge(&st, &adm(pay(ONE), 8, 0), &[P, B], 1_000, &rules()).is_ok());
    // No EVERYDAY rule: the wallet pays under MONEY alone.
    let mut bare = default_wallet();
    bare.policy.nodes.retain(|n| n.class != class::EVERYDAY);
    assert_eq!(code_of(judged(&state(&bare), pay(ONE), &[P])), codes::SIGNER_THRESHOLD);
}

/// From rule version 17 a stop, a cancel or a lock on lanes 8 to 15 of a
/// wallet with an EVERYDAY rule may tip from the safety bucket whoever
/// signs it (`safety_tip_op`). A pause alone, a CHAMPION_UPDATE of class
/// STOP, is none of the three, so its tip keeps 1.9's rule: B, who meets
/// STOP and not MONEY, is refused 0x0213 naming header field 15 on any
/// lane. Untipped, B's pause passes as a stop; B's lock on lane 8 tips
/// ("Delayed large payments: rule version 17", the draft rules).
#[test]
fn a_pause_is_no_safety_tip_op() {
    use crate::champions::{ChampionUpdate, UPDATE_PAUSED};
    let mut r = rules();
    let mut d = crate::versions::Definition::of(&r);
    crate::holds::open(&mut d);
    r.define(&d);
    assert!(r.payments_held());
    let pol = default_wallet();
    let st = state(&pol);
    let pause = Op::ChampionUpdate(ChampionUpdate {
        champion: [0xc5; 32],
        fields: UPDATE_PAUSED,
        paused: 1,
        ..ChampionUpdate::default()
    });
    assert_eq!(wallet_op(&pause, 1_000, &r.currency_asset), Some(WalletOp::Stop));
    let path = |op: &Op, lane: u32, tip: u128| judge(&st, &adm(op.clone(), lane, tip), &[B], 1_000, &r).map(|v| v.path);
    for lane in [0, 8, 15] {
        assert_eq!(path(&pause, lane, 1), Err(Reject::header(codes::TIP_NEEDS_MONEY, 15)), "lane {lane}");
    }
    assert_eq!(path(&pause, 8, 0), Ok(Path::Stop));
    assert!(matches!(path(&lock(LOCK), 8, 1), Ok(Path::Lock { .. })), "B's lock tips on lane 8");
}

/// A payment over the bucket or the reserve names the body field that
/// carries its amount (`WalletOp::Payment`'s `field`): BALANCE_TRANSFER's 2
/// through `judge`, and whatever field a later row's payment arm names,
/// through `payment_within`, the check `judge` runs. On these rows
/// BALANCE_TRANSFER is the only payment, so the other fields are built
/// directly.
#[test]
fn an_over_bucket_payment_names_its_amounts_field() {
    let pol = default_wallet();
    let st = state(&pol);
    let poor = WalletState { spendable: 5 * ONE, ..st };
    let cur = rules().currency_asset;
    assert_eq!(wallet_op(&pay(ONE), 1_000, &cur), Some(WalletOp::Payment { amount: ONE, field: 2 }));
    assert_eq!(judged(&st, pay(100 * ONE + 1), &[P]), Err(Reject::field(OVER_DAILY_LIMIT, 2, 0)));
    assert_eq!(judged(&poor, pay(6 * ONE), &[P]), Err(Reject::field(OVER_DAILY_LIMIT, 2, 0)));
    let check = |st: &WalletState<'_>, op: WalletOp| match op {
        WalletOp::Payment { amount, field } => payment_within(st, amount, field),
        other => panic!("{other:?}"),
    };
    for field in [1, 3, 4, 9] {
        let over = WalletOp::Payment { amount: 100 * ONE + 1, field };
        assert_eq!(check(&st, over), Err(Reject::field(OVER_DAILY_LIMIT, field, 0)), "field {field}");
        let short = WalletOp::Payment { amount: 6 * ONE, field };
        assert_eq!(check(&poor, short), Err(Reject::field(OVER_DAILY_LIMIT, field, 0)), "field {field}");
        assert_eq!(check(&st, WalletOp::Payment { amount: 100 * ONE, field }), Ok(()), "field {field}");
    }
}

#[test]
fn the_default_wallets_changes_recoveries_and_stops() {
    let pol = default_wallet();
    let st = state(&pol);
    let set = Op::PolicySet2(default_wallet());
    // P and B: every change, not counted; P and R: a change that waits
    // (helpers), never a payment.
    let v = judged(&st, set.clone(), &[P, B]).unwrap();
    assert_eq!((v.path, v.helpers, v.counts), (Path::Policy, false, false));
    let v = judged(&st, set.clone(), &[P, R]).unwrap();
    assert_eq!((v.path, v.helpers), (Path::Policy, true));
    // B and R are no POLICY quorum; P, B and R are not minimal.
    assert_eq!(code_of(judged(&st, set.clone(), &[B, R])), codes::SIGNER_THRESHOLD);
    assert_eq!(code_of(judged(&st, set, &[P, B, R])), codes::SIGNER_THRESHOLD);
    // A rename through the wallet: POLICY, never a helper.
    let rename = Op::HandleClaim(HandleClaim { handle: "abd".into(), expected_current: "abc".into() });
    assert_eq!(judged(&st, rename.clone(), &[P, B]).unwrap().path, Path::Policy);
    assert_eq!(judged(&st, rename.clone(), &[P, R]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 2)));
    assert_eq!(code_of(judged(&st, rename, &[P])), codes::SIGNER_THRESHOLD);
    // A first claim: the phone alone, EVERYDAY; still never a helper.
    let claim = Op::HandleClaim(HandleClaim { handle: "abc".into(), expected_current: String::new() });
    assert!(judged(&st, claim.clone(), &[P]).is_ok());
    assert_eq!(judged(&st, claim, &[P, R]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 2)));
    // Recoveries: B alone recoveryDelayDays (7), R alone twice that (14),
    // B and R together policyDelayMs (2 days).
    let rec = |starters: &[usize], signers: &[[u8; 20]]| judged(&st, recovery(starters), signers);
    assert_eq!(rec(&[1], &[B]).unwrap().path, Path::Recovery(Delay::Normal));
    assert_eq!(rec(&[2], &[R]).unwrap().path, Path::Recovery(Delay::Helpers));
    assert_eq!(rec(&[1, 2], &[B, R]).unwrap().path, Path::Recovery(Delay::Fast));
    assert!(!rec(&[1], &[B]).unwrap().counts, "a safety transaction is never starved");
    let two_days = 172_800_000;
    assert_eq!(pol.delay_ms(Delay::Normal, two_days), 7 * DAY_MS);
    assert_eq!(pol.delay_ms(Delay::Helpers, two_days), 14 * DAY_MS);
    assert_eq!(pol.delay_ms(Delay::Fast, two_days), 2 * DAY_MS);
    // The starters are exactly the signers: a relay that drops R's
    // signature leaves B against starters {B, R}: refused, never a slower
    // recovery.
    assert_eq!(code_of(rec(&[1, 2], &[B])), codes::SIGNER_THRESHOLD);
    // P is never in the RECOVERY rule.
    assert_eq!(code_of(rec(&[0], &[P])), codes::SIGNER_THRESHOLD);
    // Against a pending change, a RECOVERY_START also meets STOP: B does,
    // R alone does not, so a helper cannot keep replacing the owner's
    // waiting change or someone else's recovery.
    let waiting = WalletState { pending: Some(1), ..st };
    assert!(judged(&waiting, recovery(&[1]), &[B]).is_ok());
    assert_eq!(code_of(judged(&waiting, recovery(&[2]), &[R])), codes::SIGNER_THRESHOLD);
    // STOP: B alone, or P and R; never the phone alone.
    assert_eq!(judged(&st, cancel(), &[B]).unwrap().path, Path::Stop);
    assert_eq!(judged(&st, cancel(), &[P, R]).unwrap().path, Path::Stop);
    assert_eq!(code_of(judged(&st, cancel(), &[P])), codes::SIGNER_THRESHOLD);
    assert!(!judged(&st, cancel(), &[B]).unwrap().counts);
}

#[test]
fn the_two_signer_state() {
    let pol = two_signers();
    let st = state(&pol);
    // B alone takes the wallet in 7 days, and the phone alone cannot stop
    // it (B4, stated).
    assert_eq!(judged(&st, recovery(&[1]), &[B]).unwrap().path, Path::Recovery(Delay::Normal));
    assert_eq!(code_of(judged(&st, cancel(), &[P])), codes::SIGNER_THRESHOLD);
    assert_eq!(judged(&st, cancel(), &[P, B]).unwrap().path, Path::Stop);
    // P alone pays up to the limit; P and B any amount.
    assert_eq!(judged(&st, pay(ONE), &[P]).unwrap().path, Path::Everyday);
    assert_eq!(judged(&st, pay(500 * ONE), &[P, B]).unwrap().path, Path::Money);
}

#[test]
fn locks_unlocks_and_revokes() {
    let pol = default_wallet();
    let st = state(&pol);
    // Any one member locks, a helper included; P and B confirm.
    for s in [P, B, R] {
        let v = judged(&st, lock(LOCK), &[s]).unwrap();
        assert_eq!((v.path, v.counts), (Path::Lock { confirmed: false }, false));
    }
    assert_eq!(judged(&st, lock(LOCK), &[P, B]).unwrap().path, Path::Lock { confirmed: true });
    // Two signers who do not meet MONEY.
    assert_eq!(code_of(judged(&st, lock(LOCK), &[P, R])), codes::SIGNER_THRESHOLD);
    // UNLOCK needs MONEY.
    assert_eq!(judged(&st, lock(UNLOCK), &[P, B]).unwrap().path, Path::Unlock);
    assert_eq!(code_of(judged(&st, lock(UNLOCK), &[B])), codes::SIGNER_THRESHOLD);
    // Revokes: any one non-helper member, locked or not.
    let revoke = Op::CapabilityRevoke(CapabilityRevoke { grant_id: [1; 32], expected_version: 1, p2p_seq_cutoff: 0 });
    let locked = WalletState { locked: true, ..st };
    assert_eq!(judged(&locked, revoke.clone(), &[B]).unwrap().path, Path::Revoke);
    assert_eq!(judged(&locked, revoke.clone(), &[P]).unwrap().path, Path::Revoke);
    assert_eq!(judged(&st, revoke.clone(), &[R]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
    assert_eq!(judged(&st, revoke, &[P, B]).unwrap().path, Path::Revoke, "MONEY revokes too");
}

/// The pTDH classes on the default wallet, below rule version 12 and from
/// it (`ptdh_classes`): from 12 PTDH_REVOKE is a revoke, by any one
/// non-helper member, locked or not, or MONEY, as CAPABILITY_REVOKE is, and
/// PTDH_RATE EVERYDAY, the phone's alone while not locked; below 12 both
/// are POLICY. PTDH_GRANT and PTDH_END_SET are POLICY under both.
#[test]
fn the_ptdh_classes_from_rule_version_12() {
    use crate::ops::RatingSet;
    use crate::ptdh_ops::{scope, GrantScope, PtdhEndSet, PtdhGrant, PtdhGrantee, PtdhRate, PtdhRevoke};
    let pol = default_wallet();
    let st = state(&pol);
    let locked = WalletState { locked: true, ..st };
    let (old, new) = (rules(), rules().with_ptdh_classes());
    assert!(!old.ptdh_classes() && new.ptdh_classes());
    let at = |st: &WalletState<'_>, r: &Rules, op: &Op, signers: &[[u8; 20]]| {
        judge(st, &adm(op.clone(), 0, 0), signers, 1_000, r)
    };
    let revoke = Op::PtdhRevoke(PtdhRevoke { grant_ids: vec![[1; 32]] });
    for s in [&st, &locked] {
        assert_eq!(at(s, &new, &revoke, &[B]).unwrap().path, Path::Revoke);
        assert_eq!(at(s, &new, &revoke, &[P]).unwrap().path, Path::Revoke);
        assert_eq!(code_of(at(s, &old, &revoke, &[B])), codes::SIGNER_THRESHOLD, "POLICY before 12");
    }
    assert_eq!(at(&st, &new, &revoke, &[R]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)), "never a helper");
    assert_eq!(at(&st, &new, &revoke, &[P, B]).unwrap().path, Path::Revoke, "MONEY revokes too");
    assert_eq!(at(&st, &old, &revoke, &[P, B]).unwrap().path, Path::Policy);
    let rating = RatingSet {
        matter: 1,
        target_kind: 1,
        target: [0x53; 32],
        category: [0x54; 32],
        category_name: String::new(),
        value: 5,
        prior_version: 0,
    };
    let rate = Op::PtdhRate(PtdhRate { rating, grant_id: [1; 32] });
    assert_eq!(at(&st, &new, &rate, &[P]).unwrap().path, Path::Everyday);
    assert_eq!(code_of(at(&locked, &new, &rate, &[P])), WALLET_LOCKED);
    assert_eq!(at(&locked, &new, &rate, &[P, B]).unwrap().path, Path::Money);
    assert_eq!(code_of(at(&st, &old, &rate, &[P])), codes::SIGNER_THRESHOLD, "POLICY before 12");
    let grant = Op::PtdhGrant(Box::new(PtdhGrant {
        scope: GrantScope { flags: scope::REP, ..GrantScope::default() },
        end_day: 0,
        grantees: vec![PtdhGrantee { kind: 1, id: [0x55; 32] }],
        amounts: vec![10],
    }));
    let end_set = Op::PtdhEndSet(PtdhEndSet { grant_id: [1; 32], end_day: 0 });
    for op in [&grant, &end_set] {
        for r in [&old, &new] {
            assert_eq!(code_of(at(&st, r, op, &[P])), codes::SIGNER_THRESHOLD, "0x{:04X}", op.code());
            assert_eq!(at(&st, r, op, &[P, B]).unwrap().path, Path::Policy, "0x{:04X}", op.code());
        }
    }
}

#[test]
fn the_lock_lapses_cools_down_and_waits_for_a_recovery() {
    let t = 100 * DAY_MS;
    let mut r = LockRecord::default();
    // UNLOCK with nothing locked changes nothing.
    assert_eq!(r.clone().apply(UNLOCK, P, true, t, false), Err(Reject::field(LOCK_REFUSED, 1, 0)));
    r.apply(LOCK, B, false, t, false).unwrap();
    let l = r.lock.unwrap();
    assert_eq!((l.locker, l.confirmed, l.since_ms, l.lapse_at_ms), (B, false, t, t + LOCK_LAPSE_MS));
    assert!(r.live(t + LOCK_LAPSE_MS - 1, false) && !r.live(t + LOCK_LAPSE_MS, false));
    // The same member again: refused. Another moves the lock to itself.
    assert_eq!(r.clone().apply(LOCK, B, false, t + 1, false), Err(Reject::field(LOCK_REFUSED, 1, 0)));
    let mut moved = r.clone();
    moved.apply(LOCK, R, false, t + DAY_MS, false).unwrap();
    assert_eq!(moved.lock.unwrap().locker, R);
    assert_eq!(moved.lock.unwrap().lapse_at_ms, t + DAY_MS + LOCK_LAPSE_MS);
    assert_eq!(moved.lock.unwrap().since_ms, t, "a takeover keeps when the lock began");
    // Draft 3: the lock taken over, its old locker waits 7 days.
    assert_eq!(moved.cooldown, vec![(B, t + DAY_MS + LOCK_COOLDOWN_MS)]);
    // UNLOCK of a one-member lock puts its locker on cooldown too.
    let mut unlocked = r.clone();
    unlocked.apply(UNLOCK, P, true, t + 2, false).unwrap();
    assert_eq!((unlocked.lock, unlocked.cooldown.clone()), (None, vec![(B, t + 2 + LOCK_COOLDOWN_MS)]));
    assert_eq!(unlocked.apply(LOCK, B, false, t + 3, false), Err(Reject::field(LOCK_REFUSED, 1, 0)));
    // Lapsed, B waits 7 more days; R may lock at once.
    let lapse = t + LOCK_LAPSE_MS;
    assert!(r.on_cooldown(&B, lapse, false) && !r.on_cooldown(&B, lapse + LOCK_COOLDOWN_MS, false));
    assert_eq!(r.clone().apply(LOCK, B, false, lapse + 1, false), Err(Reject::field(LOCK_REFUSED, 1, 0)));
    let mut other = r.clone();
    other.apply(LOCK, R, false, lapse + 1, false).unwrap();
    assert_eq!(other.cooldown, vec![(B, lapse + LOCK_COOLDOWN_MS)], "the lapsed lock moved to the cooldown");
    assert!(other.on_cooldown(&B, lapse + 2, false));
    // A later write drops an entry whose time has passed.
    let mut later = other.clone();
    later.tidy(lapse + LOCK_COOLDOWN_MS, false);
    assert!(later.cooldown.is_empty());
    // B's cooldown over, it locks again.
    assert!(r.clone().apply(LOCK, B, false, lapse + LOCK_COOLDOWN_MS, false).is_ok());
    // Held by a recovery others started, the lock does not lapse; when the
    // hold ends after its lapse, the lock ends at once (draft 3: no grace
    // day) and B waits 7 days from then.
    assert!(r.live(lapse + 5 * DAY_MS, true));
    let stop = lapse + 5 * DAY_MS;
    let mut held = r.clone();
    held.hold_ended(stop);
    assert_eq!((held.lock, held.cooldown.clone()), (None, vec![(B, stop + LOCK_COOLDOWN_MS)]));
    // Before its lapse, the hold's end changes nothing.
    let mut early = r.clone();
    early.hold_ended(t + 1);
    assert_eq!(early, r);
    // Confirmed: never lapses; a single member cannot weaken it; UNLOCK
    // ends it, with no cooldown.
    let mut c = LockRecord::default();
    c.apply(LOCK, P, true, t, false).unwrap();
    assert!(c.live(t + 100 * DAY_MS, false));
    assert_eq!(c.clone().apply(LOCK, R, false, t + 1, false), Err(Reject::field(LOCK_REFUSED, 1, 0)));
    assert_eq!(c.clone().apply(LOCK, P, true, t + 1, false), Err(Reject::field(LOCK_REFUSED, 1, 0)));
    c.apply(UNLOCK, P, true, t + 2, false).unwrap();
    assert_eq!(c.lock, None);
    assert!(!c.on_cooldown(&P, t + 3, false));
    // A one-member lock confirmed by MONEY signers later.
    let mut up = LockRecord::default();
    up.apply(LOCK, R, false, t, false).unwrap();
    up.apply(LOCK, P, true, t + 1, false).unwrap();
    let l = up.lock.unwrap();
    assert_eq!((l.locker, l.confirmed, l.since_ms, l.lapse_at_ms), (P, true, t + 1, 0), "(entry 0, 1, t, 0)");
    assert_eq!(up.cooldown, vec![(R, t + 1 + LOCK_COOLDOWN_MS)], "R's lock taken over");
    // P's own one-member lock confirmed by MONEY: P's unconfirmed lock ended,
    // so P waits 7 days like any replaced locker (the spec's `replaced`).
    let mut own = LockRecord::default();
    own.apply(LOCK, P, false, t, false).unwrap();
    own.apply(LOCK, P, true, t + 1, false).unwrap();
    assert_eq!(own.cooldown, vec![(P, t + 1 + LOCK_COOLDOWN_MS)]);
}

#[test]
fn strengthening_matches_members_by_address_and_kind() {
    let old = default_wallet();
    assert!(strengthens(&old, &old));
    // Lowering the limit is at once; raising it waits.
    let lower = WalletPolicy { daily_limit: 50 * ONE, ..old.clone() };
    assert!(strengthens(&old, &lower));
    assert!(!strengthens(&old, &WalletPolicy { daily_limit: 101 * ONE, ..old.clone() }));
    // Any change of recoveryDelayDays waits, a longer one too.
    assert!(!strengthens(&old, &WalletPolicy { recovery_delay_days: 8, ..old.clone() }));
    // The helper made an ordinary member: weaker, though every rule reads
    // the same addresses.
    let mut promoted = old.clone();
    promoted.policy.members[2].kind = MEMBER_WALLET;
    assert!(!strengthens(&old, &promoted));
    // Removing the EVERYDAY rule, or adding one where none was, waits.
    let mut no_everyday = old.clone();
    no_everyday.policy.nodes.retain(|n| n.class != class::EVERYDAY);
    assert!(!strengthens(&old, &no_everyday) && !strengthens(&no_everyday, &old));
    // STOP made stricter (ALL [B, P, R]) applies at once; looser (ANY [B,
    // P]) waits.
    let mut stricter = old.clone();
    stricter.policy.set_rule(class::STOP, vec![m(1), m(0), m(2), all(&[0, 1, 2])]);
    assert!(strengthens(&old, &stricter));
    let mut looser = old.clone();
    looser.policy.set_rule(class::STOP, vec![m(1), m(0), any(&[0, 1])]);
    assert!(!strengthens(&old, &looser));
    // The two-signer state adding R: a new member waits.
    assert!(!strengthens(&two_signers(), &old));
}

#[test]
fn the_starters_rule() {
    let pol = default_wallet();
    assert_eq!(pol.starters_ok(0b010), Some(Delay::Normal));
    assert_eq!(pol.starters_ok(0b100), Some(Delay::Helpers));
    assert_eq!(pol.starters_ok(0b110), Some(Delay::Fast));
    assert_eq!(pol.starters_ok(0b001), None, "P is not in the RECOVERY rule");
    assert_eq!(pol.starters_ok(0b011), None);
    // A third starter that changes nothing is not needed: RECOVERY ANY [B,
    // R, X] with X a second backup.
    let mut wide = WalletPolicy::from_rules(
        vec![member(P, MEMBER_WALLET), member(B, MEMBER_WALLET), member(R, MEMBER_HELPER), member(W, MEMBER_WALLET)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), all(&[0, 1])]),
            (class::RECOVERY, vec![m(1), m(2), m(3), any(&[0, 1, 2])]),
        ],
        0,
        7,
    );
    assert_eq!(wide.check(&rules()), Ok(()));
    assert_eq!(wide.starters_ok(0b1110), None, "B, R and X: X is not needed");
    assert_eq!(wide.starters_ok(0b1010), Some(Delay::Fast), "B and X: two non-helpers");
    // Helpers alone, two of them: each needed only for the rule, so one.
    wide.policy.members[3].kind = MEMBER_HELPER;
    assert_eq!(wide.starters_ok(0b1100), None);
    assert_eq!(wide.starters_ok(0b1000), Some(Delay::Helpers));
}

#[test]
fn new_signers_needed_and_unneeded() {
    let new = default_wallet();
    // A first policy signed by W's own key: P and B have never signed (no
    // Receivable), R has; R is a helper, so all three need an entry.
    let never = |_: &[u8; 20]| false;
    let needed = needs_new_signer(&new, None, &[W], &never);
    let mut want = vec![P, B, R];
    want.sort_unstable();
    assert_eq!(needed, want);
    let proven = |a: &[u8; 20]| *a == R;
    assert_eq!(needs_new_signer(&new, None, &[W], &proven), want, "a helper signs whatever it has");
    let proven_pb = |a: &[u8; 20]| *a != R;
    assert_eq!(needs_new_signer(&new, None, &[W], &proven_pb), vec![R]);
    // Every needed entry present: none missing.
    assert_eq!(missing_new_signer(&new, &want, &want), Ok(()));
    // B's entry missing: 0x2206 naming member 2.
    assert_eq!(missing_new_signer(&new, &want, &[P, R]), Err(Reject::field(codes::MEMBER_UNPROVEN, 2, 2)));
    // An entry for a member already in force: 0x010F naming it, entry 3
    // after role 0 and one co-signer.
    let in_force = needs_new_signer(&new, Some(&default_wallet()), &[P, B], &never);
    assert!(in_force.is_empty());
    assert_eq!(check_new_signers(&in_force, &[R], 2), Err(Reject::signatures(codes::SIGNATURE_LIST, 3)));
    // A recovery adding a new phone Q (never signed) beside B and R.
    let q = [0x44; 20];
    let mut replaced = default_wallet();
    replaced.policy.members[0] = member(q, MEMBER_WALLET);
    assert_eq!(needs_new_signer(&replaced, Some(&default_wallet()), &[B], &never), vec![q]);
}

#[test]
fn the_wallet_rule_function() {
    let pol = default_wallet();
    assert!(pol.rule_met(class::EVERYDAY, &[P], false));
    assert!(!pol.rule_met(class::EVERYDAY, &[P], true), "locked");
    assert!(pol.rule_met(class::EVERYDAY, &[P, B], true), "MONEY meets EVERYDAY, locked or not");
    assert!(pol.rule_met(class::POLICY, &[P, R], false));
    assert!(!pol.rule_met(class::POLICY, &[B, R], false));
    assert!(pol.rule_met(class::STOP, &[B], false));
    assert!(pol.rule_met(class::MONEY, &[P, B, W], false), "a non-member counts for nothing");
    assert!(!pol.rule_met(class::MONEY, &[P, W], false));
    // Without a STOP rule, POLICY stops.
    let mut no_stop = pol.clone();
    no_stop.policy.nodes.retain(|n| n.class != class::STOP);
    assert!(!no_stop.rule_met(class::STOP, &[B], false) && no_stop.rule_met(class::STOP, &[P, B], false));
}

#[test]
fn open_adds_the_wallet_rules() {
    let before = Definition::of(&Rules::multisig_preview([1; 32]));
    let mut d = before.clone();
    open(&mut d);
    for (c, v) in OPS {
        assert!(d.runs(c, v) && !before.runs(c, v), "0x{c:04X} v{v}");
        assert!(d.wallet_only_ops.contains(&c));
    }
    for c in [code::POLICY_SET, code::RECOVERY_START, code::POLICY_CANCEL, WALLET_LOCK] {
        assert!(d.principal_zero_ops.contains(&c), "0x{c:04X}");
    }
    assert!(d.principal_zero_only_ops.contains(&WALLET_LOCK));
    assert_eq!(d.ops.len(), before.ops.len() + 3);
    let mut again = d.clone();
    open(&mut again);
    assert_eq!(again, d, "a second open changes nothing");
    assert!(Rules::wallet_preview([1; 32]).wallet_policies());
    assert!(!Rules::multisig_preview([1; 32]).wallet_policies());
    // Row 9 opens them (integration's composition, 1 Dec); no row before it.
    for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        assert_eq!(crate::versions::definition(v).unwrap().runs(code::POLICY_SET, 2), v >= 9, "rule version {v}");
    }
    // The codes are step 9's but POLICY_ON_MEMBER, the handler's, each
    // under its registry name.
    let named =
        [(WALLET_LOCKED, "WALLET_LOCKED"), (OVER_DAILY_LIMIT, "OVER_DAILY_LIMIT"), (LOCK_REFUSED, "LOCK_REFUSED")];
    for (c, name) in named {
        assert!(codes::is_inadmissible(c), "0x{c:04X}");
        assert_eq!(codes::name(c), name);
    }
    assert_eq!(codes::name(POLICY_ON_MEMBER), "POLICY_ON_MEMBER");
    assert!(!codes::is_inadmissible(POLICY_ON_MEMBER));
}

#[test]
fn the_record_bound_holds() {
    // 2P + 520 bytes with P at MAX_POLICY2_BYTES, the spec's 1,750: 4,020,
    // within 4.1's 4,096.
    assert_eq!(MAX_POLICY2_BYTES, 1_750);
    assert_eq!(2 * MAX_POLICY2_BYTES as u64 + 520, WALLET_POLICY_VALUE_MAX_BYTES);
    const { assert!(WALLET_POLICY_VALUE_MAX_BYTES <= 4_096) };
    assert_eq!(WALLET_POLICY_READ_MAX, 48_240);
}

#[test]
fn solo_stop_once_in_30_days() {
    let r = rules();
    // Step 6: a non-helper member's index, or 255.
    assert_eq!(two_signers().with_solo_stop(0).check(&r), Ok(()));
    assert_eq!(default_wallet().with_solo_stop(2).check(&r), Err(WalletFault::SoloStop), "R is a helper");
    assert_eq!(default_wallet().with_solo_stop(3).check(&r), Err(WalletFault::SoloStop), "no member 3");
    assert_eq!(default_wallet().with_solo_stop(SOLO_STOP_NONE).check(&r), Ok(()));
    // The phone alone stops a pending RECOVERY, not a WEAKENING, while the
    // last solo stop is 30 days old; it is a safety transaction.
    let pol = two_signers().with_solo_stop(0);
    let stop = Op::PolicyCancel(PolicyCancel { kind: crate::ops::CANCEL_RECOVERY, proposal_id: ZERO32 });
    let waiting = WalletState { pending: Some(2), ..state(&pol) };
    let v = judged(&waiting, stop.clone(), &[P]).unwrap();
    assert_eq!((v.path, v.counts), (Path::SoloStop, false));
    assert_eq!(
        code_of(judged(&WalletState { solo_ok: false, ..waiting }, stop.clone(), &[P])),
        codes::SIGNER_THRESHOLD
    );
    assert_eq!(code_of(judged(&WalletState { pending: Some(1), ..waiting }, cancel(), &[P])), codes::SIGNER_THRESHOLD);
    assert_eq!(code_of(judged(&state(&pol), stop.clone(), &[P])), codes::SIGNER_THRESHOLD, "nothing waits");
    // B alone is no soloStop member; P and B meet STOP as before.
    assert_eq!(code_of(judged(&waiting, stop.clone(), &[B])), codes::SIGNER_THRESHOLD);
    assert_eq!(judged(&waiting, stop, &[P, B]).unwrap().path, Path::Stop);
    // Naming a member eases; dropping it is at once; the same member at
    // another index is neutral.
    let none = two_signers();
    assert!(!strengthens(&none, &pol) && strengthens(&pol, &none));
    let mut moved = WalletPolicy::from_rules(
        vec![member(B, MEMBER_WALLET), member(P, MEMBER_WALLET)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), all(&[0, 1])]),
            (class::RECOVERY, vec![m(0)]),
            (class::EVERYDAY, vec![m(1)]),
            (class::STOP, vec![m(0), m(1), all(&[0, 1])]),
        ],
        100 * ONE,
        7,
    );
    moved = moved.with_solo_stop(1);
    assert!(strengthens(&pol, &moved), "P still, at index 1");
    assert!(!strengthens(&pol, &moved.clone().with_solo_stop(0)), "B now");
}

/// The spec's `cancelWaits` vectors (`vectors-passkeys.json`, P61 1.29,
/// the reference): a POLICY_CANCEL on a wallet's STOP path at rule
/// versions 11 (the wallet rules as shipped) and 12 (the strict reading),
/// replayed here, 16 of its 21 rows, keyed on principal and id. For each
/// rule version the row's record is checked as step 9 decides it: admitted,
/// charged, and counted or not, with the handler's outcome left to the
/// handler; or refused with its code and detail, uncharged, with no
/// handler. Each rule version runs on W's state as chain-exec's step 9
/// builds it there: at rule version 11 it reads no principal's record and
/// no control change, so `named_pending`, `control_waits` and
/// `control_senior` are unset; at 12 a row's `pending` is the change
/// waiting in the record of the account the cancel names, moved in when
/// due at `t`, and kind 4's `controlPending` and `senior` are chain-exec's
/// reads (`control_waits`, and `control_senior` read only when the change
/// is pending). For the soloStop row W's own RECOVERY waits. The other five
/// rows are not this function's (`ELSEWHERE`): a shared account's, which
/// rule version 12 decides through chain-exec's `signer::check_shared` and
/// its rows say are as shipped, and the one for an identity with a policy,
/// which p's side refuses, 0x0205, before W's rules are read.
#[test]
fn the_spec_cancel_waits_vectors() {
    use serde_json::Value as J;
    const ELSEWHERE: [(&str, &str); 5] = [
        ("p", "W for p with a policy, kind 2, p's RECOVERY waits: p's policy can't name W"),
        ("S", "W for S, kind 1, S's WEAKENING waits (S's POLICY rule met on S's side)"),
        ("S", "W for S, kind 1, nothing waits"),
        ("S", "W for S, kind 3, no open proposal of S's"),
        ("S", "W for S, kind 3, S's proposal open (once proposals open)"),
    ];
    const KIND_4: [(&str, &str); 3] = [
        ("p", "W for p with no policy, kind 4, p's control change pending, W senior"),
        ("p", "W for p with no policy, kind 4, no pending control change of p's"),
        ("p", "W for p with no policy, kind 4, p's control change pending, W not senior"),
    ];
    let v: J = serde_json::from_str(include_str!("../../vectors/spec/vectors-passkeys.json")).unwrap();
    let pol_of = |name: &str| {
        let bytes = crate::hash::unhex(v["policy"][name]["bytes"].as_str().unwrap()).unwrap();
        let val = registry().decode(&Ty::Struct("Policy2"), &mut crate::schema::Reader::new(&bytes)).unwrap();
        WalletPolicy::from_value(&val).unwrap()
    };
    let (default, two) = (pol_of("default"), pol_of("twoSigners"));
    let who = |n: &str| {
        let i = ["P", "B", "R"].iter().position(|x| *x == n).unwrap_or_else(|| panic!("{n}"));
        word_address(&default.policy.members[i].id).unwrap()
    };
    let rows = v["cancelWaits"].as_array().expect("the cancelWaits group");
    assert_eq!(rows.len(), 21);
    let key = |c: &J| (c["principal"].as_str().unwrap().to_string(), c["id"].as_str().unwrap().to_string());
    let keys: std::collections::BTreeSet<(String, String)> = rows.iter().map(key).collect();
    assert_eq!(keys.len(), rows.len(), "each row keyed once on principal and id");
    let listed = |list: &[(&str, &str)]| list.iter().map(|(p, i)| (p.to_string(), i.to_string())).collect::<Vec<_>>();
    let (elsewhere, kind4) = (listed(&ELSEWHERE), listed(&KIND_4));
    for k in elsewhere.iter().chain(&kind4) {
        assert!(keys.contains(k), "{k:?} is a row of the file");
    }
    let mut replayed = Vec::new();
    for c in rows {
        let (principal, id) = key(c);
        if elsewhere.contains(&(principal.clone(), id.clone())) {
            continue;
        }
        let t = c["t"].as_u64().unwrap();
        let kind = c["kind"].as_u64().unwrap() as u8;
        let solo = c["policy"] == "twoSigners";
        let waiting = match &c["pending"] {
            J::Null => None,
            x if x["appliesAtMs"].as_u64().unwrap() <= t => None,
            x => Some(if x["kind"] == "WEAKENING" { 1 } else { 2 }),
        };
        let own = principal == "zero";
        let control = c["controlPending"].as_bool().unwrap();
        let st11 = WalletState {
            policy: if solo { &two } else { &default },
            pending: if own {
                waiting
            } else if solo {
                Some(2)
            } else {
                None
            },
            locked: false,
            bucket_left: default.daily_limit,
            spendable: 1_000 * ONE,
            solo_ok: true,
            escrow: EscrowRead::NotRead,
            named_pending: None,
            control_waits: false,
            control_senior: false,
        };
        let st12 = WalletState {
            named_pending: if own { None } else { waiting },
            control_waits: control,
            control_senior: control && c["senior"].as_bool().unwrap(),
            ..st11
        };
        let proposal_id = if matches!(kind, 3 | 4) { [0x4d; 32] } else { ZERO32 };
        let mut a = adm(Op::PolicyCancel(PolicyCancel { kind, proposal_id }), 0, 0);
        a.tx.header.principal = if own { ZERO32 } else { [0x51; 32] };
        let names = c["signers"].as_array().unwrap();
        let signers: Vec<[u8; 20]> = names.iter().map(|x| who(x.as_str().unwrap())).collect();
        let strict = crate::wallet_record::opened(rules());
        for (rv, st, r) in [("ruleVersion11", &st11, rules()), ("ruleVersion12", &st12, strict)] {
            let want = &c[rv];
            let at = format!("{principal}, {id}, {rv}");
            let flag = |f: &str| want[f].as_bool().unwrap_or_else(|| panic!("{at}: {f}"));
            match judge(st, &a, &signers, t, &r) {
                Ok(verdict) => {
                    assert_eq!(want["expect"], "admitted", "{at}");
                    assert!(flag("charged"), "{at}: charged");
                    assert_eq!(flag("counted"), verdict.counts, "{at}: counted");
                    assert_eq!(want["handler"].is_null(), want["detail"].is_null(), "{at}: the handler's outcome");
                }
                Err(e) => {
                    assert_eq!(want["expect"], format!("0x{:04X}", e.code).as_str(), "{at}");
                    assert_eq!(want["detail"], format!("0x{:08X}", e.detail).as_str(), "{at}: detail");
                    assert!(want["handler"].is_null(), "{at}: no handler");
                    assert!(!flag("charged") && !flag("counted"), "{at}: free");
                }
            }
        }
        replayed.push((principal, id));
    }
    assert_eq!(replayed.len(), 16, "16 of the 21 rows");
    assert_eq!(replayed.iter().filter(|k| kind4.contains(*k)).count(), 3, "kind 4's three among them");
}

/// The spec's step-9 vectors (`vectors-passkeys.json`: `signers` over the
/// default wallet, `soloStop` over the two-signer one), judged here.
#[test]
fn the_spec_signer_and_solo_stop_vectors() {
    use serde_json::Value as J;
    let v: J = serde_json::from_str(include_str!("../../vectors/spec/vectors-passkeys.json")).unwrap();
    let pol_of = |name: &str| {
        let bytes = crate::hash::unhex(v["policy"][name]["bytes"].as_str().unwrap()).unwrap();
        let val = registry().decode(&Ty::Struct("Policy2"), &mut crate::schema::Reader::new(&bytes)).unwrap();
        WalletPolicy::from_value(&val).unwrap()
    };
    let (default, two) = (pol_of("default"), pol_of("twoSigners"));
    let who = |n: &str| {
        let i = ["P", "B", "R"].iter().position(|x| *x == n).unwrap_or_else(|| panic!("{n}"));
        word_address(&default.policy.members[i].id).unwrap()
    };
    let n128 = |j: &J| j.as_str().map_or_else(|| u128::from(j.as_u64().unwrap()), |s| s.parse().unwrap());
    let signers_of = |c: &J| -> Vec<[u8; 20]> {
        c["signers"].as_array().unwrap().iter().map(|x| who(x.as_str().unwrap())).collect()
    };
    for c in v["signers"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let op = match c["operation"].as_str().unwrap() {
            "transfer" => pay(c.get("amount").map_or(0, n128)),
            "profile" => profile(),
            "revoke" => {
                Op::CapabilityRevoke(CapabilityRevoke { grant_id: [5; 32], expected_version: 0, p2p_seq_cutoff: 0 })
            }
            "policy" => Op::PolicySet2(default.clone()),
            // The identity changes: a rename, POLICY ("identity" in the
            // copy from draft B, "rename" from draft C on), and a first
            // handle claim, EVERYDAY (P61 1.29 from draft C).
            "identity" | "rename" => {
                Op::HandleClaim(HandleClaim { handle: "civ".into(), expected_current: "old".into() })
            }
            "firstHandle" => Op::HandleClaim(HandleClaim { handle: "civ".into(), expected_current: String::new() }),
            "recovery" => Op::RecoveryStart2(RecoveryStart2 {
                policy: default.clone(),
                starters: c["starters"].as_u64().unwrap() as u16,
            }),
            "cancel" => Op::PolicyCancel(PolicyCancel { kind: crate::ops::CANCEL_RECOVERY, proposal_id: ZERO32 }),
            "lock" => lock(LOCK),
            "unlock" => lock(UNLOCK),
            "claim" => Op::PendingClaim(crate::ops::PendingClaim { pending_ids: vec![[3; 32]] }),
            o => panic!("{id}: {o}"),
        };
        let cancel = c["operation"] == "cancel";
        let pending = c.get("pending").and_then(J::as_u64).map(|k| k as u8).or(cancel.then_some(2));
        // W's balance, the charge the payment's reserve counts (maxFee or
        // worst()) and everydayReserve, where the vector gives them.
        let held = c.get("balance").map(|b| {
            let charge = c.get("fee").map_or(0, n128).max(c.get("worst").map_or(0, n128));
            (n128(b), charge, n128(&c["reserve"]))
        });
        let st = WalletState {
            policy: &default,
            pending,
            locked: c.get("locked").and_then(J::as_bool).unwrap_or(false),
            bucket_left: default.daily_limit,
            spendable: held.map_or(1_000 * ONE, |(b, f, r)| b.saturating_sub(f).saturating_sub(r)),
            solo_ok: true,
            escrow: EscrowRead::NotRead,
            named_pending: None,
            control_waits: false,
            control_senior: false,
        };
        let lane = c.get("lane").and_then(J::as_u64).unwrap_or(0) as u32;
        let mut got = judge(&st, &adm(op, lane, 0), &signers_of(c), 1_000, &rules());
        // A charge the allowance counts must leave everydayReserve after
        // worst() (chain-exec's fee step, 0x0217 naming header field 13).
        if let (Ok(verdict), Some((b, _, r)), Some(worst)) = (&got, held, c.get("worst").map(n128)) {
            if verdict.counts && verdict.everyday_spend.is_none() && b.saturating_sub(worst) < r {
                got = Err(Reject::header(OVER_DAILY_LIMIT, 13));
            }
        }
        match c["expect"].as_str().unwrap() {
            "admitted" => {
                let verdict = got.unwrap_or_else(|r| panic!("{id}: {r:?}"));
                if let Some(d) = c.get("delayMs") {
                    let Path::Recovery(kind) = verdict.path else { panic!("{id}: {:?}", verdict.path) };
                    assert_eq!(default.delay_ms(kind, 172_800_000), d.as_u64().unwrap(), "{id}: the delay");
                }
            }
            code => assert_eq!(got.map(|_| ()).map_err(|r| format!("0x{:04X}", r.code)), Err(code.to_string()), "{id}"),
        }
    }
    // The solo stop, in order: lastSoloStopMs as each leaves it.
    let mut last = 0u64;
    for c in v["soloStop"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let t = c["t"].as_u64().unwrap();
        let pol = if id.contains("three-signer default") { &default } else { &two };
        let recovery = c["pending"] == "RECOVERY";
        let kind = if recovery { crate::ops::CANCEL_RECOVERY } else { crate::ops::CANCEL_WEAKENING };
        let st = WalletState {
            policy: pol,
            pending: Some(if recovery { 2 } else { 1 }),
            locked: false,
            bucket_left: pol.daily_limit,
            spendable: 1_000 * ONE,
            solo_ok: last == 0 || t.saturating_sub(last) >= SOLO_STOP_EVERY_MS,
            escrow: EscrowRead::NotRead,
            named_pending: None,
            control_waits: false,
            control_senior: false,
        };
        let lane = if id.contains("on lane 8") { 8 } else { 0 };
        let op = Op::PolicyCancel(PolicyCancel { kind, proposal_id: ZERO32 });
        let got = judge(&st, &adm(op, lane, 0), &signers_of(c), t, &rules());
        match c["expect"].as_str().unwrap() {
            "admitted" => {
                if got.unwrap_or_else(|r| panic!("{id}: {r:?}")).path == Path::SoloStop {
                    last = t;
                }
            }
            code => assert_eq!(got.map(|_| ()).map_err(|r| format!("0x{:04X}", r.code)), Err(code.to_string()), "{id}"),
        }
        assert_eq!(last, c["lastSoloStopMs"].as_u64().unwrap(), "{id}: lastSoloStopMs");
    }
    // Step 9's signer order (`signerOrder`, from draft D) over the default
    // wallet: each entry is checked for membership, then a helper is checked
    // for an operation a helper may sign, in list order. The first entry to
    // fail is named 0x0205 (signature item i + 1).
    let order = v["signerOrder"].as_array().expect("the signerOrder group");
    assert_eq!(order.len(), 6);
    for c in order {
        let id = c["id"].as_str().unwrap();
        let addr = |x: &J| -> [u8; 20] { crate::hash::unhex(x.as_str().unwrap()).unwrap().try_into().unwrap() };
        let entries: Vec<[u8; 20]> = c["entries"].as_array().unwrap().iter().map(addr).collect();
        let op = match c["opType"].as_str().unwrap() {
            "0x0901" => pay(1),
            "0x0105" => Op::PolicySet2(default.clone()),
            o => panic!("{id}: opType {o}"),
        };
        let st = WalletState {
            policy: &default,
            pending: None,
            locked: false,
            bucket_left: default.daily_limit,
            spendable: 1_000 * ONE,
            solo_ok: true,
            escrow: EscrowRead::NotRead,
            named_pending: None,
            control_waits: false,
            control_senior: false,
        };
        let got = judge(&st, &adm(op, 0, 0), &entries, 1_000, &rules());
        match c["expect"].as_str().unwrap() {
            "admitted" => {
                got.unwrap_or_else(|r| panic!("{id}: {r:?}"));
            }
            code => {
                let r = got.err().unwrap_or_else(|| panic!("{id}: admitted"));
                assert_eq!(format!("0x{:04X}", r.code), code, "{id}");
                assert_eq!(format!("0x{:08x}", r.detail), c["detail"].as_str().unwrap(), "{id}: detail");
            }
        }
    }
}

#[test]
fn a_starter_that_only_shortens_a_helpers_wait_is_not_needed() {
    // The reference implementation's `recovery_starters`: a
    // starter is needed when without it the rule is not met, or when the
    // set earns the fast path and would not without it. RECOVERY = ANY [R
    // (a helper), ALL [B, X]]: R alone meets it and waits 14 days; with B
    // the set would wait 7, which is no reason to need B: 0x0212.
    const X: [u8; 20] = [0x44; 20];
    let pol = WalletPolicy::from_rules(
        vec![member(P, MEMBER_WALLET), member(B, MEMBER_WALLET), member(R, MEMBER_HELPER), member(X, MEMBER_WALLET)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), all(&[0, 1])]),
            (class::RECOVERY, vec![m(2), m(1), m(3), all(&[1, 2]), any(&[0, 3])]),
        ],
        0,
        7,
    );
    let (b, r, x) = (1u16 << 1, 1u16 << 2, 1u16 << 3);
    assert_eq!(pol.starters_ok(b | r), None, "B with R: B not needed");
    assert_eq!(pol.starters_ok(r), Some(Delay::Helpers), "R alone: twice recoveryDelayDays");
    assert_eq!(pol.starters_ok(b | x), Some(Delay::Normal), "B and X: recoveryDelayDays");
    assert_eq!(pol.starters_ok(b | r | x), Some(Delay::Fast), "each of the three keeps the fast path");
    let st = state(&pol);
    let start = Op::RecoveryStart2(RecoveryStart2 { policy: pol.clone(), starters: b | r });
    assert_eq!(judged(&st, start, &[B, R]).unwrap_err(), Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    // A helper and a non-helper that both are needed: ANY [ALL [B, R]].
    let both = WalletPolicy::from_rules(
        vec![member(P, MEMBER_WALLET), member(B, MEMBER_WALLET), member(R, MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), all(&[0, 1])]),
            (class::RECOVERY, vec![m(1), m(2), all(&[0, 1])]),
        ],
        0,
        7,
    );
    assert_eq!(both.starters_ok(b | r), Some(Delay::Normal), "B and R together, each needed: 7 days");
}

#[test]
fn new_signer_entries_only_at_op_version_2() {
    // NEW_SIGNER entries ride on POLICY_SET and
    // RECOVERY_START at opVersion 2 alone; at opVersion 1 (an identity's or
    // a shared account's policy) 1.9's proven-before rule stands.
    let r = rules();
    let h = TxHeader { key_type: 1, ..TxHeader::default() };
    for op in [code::POLICY_SET, code::RECOVERY_START] {
        assert!(takes_new_signers(op, OP_VERSION_2, &h, &r));
        assert!(!takes_new_signers(op, 1, &h, &r), "0x{op:04X} at opVersion 1");
    }
    assert!(!takes_new_signers(code::BALANCE_TRANSFER, OP_VERSION_2, &h, &r));
    assert!(body_members(&Op::PolicySet(default_wallet().policy)).is_empty());
    assert_eq!(body_members(&Op::PolicySet2(default_wallet())), vec![P, B, R]);
}

#[test]
fn everyday_reserve_is_the_wallet_rules_key() {
    // everydayReserve, key 0x0690 (uint128), set by the
    // wallet rules' entry at 1 of the currency; row 9 of the first chain's
    // table registers it, no row before it, nor rule set L.
    use crate::params::{self, KEYS_WALLET_RULES};
    assert_eq!(KEYS_WALLET_RULES, [0x0690]);
    assert_eq!(params::key_name_type(0x0690).map(|(n, _)| n), Some("everydayReserve".to_string()));
    assert_eq!(entry_params(), vec![(0x0690, EVERYDAY_RESERVE.to_be_bytes().to_vec())]);
    assert_eq!(Rules::v1([1; 32]).everyday_reserve, EVERYDAY_RESERVE);
    assert_eq!(Rules::with_later_ops([1; 32]).everyday_reserve, EVERYDAY_RESERVE);
    for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        assert_eq!(params::is_registered(v, 0x0690), v >= 9, "rule version {v}");
    }
    assert!(!params::registered_keys_l(1).contains(&0x0690));
    assert!((0..=u16::MAX).filter(|k| params::is_wallet_rules_key(*k)).eq(KEYS_WALLET_RULES));
    // A row that registers it takes its value from the entry.
    let mut r = Rules::v1([1; 32]);
    r.everyday_reserve = 0;
    assert_eq!(r.param(0x0690), Some(vec![0; 16]));
    assert_eq!(EVERYDAY_GRANT_FEE_MAX, 10 * EVERYDAY_RESERVE, "rule version 9's own value, no key");
}

#[test]
fn everyday_reserve_is_bounded() {
    // The safety audit: a valid rule set's everydayReserve is from 1 base
    // unit to 100 of the currency (`Rules::faults`, gated on the rule set
    // registering 0x0690, as every bounded key's rule is).
    assert!(!everyday_reserve_valid(0));
    assert!(everyday_reserve_valid(1));
    assert!(everyday_reserve_valid(EVERYDAY_RESERVE));
    assert!(everyday_reserve_valid(100 * EVERYDAY_RESERVE));
    assert!(!everyday_reserve_valid(100 * EVERYDAY_RESERVE + 1));
    assert_eq!(EVERYDAY_RESERVE_MAX, 100_000_000_000_000_000_000);
    // The rule set's rule (check_rule_set's last, the spec):
    // where the rule set holds 0x0690, its reason outside the bound.
    let at = |v: u128, holds: bool| Rules { everyday_reserve: v, ..rules() }.everyday_reserve_rule(holds);
    for (v, ok) in [(0, false), (1, true), (EVERYDAY_RESERVE, true), (100 * EVERYDAY_RESERVE, true)] {
        assert_eq!(at(v, true), (!ok).then_some("everydayReserve from 1 to 100e18"), "{v}");
    }
    assert_eq!(at(100 * EVERYDAY_RESERVE + 1, true), Some("everydayReserve from 1 to 100e18"));
    // A rule set that does not hold the key ignores it, as every rule set
    // on this table does until the row that opens the wallet rules.
    for v in [0, 100 * EVERYDAY_RESERVE + 1] {
        assert_eq!(at(v, false), None);
        let r = Rules { everyday_reserve: v, ..rules() };
        assert!(!r.faults_test_only().iter().any(|f| f.starts_with("everydayReserve")), "{v}");
    }
}

// ------------------------------------------- the class table, fail-closed

/// Rule version 9's class function as 0.31.0 ships it, before the table
/// failed closed: every operation it does not name is POLICY. The oracle
/// the table is held to for every row 0.31.0 ships. Its lists and bounds
/// are copies of 0.31.0's (`SHIPPED_EVERYDAY_OPS`,
/// `shipped_within_default_bounds`, the use cases' and LOCK's numbers),
/// so an edit of `EVERYDAY_OPS`, `within_default_bounds` or a constant
/// can't move the oracle with the table.
fn shipped_wallet_op(op: &Op, t_ms: u64, currency: &B32) -> WalletOp {
    match op {
        // 0.31.0's Payment named the amount at body field 2.
        Op::BalanceTransfer(o) if o.asset_id == *currency => WalletOp::Payment { amount: o.amount, field: 2 },
        Op::BalanceTransfer(_) | Op::AwardDeliverySet(_) | Op::AwardClaim(_) | Op::PayoutSet(_) => WalletOp::Money,
        // LOCK is action 1.
        Op::WalletLock(l) if l.action == 1 => WalletOp::Lock,
        Op::WalletLock(_) => WalletOp::Unlock,
        Op::CapabilityRevoke(_) | Op::DelegationRevoke(_) => WalletOp::Revoke,
        Op::CapabilityGrant(g) if shipped_within_default_bounds(g, t_ms, currency) => WalletOp::Everyday,
        // Use cases 1 (all), 2 (minting) and 997 (the primary address).
        Op::DelegationSet(d) if matches!(d.use_case, 1 | 2 | 997) => WalletOp::Money,
        Op::RecoveryStart(_) | Op::RecoveryStart2(_) => WalletOp::Recovery,
        Op::PolicyCancel(_) => WalletOp::Stop,
        Op::HandleClaim(h) if h.expected_current.is_empty() => WalletOp::Everyday,
        o if SHIPPED_EVERYDAY_OPS.contains(&o.code()) => WalletOp::Everyday,
        _ => WalletOp::Policy,
    }
}

/// 0.31.0's `EVERYDAY_OPS`, copied.
const SHIPPED_EVERYDAY_OPS: [u16; 23] = [
    code::PROFILE_REPLACE,
    code::RATING_SET,
    code::PENDING_CLAIM,
    code::GROUP_CREATE,
    code::GROUP_REPLACE,
    code::ROLE_GRANT,
    code::ROLE_REVOKE,
    code::WAVE_CREATE,
    code::WAVE_POLICY_REPLACE,
    code::WAVE_CLOSE,
    code::MODERATION_DECIDE,
    code::WAVE_PAUSE_SET,
    code::WAVE_PAUSE_REMOVE,
    code::DECISION_OPEN,
    code::SUBMISSION_CREATE,
    code::SUBMISSION_WITHDRAW,
    code::VOTE_SET,
    code::POLL_CREATE,
    code::POLL_BALLOT_SET,
    code::SETTLEMENT_REQUEST,
    code::VOTE_RELEASE,
    code::DECISION_CREATE,
    code::DECISION_ARCHIVE,
];

/// The codes `EVERYDAY_OPS` holds past 0.31.0's: rule version 12's
/// MODEL_REGISTER and MODEL_WITHDRAW, rule version 17's SUBMISSION_EDIT,
/// curation's five (P61 "Curation") and private groups' KEY_EPOCH_COMMIT
/// (its joiner form) and KEY_EPOCH_REPAIR.
const ADDED_EVERYDAY_OPS: &[u16] = &[
    code::MODEL_REGISTER,
    code::MODEL_WITHDRAW,
    code::SUBMISSION_EDIT,
    code::CURATION_CREATE,
    code::CURATION_REPLACE,
    code::CURATION_CLOSE,
    code::CURATION_ENTRY_SET,
    code::CURATION_POST_SET,
    code::KEY_EPOCH_COMMIT,
    code::KEY_EPOCH_REPAIR,
];

/// `EVERYDAY_OPS` holds 33 codes, each once: 0.31.0's 23 in their order
/// (`SHIPPED_EVERYDAY_OPS`), then the ten `ADDED_EVERYDAY_OPS` names. A
/// code added to the list or dropped from it fails here.
#[test]
fn the_everyday_list_is_the_shipped_23_and_10_more() {
    let want: Vec<u16> = SHIPPED_EVERYDAY_OPS.iter().chain(ADDED_EVERYDAY_OPS).copied().collect();
    assert_eq!(EVERYDAY_OPS.to_vec(), want);
    assert_eq!(EVERYDAY_OPS.len(), 33);
    for (i, c) in EVERYDAY_OPS.iter().enumerate() {
        assert!(!EVERYDAY_OPS[..i].contains(c), "0x{c:04X} twice");
    }
}

/// 0.31.0's `within_default_bounds`, with its `EVERYDAY_GRANT_OPS`, the
/// FEE budget kind (4), `EVERYDAY_GRANT_FEE_MAX` (10 of the currency) and
/// `EVERYDAY_GRANT_MS` (90 days) copied.
fn shipped_within_default_bounds(g: &CapabilityGrant, t_ms: u64, currency: &B32) -> bool {
    const GRANT_OPS: [u16; 4] = [code::PROFILE_REPLACE, code::RATING_SET, code::VOTE_SET, code::POLL_BALLOT_SET];
    let start = if g.not_before == 0 { t_ms } else { g.not_before };
    g.ops.iter().all(|o| GRANT_OPS.contains(o))
        && g.budgets.iter().all(|b| b.kind == 4 && b.asset_id == *currency && b.limit <= 10 * ONE)
        && g.expires_at <= start.saturating_add(90 * 86_400_000)
}

// The registered Champion forms have required nonzero and bounded fields.
// These are structurally typed examples, never valid signatures or a grant.
fn champion_form(code: u16, ver: u16) -> Op {
    use crate::devnet::Body;
    use crate::schema::{self, Reader};
    use Value::{Bool, Bytes, List, Struct, Uint as U};

    let id = |n| Value::b32(&[n; 32]);
    let terms = Struct(vec![id(6), U(100), U(500), U(145), U(0), U(1500)]);
    let row = Struct(vec![
        id(1),
        U(3),
        U(4),
        U(0),
        U(1),
        id(2),
        U(7),
        id(3),
        id(4),
        id(0),
        U(350),
        U(0),
        U(0),
        U(0),
        Bytes(vec![11; 64]),
        Bytes(vec![0; 64]),
    ]);
    let (reg, value, class) = match (code, ver) {
        (0x1103, 3) => (
            schema::personal_act_registry(),
            Struct(vec![id(1), List(vec![row]), Bytes(vec![1]), Bytes(vec![1; 96]), Bytes(vec![1; 170]), terms]),
            WalletOp::Money,
        ),
        (0x1103, 4) => (
            schema::voted_act_registry(),
            Struct(vec![
                U(1),
                id(1),
                id(2),
                id(3),
                id(4),
                id(0),
                id(0),
                id(0),
                id(7),
                id(8),
                U(41),
                U(50),
                U(360),
                U(100),
                U(200),
                U(350),
                U(95),
                U(320),
                U(3),
                U(500),
                U(1),
                U(2),
                id(9),
                id(10),
                U(17),
                U(3),
                List(vec![row]),
                terms,
                Bytes(vec![1; 16]),
                Bytes(vec![2; 96]),
                id(12),
                U(6),
                Bool(false),
                Bool(true),
                U(4097),
            ]),
            WalletOp::Money,
        ),
        (0x1112, 3) => (
            schema::rotation_registry(),
            Struct(vec![id(1), U(0), U(1), U(7), id(3), id(4), id(5), Bytes(vec![3; 1008])]),
            WalletOp::Policy,
        ),
        _ => unreachable!(),
    };

    let primary = reg.primary_type(code, ver).expect("versioned Champion form");
    let ty = &reg.fields(primary).unwrap()[1].1;
    let bytes = reg.encode_vec(ty, &value).expect("typed Champion example");
    let mut reader = Reader::new(&bytes);
    assert_eq!(reg.decode(ty, &mut reader), Ok(value.clone()));
    assert_eq!(reader.remaining(), 0);
    let body = match (code, ver) {
        (0x1103, 3) => Body::personal_act_v3(&value),
        (0x1103, 4) => Body::voted_act_v4(&value),
        (0x1112, 3) => Body::rotation_v3(&value),
        _ => unreachable!(),
    }
    .expect("nonempty Champion form");
    assert_eq!(body.row().primary, primary);
    assert_eq!(body.wallet_class(), Some(class));
    let op = Op::Devnet(body);
    assert_eq!((op.code(), op.version()), (code, ver));
    op
}

/// (opType, opVersion) with every field of its body zero, as the schema
/// registry decodes it: its primary type's `<Name>Body` struct, as step 1
/// decodes a body; a variant body's first case (`zero_ops`).
fn zero_op(code: u16, ver: u16) -> Op {
    zero_ops(code, ver).swap_remove(0)
}

/// Every zero body of (opType, opVersion): its primary type's
/// `<Name>Body` struct with every field zero, or, for a variant body
/// (`Registry::variant_cases`, SERVING_GRANT's), one per case: the case,
/// then that case's struct zero, the two fields step 1 decodes. Proposal
/// actions' two variant forms (rule version 15, N3.9), PROPOSAL_CREATE at
/// opVersion 2 and PROPOSAL_APPROVE at 3, give one body per listed pair:
/// its type's body zero but the pair, fields 3 and 4, which picks the
/// type the action decodes as.
fn zero_ops(code: u16, ver: u16) -> Vec<Op> {
    use crate::proposal_actions as pa;
    let pair = (code, ver);
    if crate::beyond::VERSIONS.contains(&pair) || crate::actions::HIGH_FILLS.contains(&pair) {
        let work = crate::beyond::VERSIONS.contains(&pair);
        let registry = if work { crate::schema::extended_work_registry() } else { crate::schema::high_fill_registry() };
        let primary = registry.primary_type(code, ver).expect("versioned form");
        let value = registry.zero(&registry.fields(primary).unwrap()[1].1);
        let op = if work {
            Op::Devnet(crate::devnet::Body::work_revision(code, ver, &value).unwrap())
        } else {
            Op::high_fill(code, ver, &value).unwrap()
        };
        assert_eq!((op.code(), op.version()), pair);
        return vec![op];
    }
    if crate::binding_release::FORMS.contains(&(code, ver)) {
        let reg = crate::schema::binding_registry();
        let primary = reg.primary_type(code, ver).expect("release form");
        let value = reg.zero(&reg.fields(primary).unwrap()[1].1);
        let body = crate::devnet::Body::binding(code, ver, &value).expect("release body");
        let op = Op::Devnet(body);
        assert_eq!((op.code(), op.version()), (code, ver));
        return vec![op];
    }
    if (code, ver) == (code::MIXED_REQUEST, 1) {
        // An empty list is never a request, so exercise each scalar class.
        let entries = [code::RATING_SET, code::VOTE_SET, code::POLL_BALLOT_SET]
            .into_iter()
            .map(|child| zero_op(child, 1))
            .collect();
        return vec![Op::MixedRequest(crate::mixed::MixedRequest { entries })];
    }
    if (code, ver) == (0x1114, 1) {
        // A zero action has no meaning. Leave has no evidence or spending.
        let reg = crate::schema::devnet_registry();
        assert_eq!(reg.primary_type(code, ver), Some("ChampionFinding"));
        let body = Value::Struct(vec![
            Value::b32(&[1; 32]),
            Value::Uint(2),
            Value::Uint(0),
            Value::b32(&[0; 32]),
            Value::b32(&[0; 32]),
            Value::Uint(0),
            Value::Uint(0),
            Value::Uint(0),
            Value::Uint(0),
            Value::Bytes(vec![]),
        ]);
        crate::champion_governance::finding::parse(&body).expect("leave finding pool");
        let op = Op::Devnet(crate::devnet::Body::decode(code, &body).expect("finding body"));
        assert_eq!((op.code(), op.version()), (code, ver));
        return vec![op];
    }
    if matches!((code, ver), (0x1103, 3 | 4) | (0x1112, 3)) {
        return vec![champion_form(code, ver)];
    }
    if (code, ver) == (crate::champion_lifecycle::MANDATE, 2) {
        let reg = crate::schema::shared_issuer_registry();
        assert_eq!(reg.primary_type(code, ver), Some("MandateSet2"));
        // A zero-length action has no verb. Cover both actual MONEY forms.
        return [(1, 334), (2, 174)]
            .into_iter()
            .map(|(verb, len)| {
                let mut raw = vec![0; len];
                raw[..2].copy_from_slice(&[1, verb]);
                let value = Value::Struct(vec![Value::Bytes(raw)]);
                let body = crate::devnet::Body::shared_mandate_v2(&value).expect("direct shared mandate");
                assert_eq!(body.wallet_class(), Some(WalletOp::Money));
                let op = Op::Devnet(body);
                assert_eq!((op.code(), op.version()), (code, ver));
                op
            })
            .collect();
    }
    if (code, ver) == (crate::champion_governance::VOTE, 2) {
        let reg = crate::schema::joint_registry();
        let primary = reg.primary_type(code, ver).expect("joint count advance");
        assert_eq!(primary, "ChampionVote2");
        let value = reg.zero(&reg.fields(primary).unwrap()[1].1);
        let body = crate::devnet::Body::vote_advance(&value).expect("checkpoint body");
        assert_eq!(body.wallet_class(), Some(WalletOp::Policy));
        let op = Op::Devnet(body);
        assert_eq!((op.code(), op.version()), (code, ver));
        return vec![op];
    }
    // The original constitution and its text-only second form use
    // different registries. Keep v1 on the ordinary devnet path below.
    if (code, ver) == (crate::champion_lifecycle::CONSTITUTION, 2) {
        let reg = crate::schema::joint_registry();
        let primary = reg.primary_type(code, ver).expect("joint constitution form");
        assert_eq!(primary, "ConstitutionAmend2");
        let value = reg.zero(&reg.fields(primary).unwrap()[1].1);
        let body = crate::devnet::Body::decode(code, &value).expect("constitution text body");
        assert_eq!(body.wallet_class(), Some(WalletOp::Policy));
        let op = Op::Devnet(body);
        assert_eq!((op.code(), op.version()), (code, ver));
        return vec![op];
    }
    // A zero-length list by itself cannot distinguish v1 from v2.
    if (code, ver) == (code::PROPOSAL_APPROVE, 2) {
        return vec![Op::ProposalApprove2(crate::network::ProposalApprove2 { proposal_id: [0; 32], entries: vec![] })];
    }
    // Second forms have distinct schemas. A zero body can have the same
    // shape as a first form, so select the typed decoder by version too.
    let pool = ver == 2 && matches!(code, 0x1405 | 0x1440 | 0x1441);
    if pool || (ver == 2 && matches!(code, 0x0b08 | code::CLASS_ADD)) {
        let registry = crate::schema::joint_delivery_registry();
        let primary = registry.primary_type(code, ver).expect("second form");
        let body = format!("{primary}Body");
        let name = registry.struct_names().find(|n| *n == body).expect("body schema");
        let value = registry.zero(&Ty::Struct(name));
        let decoded =
            if pool { crate::devnet::Body::pool_v2(code, &value) } else { crate::devnet::Body::decode(code, &value) };
        let op = Op::Devnet(decoded.expect("typed body"));
        assert_eq!((op.code(), op.version()), (code, ver));
        return vec![op];
    }
    use crate::schema::devnet_registry as registry;
    let zero_of = |p: &str| {
        let body = format!("{p}Body");
        let name = registry().struct_names().find(|n| *n == body).unwrap_or_else(|| panic!("0x{code:04X}: no {body}"));
        registry().zero(&Ty::Struct(name))
    };
    let values: Vec<Value> = match registry().variant_cases(code, ver) {
        Some(cases) => cases.iter().map(|&(c, p)| Value::Struct(vec![Value::Uint(c.into()), zero_of(p)])).collect(),
        None if pa::is_variant_form(code, ver) => pa::PAIRS
            .iter()
            .map(|&(pair, _)| {
                let p = pa::variant_primary(code, ver, pair)
                    .unwrap_or_else(|| panic!("0x{code:04X} v{ver}: no type for {pair:?}"));
                let Value::Struct(mut f) = zero_of(p) else { panic!("0x{code:04X} v{ver}: {p}Body is no struct") };
                (f[2], f[3]) = (Value::Uint(pair.0.into()), Value::Uint(pair.1.into()));
                Value::Struct(f)
            })
            .collect(),
        None => {
            let p = registry().primary_type(code, ver).unwrap_or_else(|| panic!("0x{code:04X} v{ver}: no schema"));
            vec![zero_of(p)]
        }
    };
    values
        .iter()
        .map(|v| Op::from_value(code, v).unwrap_or_else(|| panic!("0x{code:04X} v{ver}: no typed body")))
        .collect()
}

/// An operation's zero body, and the bodies its class reads: a transfer of
/// the currency, both lock actions, a grant beyond the default bounds, each
/// delegation use case the table names and one it does not, a rename, an
/// escrow created in the currency, a market listing on each side in the
/// currency and past the bound of an amount, a market fill with a fee,
/// at the largest limit, delivering a unit or naming a signed order, and
/// a batch of the currency, within u128 and past it.
fn bodies(code: u16, ver: u16, cur: &B32) -> Vec<Op> {
    let mut out = zero_ops(code, ver);
    let op = out[0].clone();
    match op {
        Op::BalanceTransfer(o) => out.push(Op::BalanceTransfer(BalanceTransfer { asset_id: *cur, amount: 5, ..o })),
        Op::WalletLock(_) => out.extend([LOCK, UNLOCK].map(|action| Op::WalletLock(WalletLock { action }))),
        Op::CapabilityGrant(g) => out.push(Op::CapabilityGrant(CapabilityGrant { expires_at: u64::MAX, ..g })),
        Op::DelegationSet(d) => {
            for u in [use_case::ALL, use_case::MINTING, use_case::PRIMARY_ADDRESS, 3] {
                out.push(Op::DelegationSet(DelegationSet { use_case: u, ..d }));
            }
        }
        Op::HandleClaim(h) => out.push(Op::HandleClaim(HandleClaim { expected_current: "abc".into(), ..h })),
        Op::EscrowCreate(o) => {
            let mut c = (*o).clone();
            (c.asset_id, c.initial_amount) = (*cur, 5);
            out.push(Op::EscrowCreate(Box::new(c)));
        }
        // A receipt with a fee: a payment of it, beside the zero fee's
        // EVERYDAY body (rule version 12, P61 1.22).
        Op::ReceiptAccept(r) => out.push(Op::ReceiptAccept(crate::nft_ops::ReceiptAccept { fee: 5, ..r })),
        Op::OrderCreate(o) => {
            use crate::market_ops::{side, OrderCreate};
            for (on, unit_price) in [(side::SELL, 5), (side::BUY, 5), (side::BUY, u128::MAX)] {
                let o = OrderCreate { side: on, quantity: 2, unit_price, pay_asset: *cur, ..(*o).clone() };
                out.push(Op::OrderCreate(Box::new(o)));
            }
        }
        Op::BatchTransfer(_) => {
            use crate::batch::{BatchOutput, BatchTransfer};
            for [a, b] in [[2, 3], [u128::MAX, 1]] {
                let outputs = vec![BatchOutput { to: [1; 20], amount: a }, BatchOutput { to: [2; 20], amount: b }];
                out.push(Op::BatchTransfer(BatchTransfer { asset_id: *cur, outputs }));
            }
        }
        Op::OrderFill(f) => {
            use crate::market_ops::{Fee, OrderFill};
            let fee = Fee { recipient: [0x44; 32], bps: 250, flat: 1 };
            let with_fee = OrderFill { quantity: 2, limit: 5, taker_fee: fee, ..(*f).clone() };
            for f in [
                with_fee.clone(),
                OrderFill { limit: u128::MAX, ..with_fee.clone() },
                OrderFill { serial: 1, ..with_fee.clone() },
                OrderFill { signed: vec![1], ..with_fee },
            ] {
                out.push(Op::OrderFill(Box::new(f)));
            }
        }
        // A swap of the currency in: a payment of `amountIn` (rule version
        // 19), beside the zero body's MONEY.
        Op::PoolSwap(s) => out.push(Op::PoolSwap(crate::pool_ops::PoolSwap { asset_in: *cur, amount_in: 5, ..s })),
        _ => {}
    }
    out
}

/// What an escrow operation's class may read when step 9 reads it: no
/// Escrow, or one in the currency or another asset, refunding to W or not.
fn escrow_cases(cur: &B32) -> [EscrowRead; 5] {
    let f = |asset_id, refund_to_wallet| EscrowRead::Found(EscrowFacts { asset_id, refund_to_wallet });
    [EscrowRead::Absent, f(*cur, true), f(*cur, false), f([9; 32], true), f([9; 32], false)]
}

/// Every row of the first chain's table, the switch included: its rule
/// version and definition.
fn rows() -> Vec<(u32, &'static crate::versions::Definition)> {
    (1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)
        .map(|v| (v, crate::versions::definition(v).unwrap_or_else(|| panic!("rule version {v}"))))
        .collect()
}

/// Rule version 11's operations as their rows open them over the table's
/// last row: escrow with its prize, the fee sponsors of both modes, held
/// transfers.
fn rule_version_11() -> crate::versions::Definition {
    let mut d = crate::versions::definition(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION).unwrap().clone();
    crate::escrow::open(&mut d);
    crate::escrow::open_prize(&mut d);
    crate::sponsor::open(&mut d);
    crate::sponsor::open_mode2(&mut d);
    crate::held_transfers::open(&mut d);
    d
}

fn escrow_create(cur: B32, amount: u128) -> Op {
    let mut o = match zero_op(crate::escrow::OPS[0], 1) {
        Op::EscrowCreate(o) => *o,
        other => panic!("{other:?}"),
    };
    (o.asset_id, o.initial_amount) = (cur, amount);
    Op::EscrowCreate(Box::new(o))
}

/// Rule version 12's operations until the table has its row: rule
/// version 11's as its rows open them (`rule_version_11`), plus the
/// created assets (`assets::open`), as the assets module's tests compose
/// them, and the 6529 NFT with its held sends (`nft::open`,
/// `nft_held::open`).
fn rule_version_12() -> crate::versions::Definition {
    let mut d = rule_version_11();
    crate::assets::open(&mut d);
    crate::nft::open(&mut d);
    crate::nft_held::open(&mut d);
    d
}

/// Rule version 14 as its row will compose it: rule version 12's with the
/// 6529 NFT market (`market::open`), as `Rules::market_preview` composes
/// it.
fn rule_version_14() -> crate::versions::Definition {
    let mut d = rule_version_12();
    crate::market::open(&mut d);
    d
}

/// Messaging devices and batch payments as rule version 18's row will open
/// them: the switch's definition, the table's last row's, with
/// `mls_devices::open` (P61 "Messaging devices and records", proposed) and
/// `batch::open` (P61 "Batch payments").
fn rule_version_18() -> crate::versions::Definition {
    let mut d = crate::versions::definition(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION).unwrap().clone();
    crate::mls_devices::open(&mut d);
    crate::batch::open(&mut d);
    d
}

/// Rule version 19 as its row will open the pools: rule version 18's with
/// `pools::open` over it (P61 "Pools").
fn rule_version_19() -> crate::versions::Definition {
    let mut d = rule_version_18();
    crate::pools::open(&mut d);
    d
}

/// The rows to come, composed as their tests compose them, each with its
/// rule version: the coverage and liveness walks read them beside the
/// table's rows and rule version 11's.
fn composed() -> Vec<(String, crate::versions::Definition)> {
    vec![
        ("rule version 12".into(), rule_version_12()),
        ("rule version 14".into(), rule_version_14()),
        ("rule version 18's content changes".into(), content_over_row_17()),
        ("rule version 18".into(), rule_version_18()),
        ("curation's rule version".into(), with_curation()),
        ("rule version 19".into(), rule_version_19()),
    ]
}

/// The table's last row with curation's four opened over it
/// (`curation::open`), as the row of `curation::RULE_VERSION` composes
/// them: each is EVERYDAY (P61 "Curation", 1.29).
fn with_curation() -> crate::versions::Definition {
    let mut d = crate::versions::definition(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION).unwrap().clone();
    crate::curation::open(&mut d);
    d
}

/// The content changes (`content::open`) over row 17, as rule version 18's
/// row will put them.
fn content_over_row_17() -> crate::versions::Definition {
    let mut d = crate::versions::definition(17).expect("row 17").clone();
    crate::content::open(&mut d);
    d
}

/// The last rule version 0.31.0 ships: its rows are rule versions 1 to 9,
/// which never change.
const SHIPPED: u32 = 9;

/// Shipped behaviour does not move: for every operation every row 0.31.0
/// ships runs, with every body its class reads, the table gives what the
/// shipped function gave. A later row's operations take their own row's
/// classes, which may differ from the shipped default POLICY; the coverage
/// test below holds every row to having one.
#[test]
fn every_row_s_operations_keep_their_shipped_class() {
    let cur = rules().currency_asset;
    let mut seen = 0;
    for (v, d) in rows().into_iter().filter(|(v, _)| *v <= SHIPPED) {
        for &(code, ver) in &d.ops {
            for op in bodies(code, ver, &cur) {
                assert_eq!(
                    wallet_op(&op, 1_000, &cur),
                    Some(shipped_wallet_op(&op, 1_000, &cur)),
                    "rule version {v}: 0x{code:04X} v{ver} {op:?}"
                );
                seen += 1;
            }
        }
    }
    assert!(seen > 50, "{seen} cases");
}

/// No operation falls through: for every rule version where wallet
/// policies are open (POLICY_SET at opVersion 2), every operation the
/// definition runs has a class, with every body and every Escrow its class
/// reads, as step 9 reads it (`wallet_op_with_escrow`: an escrow
/// operation's class reads its Escrow, so a row that opens escrow passes
/// here with no escrow code in `CLASSES`). A row that opens an operation
/// with no class fails here before any wallet meets it.
/// The definition with messaging devices and private groups is the last
/// such row's with their `open` over it, as their row will compose them;
/// its one operation with no class is `NO_CLASS`'s, which no wallet signs
/// (`no_wallet_signs_key_epoch_proposal`).
#[test]
fn every_operation_a_wallet_rule_version_runs_has_a_class() {
    let cur = rules().currency_asset;
    let open = |d: &crate::versions::Definition| d.runs(code::POLICY_SET, OP_VERSION_2);
    let mut defs: Vec<(String, crate::versions::Definition)> =
        rows().into_iter().filter(|(_, d)| open(d)).map(|(v, d)| (format!("rule version {v}"), d.clone())).collect();
    defs.extend(composed());
    assert!(!defs.is_empty(), "rule version 9 opens wallet policies");
    let mut groups = defs.last().unwrap().1.clone();
    crate::mls_devices::open(&mut groups);
    crate::private_groups::open(&mut groups);
    defs.push(("devices and private groups over the last row".into(), groups));
    for (name, d) in &defs {
        assert!(open(d), "{name}");
        for &(code, ver) in &d.ops {
            let none = unclassified(code);
            for op in bodies(code, ver, &cur) {
                for e in escrow_cases(&cur) {
                    let class = checked_class(&op, &cur, e);
                    assert_eq!(class.is_none(), none, "{name}: 0x{code:04X} v{ver}");
                }
            }
        }
    }
    for &(c, want) in ROW10.iter().chain(ROW13).chain(PRIVATE_GROUPS).chain(ROW18) {
        assert_eq!(fixed_class(c), Some(want), "0x{c:04X}");
    }
    for (c, why) in NO_CLASS {
        assert!(!why.is_empty() && !EVERYDAY_OPS.contains(c) && fixed_class(*c).is_none(), "0x{c:04X}");
    }
    // A code no row names has none, and the table lists each code once.
    for c in [0x0000, 0x0B09, 0x0FFF, 0xFFFF] {
        assert_eq!(fixed_class(c), None, "0x{c:04X}");
    }
    for (i, (c, _)) in CLASSES.iter().enumerate() {
        assert!(!CLASSES[..i].iter().any(|(d, _)| d == c) && !EVERYDAY_OPS.contains(c), "0x{c:04X} twice");
    }
}

/// Rule version 10's operations in `CLASSES`, by code, as 1.29's list of
/// rule version 10's operations names them: the proposals', the pTDH
/// row's, the identity extras' and the AI row's. The identity merges' and
/// the profile statements' are `wallet_op`'s arms (PROFILE_STATEMENT_SET's
/// reads its body; the other three are by code) and are pinned by their own
/// rows' tests and the `walletClasses` vectors.
const ROW10: &[(u16, WalletOp)] = &[
    (code::PROPOSAL_CREATE, WalletOp::Policy),
    (code::PROPOSAL_APPROVE, WalletOp::Policy),
    (code::PROPOSAL_EXECUTE, WalletOp::Policy),
    (code::PTDH_GRANT, WalletOp::Policy),
    (code::PTDH_REVOKE, WalletOp::Policy),
    (code::PTDH_END_SET, WalletOp::Policy),
    (code::PTDH_RATE, WalletOp::Policy),
    (code::DELEGATION_MANAGER_REVOKE, WalletOp::Revoke),
    (code::DELEGATION_RENOUNCE, WalletOp::Revoke),
    (code::IDENTITY_EXIT, WalletOp::Policy),
    (code::DELEGATION_MANAGER_SET, WalletOp::Policy),
    (code::HANDLE_RELEASE, WalletOp::Policy),
    (code::PROVIDER_REGISTER, WalletOp::Policy),
    (code::PROVIDER_UPDATE, WalletOp::Policy),
    (code::SERVING_GRANT, WalletOp::Policy),
];

/// Rule version 12's rows of `CLASSES` (`CLASSES_ROW12`), as P61 1.29
/// with P65 names them: a loan taken back is a revoke, a rating set with
/// TDH already lent EVERYDAY.
const ROW12: &[(u16, WalletOp)] = &[(code::PTDH_REVOKE, WalletOp::Revoke), (code::PTDH_RATE, WalletOp::Everyday)];

/// `CLASSES_ROW12` is the rule version 12 pin, each code listed once,
/// each with a `CLASSES` row it replaces under the definition's flag alone
/// (`fixed_class_in`). At each opVersion with a schema, its operation's
/// zero body takes the row's class under the flag and its `CLASSES` row's
/// without, so no body-aware arm reads it first. Every other `CLASSES`
/// row gives the same class under the flag.
#[test]
fn the_rule_version_12_rows_replace_their_classes_rows_under_the_flag() {
    assert_eq!(CLASSES_ROW12, ROW12);
    let (old, new) = (rules(), rules().with_ptdh_classes());
    let cur = old.currency_asset;
    for (i, &(c, want)) in CLASSES_ROW12.iter().enumerate() {
        assert!(!CLASSES_ROW12[..i].iter().any(|(d, _)| *d == c), "0x{c:04X} twice");
        let was = fixed_class(c);
        assert_eq!(was, Some(WalletOp::Policy), "0x{c:04X}: its CLASSES row");
        assert_eq!((fixed_class_in(c, false), fixed_class_in(c, true)), (was, Some(want)), "0x{c:04X}");
        let mut seen = 0;
        for v in 1..=OP_VERSION_2 {
            if registry().primary_type(c, v).is_some() {
                for op in zero_ops(c, v) {
                    assert_eq!(wallet_op_in(&op, 1_000, &new, EscrowRead::NotRead), Some(want), "0x{c:04X} v{v}");
                    assert_eq!(wallet_op_in(&op, 1_000, &old, EscrowRead::NotRead), was, "0x{c:04X} v{v}");
                    assert_eq!(wallet_op(&op, 1_000, &cur), was, "0x{c:04X} v{v}");
                }
                seen += 1;
            }
        }
        assert!(seen > 0, "0x{c:04X}: no schema");
    }
    for &(c, w) in CLASSES {
        if !CLASSES_ROW12.iter().any(|(d, _)| *d == c) {
            assert_eq!(fixed_class_in(c, true), Some(w), "0x{c:04X}");
        }
    }
}

/// Rule version 13's operations in `CLASSES` (proposed), as P61 1.20 names
/// them, while no row in `FIRST_CHAIN` runs them: both POLICY.
const ROW13: &[(u16, WalletOp)] =
    &[(code::EXTERNAL_CHECKPOINT_SUBMIT, WalletOp::Policy), (code::EXTERNAL_INPUT_SUBMIT, WalletOp::Policy)];

/// Private groups' operations whose class is their code's, by code
/// (P61 "Private groups", "Who signs under a policy"):
/// PRIVATE_GROUP_CREATE and PRIVATE_GROUP_RESTART MONEY (`CLASSES`),
/// KEY_EPOCH_COMMIT's joiner form and KEY_EPOCH_REPAIR EVERYDAY
/// (`EVERYDAY_OPS`). PRIVATE_GROUP_PAYER_SET reads its body
/// (`private_group_payer_set_reads_its_cap`). Pinned before a row runs
/// them; the `walletClasses` vectors replay through `judge`
/// (`private_groups_classes`).
const PRIVATE_GROUPS: &[(u16, WalletOp)] = &[
    (code::PRIVATE_GROUP_CREATE, WalletOp::Money),
    (code::KEY_EPOCH_COMMIT, WalletOp::Everyday),
    (code::KEY_EPOCH_REPAIR, WalletOp::Everyday),
    (code::PRIVATE_GROUP_RESTART, WalletOp::Money),
];

/// The operations a row runs with no class, each with why no wallet with
/// a policy meets it: KEY_EPOCH_PROPOSAL, which only the group's epoch key
/// signs, since step 5 refuses every key type but 4 (P61 "Private groups",
/// its signers and "Who signs under a policy"; 1.29).
/// `no_wallet_signs_key_epoch_proposal` holds the reason.
fn unclassified(code: u16) -> bool {
    // A wallet delegate is appointed by approval only. The standing,
    // Ethereum and receipt forms below admit no wallet policy signature.
    NO_CLASS.iter().any(|(c, _)| *c == code)
        || matches!(
            code,
            crate::wallet_delegates::WALLET_DELEGATE_SET | 0x0b13
                ..=0x0b16 | 0x0d03 | 0x0d04 | 0x1414 | 0x1436 | 0x1451 | 0x1466
        )
}

const NO_CLASS: &[(u16, &str)] = &[(
    code::KEY_EPOCH_PROPOSAL,
    "KEY_EPOCH_PROPOSAL: only the group's epoch key (key type 4) signs it (P61 Private groups, Signers; 1.29)",
)];

/// The bridge's operations in `CLASSES` (P61 1.26 and 1.29, rule version
/// 18), classed before a row runs them: a lock and a burn MONEY, a refund
/// POLICY. And the decision export's and the delivery jobs' (1.31,
/// "Class"): a fund MONEY, an export, a claim and a settle POLICY.
const ROW18: &[(u16, WalletOp)] = &[
    (code::BRIDGE_LOCK, WalletOp::Money),
    (code::BRIDGE_BURN, WalletOp::Money),
    (code::BRIDGE_REFUND, WalletOp::Policy),
    (code::DECISION_EXPORT, WalletOp::Policy),
    (code::DELIVERY_JOB_FUND, WalletOp::Money),
    (code::DELIVERY_FEE_CLAIM, WalletOp::Policy),
    (code::DELIVERY_JOB_SETTLE, WalletOp::Policy),
];

/// Every row of `CLASSES` is live and is what `wallet_op` gives: each code
/// is one a row that opens wallet policies runs (rule version 11's rows
/// among them, `rule_version_11`), or one classed before any row runs it
/// (PAYOUT_SET in 1.29's table, rule version 10's in `ROW10`, rule
/// version 13's in `ROW13`, private groups' in `PRIVATE_GROUPS`, the
/// bridge's in `ROW18`),
/// so no idle row gives a later row's operation POLICY unasked. And none
/// is shadowed: at each opVersion with a schema, its operation's zero body
/// (each case's, for a variant body) takes the class the row lists, so no
/// body-aware arm reads it first.
#[test]
fn every_classes_row_is_live_and_is_wallet_ops_class() {
    let cur = rules().currency_asset;
    let (rv11, composed) = (rule_version_11(), composed());
    let mut open: Vec<_> =
        rows().into_iter().map(|(_, d)| d).filter(|d| d.runs(code::POLICY_SET, OP_VERSION_2)).collect();
    open.push(&rv11);
    open.extend(composed.iter().map(|(_, d)| d));
    for &(c, want) in CLASSES {
        let runs = open.iter().any(|d| d.ops.iter().any(|(t, _)| *t == c));
        let named =
            c == code::PAYOUT_SET || ROW10.iter().chain(ROW13).chain(PRIVATE_GROUPS).chain(ROW18).any(|(r, _)| *r == c);
        assert!(runs || named, "0x{c:04X}: no row that opens wallet policies runs it");
        let mut seen = 0;
        for v in 1..=OP_VERSION_2 {
            if registry().primary_type(c, v).is_some() {
                for op in zero_ops(c, v) {
                    // NETWORK approvals and executions only relay or apply
                    // other wallets' votes, unlike the v1 POLICY forms.
                    let want = if v == 2 && matches!(c, code::PROPOSAL_APPROVE | code::PROPOSAL_EXECUTE) {
                        WalletOp::Everyday
                    } else {
                        want
                    };
                    assert_eq!(wallet_op(&op, 1_000, &cur), Some(want), "0x{c:04X} v{v} {op:?}");
                }
                seen += 1;
            }
        }
        assert!(seen > 0, "0x{c:04X}: no schema");
    }
}

/// The refusal no transaction on these rows reaches, since every operation
/// they run has a class (the coverage test): an operation code in no row
/// has no class, and step 9's reading of it for a wallet with a policy
/// (`class_or_refused`, which `judge` calls) is 0x0212 naming no field,
/// detail 0, with no fallback class. A class passes through unchanged.
#[test]
fn an_operation_no_row_names_is_refused_with_no_fallback() {
    let runs = |c: u16| rows().iter().any(|(_, d)| d.ops.iter().any(|(t, _)| *t == c));
    for c in [0x0000, 0x0B09, 0x0FFF, 0xFFFF] {
        assert!(!runs(c), "0x{c:04X} is in a row");
        assert_eq!(fixed_class(c), None, "0x{c:04X}");
        let refused = class_or_refused(fixed_class(c));
        assert_eq!(refused, Err(Reject { code: 0x0212, detail: 0 }), "0x{c:04X}");
        assert_eq!(refused, Err(Reject::new(codes::SIGNER_THRESHOLD)));
    }
    for &(c, want) in CLASSES {
        assert_eq!(class_or_refused(fixed_class(c)), Ok(want), "0x{c:04X}");
    }
}

/// Where `judge` refuses an operation with no class. IDENTITY_KEEP, which
/// no rule version with wallet policies runs, has none on these rows, so
/// no transaction reaches this; `judge` itself shows the order. Item 1
/// first: a helper on an operation outside `HELPER_OPS` is 0x0205 at its
/// entry. Item 2: on lane 8, signers that meet no POLICY, RECOVERY or STOP
/// are 0x0212 naming header field 6. Then item 3, the class: P and B, who
/// meet POLICY, and P alone are refused 0x0212 naming no field, detail 0,
/// on lane 0 and lane 8 alike, with no fallback to POLICY.
#[test]
fn judge_refuses_an_operation_with_no_class_after_its_signer_checks() {
    let pol = default_wallet();
    let st = state(&pol);
    assert_eq!(wallet_op(&Op::IdentityKeep, 1_000, &rules().currency_asset), None);
    let at = |lane: u32, signers: &[[u8; 20]]| {
        judge(&st, &adm(Op::IdentityKeep, lane, 0), signers, 1_000, &rules()).map(|v| v.path)
    };
    assert_eq!(at(0, &[P, R]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 2)));
    assert_eq!(at(8, &[P]), Err(Reject::header(codes::SIGNER_THRESHOLD, 6)));
    for lane in [0, 8] {
        assert_eq!(at(lane, &[P, B]), Err(Reject { code: 0x0212, detail: 0 }), "lane {lane}");
    }
    assert_eq!(at(0, &[P]), Err(Reject::new(codes::SIGNER_THRESHOLD)));
}

/// The `walletClasses` cases this tree can't replay yet: none. IDENTITY_MERGE
/// and IDENTITY_MERGE_STEP, kept aside until the identity merges' row came,
/// replay now that it is composed (rule version 10). A later row's case
/// whose operation this tree doesn't have goes here until that row comes.
const KEPT_ASIDE: &[u16] = &[];

/// The spec's `walletClasses` vectors (`vectors-passkeys.json`, P61 1.29:
/// from rule version 10 the table fails closed), replayed at the class
/// step over the default wallet:
/// - a case whose class is null names a code no row that opens wallet
///   policies runs, so it is the class step's input alone: `fixed_class`
///   gives none, and for a wallet with a policy step 9's reading
///   (`class_or_refused`) is 0x0212 naming no field, detail 0; a wallet
///   without a policy reads no class, since step 9 judges only a wallet
///   with one (chain-exec's `wallet::of_tx`);
/// - a case with a class names an operation: its zero body takes that
///   class (`wallet_op`), and `judge` admits its signers or refuses them
///   0x0212, the detail compared where the case gives one;
/// - a case before rule version 10 is the last clause's, which the table
///   reads no rule version to give: no row up to its rule version runs
///   its code (the case says so: step 1 refuses it), so no transaction
///   tells them apart;
/// - a case in `KEPT_ASIDE`, an operation of a rule version 10 row this
///   tree doesn't have yet, is skipped while the tree has no schema for
///   it, and replayed by the same arm once its row is composed.
#[test]
fn the_spec_wallet_class_vectors() {
    use serde_json::Value as J;
    let v: J = serde_json::from_str(include_str!("../../vectors/spec/vectors-passkeys.json")).unwrap();
    let cur = rules().currency_asset;
    let pol = default_wallet();
    let st = state(&pol);
    let who = |n: &J| match n.as_str().unwrap() {
        "P" => P,
        "B" => B,
        "R" => R,
        other => panic!("{other}"),
    };
    let named = |n: &str| match n {
        "EVERYDAY" => WalletOp::Everyday,
        "MONEY" => WalletOp::Money,
        "POLICY" => WalletOp::Policy,
        "RECOVERY" => WalletOp::Recovery,
        "STOP" => WalletOp::Stop,
        other => panic!("{other}"),
    };
    let cases = v["walletClasses"].as_array().expect("walletClasses");
    let (mut replayed, mut skipped) = (0, 0);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let rv = u32::try_from(c["ruleVersion"].as_u64().unwrap()).unwrap();
        let code = u16::from_str_radix(c["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let signers: Vec<[u8; 20]> = c["signers"].as_array().unwrap().iter().map(who).collect();
        let expect = c["expect"].as_str().unwrap();
        if rv < 10 {
            let runs = rows().iter().any(|(r, d)| *r <= rv && d.ops.iter().any(|(t, _)| *t == code));
            assert!(!runs, "{id}: a row up to {rv} runs 0x{code:04X}");
            skipped += 1;
            continue;
        }
        match c["class"].as_str() {
            None => {
                let mut open = rows().into_iter().filter(|(_, d)| d.runs(code::POLICY_SET, OP_VERSION_2));
                assert!(open.all(|(_, d)| d.ops.iter().all(|(t, _)| *t != code)), "{id}: a row runs it");
                assert_eq!(fixed_class(code), None, "{id}");
                if c["policy"].as_bool().unwrap() {
                    let r = class_or_refused(fixed_class(code)).unwrap_err();
                    assert_eq!(format!("0x{:04X}", r.code), expect, "{id}");
                    assert_eq!(u64::from(r.detail), c["detail"].as_u64().unwrap(), "{id}");
                } else {
                    assert_eq!(expect, "admitted", "{id}: no class is read");
                }
            }
            Some(_) if KEPT_ASIDE.contains(&code) => {
                assert!(registry().primary_type(code, 1).is_none(), "{id}: its row is here; empty KEPT_ASIDE");
                skipped += 1;
                continue;
            }
            Some(name) => {
                assert!(c["policy"].as_bool().unwrap(), "{id}");
                let op = zero_op(code, 1);
                assert_eq!(wallet_op(&op, 1_000, &cur), Some(named(name)), "{id}");
                match (judged(&st, op, &signers), expect) {
                    (Ok(_), "admitted") => {}
                    (Err(r), e) if e != "admitted" => {
                        assert_eq!(format!("0x{:04X}", r.code), e, "{id}");
                        if let Some(d) = c.get("detail") {
                            assert_eq!(u64::from(r.detail), d.as_u64().unwrap(), "{id}");
                        }
                    }
                    (got, e) => panic!("{id}: {got:?}, the vector {e}"),
                }
            }
        }
        replayed += 1;
    }
    // Every case is replayed or skipped for its stated reason.
    assert_eq!(replayed + skipped, cases.len(), "{replayed} replayed, {skipped} skipped");
}

/// The spec's `escrowClasses` vectors (`vectors-passkeys.json`, P61 1.33,
/// rule version 11), replayed over the default wallet: each operation's
/// body and the Escrow step 9 reads (`EscrowRead`, chain-exec's
/// `wallet::escrow_facts_in`), whether W is locked, then step 9's class
/// (`wallet_op_in`) and `judge`, with the vector's code and detail. The
/// vectors' currency and wallet stand for this test's own; another asset
/// stays another.
#[test]
fn the_spec_escrow_class_vectors() {
    use serde_json::Value as J;
    let v: J = serde_json::from_str(include_str!("../../vectors/spec/vectors-passkeys.json")).unwrap();
    let r = rules();
    let cur = r.currency_asset;
    let pol = default_wallet();
    let n = |j: &J| -> u128 { j.as_str().unwrap().parse().unwrap() };
    let who = |j: &J| match j.as_str().unwrap() {
        "P" => P,
        "B" => B,
        "R" => R,
        other => panic!("{other}"),
    };
    let cases = v["escrowClasses"].as_array().expect("escrowClasses");
    assert!(!cases.is_empty());
    for c in cases {
        let id = c["id"].as_str().unwrap();
        assert_eq!((c["ruleVersion"].as_u64(), c["policy"].as_bool()), (Some(11), Some(true)), "{id}");
        let asset =
            |j: &J| if *j == c["currencyAsset"] { cur } else { crate::hash::unhex32(j.as_str().unwrap()).unwrap() };
        let code = u16::from_str_radix(c["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let body = &c["body"];
        let op = match zero_op(code, 1) {
            Op::EscrowCreate(mut o) => {
                (o.asset_id, o.initial_amount) = (asset(&body["assetId"]), n(&body["initialAmount"]));
                Op::EscrowCreate(o)
            }
            Op::EscrowFund(mut o) => {
                o.amount = n(&body["amount"]);
                Op::EscrowFund(o)
            }
            other => other,
        };
        let escrow = match &c["escrow"] {
            J::String(s) if s == "notRead" => EscrowRead::NotRead,
            J::String(s) if s == "absent" => EscrowRead::Absent,
            e => EscrowRead::Found(EscrowFacts {
                asset_id: asset(&e["assetId"]),
                refund_to_wallet: e["refundTo"] == c["wallet"],
            }),
        };
        let class = wallet_op_in(&op, 1_000, &r, escrow).map(|w| match w {
            WalletOp::Payment { .. } | WalletOp::Everyday => "EVERYDAY",
            WalletOp::Money => "MONEY",
            other => panic!("{id}: {other:?}"),
        });
        assert_eq!(class, c["class"].as_str(), "{id}");
        let st = WalletState { locked: c["locked"].as_bool().unwrap(), escrow, ..state(&pol) };
        let signers: Vec<[u8; 20]> = c["signers"].as_array().unwrap().iter().map(who).collect();
        match (judge(&st, &adm(op, 0, 0), &signers, 1_000, &r), c["expect"].as_str().unwrap()) {
            (Ok(_), "admitted") => {}
            (Err(e), want) if want != "admitted" => {
                assert_eq!(format!("0x{:04X}", e.code), want, "{id}");
                assert_eq!(Some(u64::from(e.detail)), c["detail"].as_u64(), "{id}");
            }
            (got, want) => panic!("{id}: {got:?}, the vector {want}"),
        }
    }
}

/// The spec's `zeroPayments` vectors (`vectors-passkeys.json`, P61 1.29,
/// rule version 11): an ESCROW_CREATE of the currency with `initialAmount`
/// 0 by P alone is an EVERYDAY payment of 0 (`wallet_op_in`, body field
/// 4), and `judge` admits it whatever W holds, since a payment of 0 has no
/// reserve check of its own. Its spendable takes `maxFee` off only when
/// the account may pay the fee (`accountMayPay`, chain-exec's
/// `fees::sponsor::account_may_pay`). A case the vector refuses is refused
/// later in step 9, where W pays the charge: the reserve after `worst()`,
/// 0x0217 naming header field 13 (chain-exec's `wallet::check_reserve`,
/// whose replay of these cases is chain-exec's fee vectors test). Never by
/// the judgement.
#[test]
fn the_spec_zero_payment_vectors() {
    use serde_json::Value as J;
    let v: J = serde_json::from_str(include_str!("../../vectors/spec/vectors-passkeys.json")).unwrap();
    let r = rules();
    let pol = default_wallet();
    let n = |j: &J| -> u128 { j.as_str().unwrap().parse().unwrap() };
    let cases = v["zeroPayments"].as_array().expect("zeroPayments");
    assert!(!cases.is_empty());
    for c in cases {
        let id = c["id"].as_str().unwrap();
        assert_eq!((c["ruleVersion"].as_u64(), c["opType"].as_str()), (Some(11), Some("0x0B01")), "{id}");
        assert_eq!(c["signers"], serde_json::json!(["P"]), "{id}");
        let op = escrow_create(r.currency_asset, n(&c["body"]["initialAmount"]));
        assert_eq!(
            wallet_op_in(&op, 1_000, &r, EscrowRead::NotRead),
            Some(WalletOp::Payment { amount: 0, field: 4 }),
            "{id}"
        );
        let fee = if c["accountMayPay"].as_bool().unwrap() { n(&c["maxFee"]) } else { 0 };
        let spendable = n(&c["balance"]).saturating_sub(fee).saturating_sub(n(&c["everydayReserve"]));
        let st = WalletState { spendable, ..state(&pol) };
        let got = judge(&st, &adm(op, 0, 0), &[P], 1_000, &r).unwrap_or_else(|e| panic!("{id}: {e:?}"));
        assert_eq!((got.path, got.everyday_spend), (Path::Everyday, Some(0)), "{id}");
        match c["expect"].as_str().unwrap() {
            "admitted" => {}
            "0x0217" => {
                let field_13 = u64::from(Reject::header(OVER_DAILY_LIMIT, 13).detail);
                assert_eq!(c["detail"].as_u64(), Some(field_13), "{id}");
                assert!(n(&c["chargeToW"]) > 0, "{id}: refused only where W pays the charge");
            }
            other => panic!("{id}: {other}"),
        }
    }
}

/// A payment of 0 has no reserve check of its own (P61 1.29):
/// `payment_within` admits 0 against a spendable of 0, and refuses 1,
/// 0x0217 naming the field that carries the amount.
#[test]
fn a_payment_of_0_passes_a_spendable_of_0() {
    let pol = default_wallet();
    let st = WalletState { spendable: 0, ..state(&pol) };
    assert_eq!(payment_within(&st, 0, 4), Ok(()));
    assert_eq!(payment_within(&st, 1, 4), Err(Reject::field(OVER_DAILY_LIMIT, 4, 0)));
    assert_eq!(payment_within(&st, 1, 2), Err(Reject::field(OVER_DAILY_LIMIT, 2, 0)));
}

/// Money out of W's address is MONEY, or an EVERYDAY payment within the
/// bucket (`WalletOp::Payment`), fees aside: every operation that debits
/// W's address, with every body its class reads, is a payment or MONEY,
/// never POLICY or any other EVERYDAY. A fee is outside the class rule,
/// and so is a fee paid ahead for an operation's own work and returned
/// when unspent. An identity merge's reserve (1.32) is one: it leaves its
/// hold only for the fee pool, as the merge's units are charged, or back
/// to the same wallet that paid it (merges/mod.rs's settle and
/// merges/queue.rs's unit runs, through merges/reserve.rs's pay_fee and
/// pay_out). The switch burns a reserve still held in the old currency as
/// part of 3.6's deletion of that currency, not as a payment
/// (merges/reserve.rs, through held_money's drop_retired). So
/// IDENTITY_MERGE is POLICY and is not on this list when its row is
/// composed. On these rows the list is BALANCE_TRANSFER alone; a row that
/// adds another debit of W adds it here. Rule version 11 adds FEE_SPONSOR_SET and escrow's
/// five (P61 1.33, 1.34), each with every Escrow its class reads
/// (`wallet_op_with_escrow`): an escrow's refund or cancel is EVERYDAY
/// only when its `refundTo` is W, so everything comes back to W. From rule
/// version 11 the list also has DELEGATION_SET's use cases that hand W's
/// tokens' value to the delegate: 1, 2, 997 and 3, airdrops
/// (`wallet_op_in`, which step 9 judges by). Rule version 12 adds
/// ASSET_BURN, and ASSET_CREATE, whose create fee above 0 leaves W for
/// FEE_POOL; rule version 14 adds a listing, which locks W's units or
/// money, and a fill, which moves W's money to its escrow; rule version 19
/// adds POOL_CREATE, POOL_ADD_LIQUIDITY and POOL_SWAP. POOL_REMOVE_LIQUIDITY
/// is not on it: the shares that leave W come back to it as both assets,
/// so it is EVERYDAY.
#[test]
fn money_out_of_w_is_never_policy_or_everyday() {
    let r = Rules { version: AIRDROPS_MONEY_RULE_VERSION, ..rules() };
    let cur = r.currency_asset;
    let mut out: Vec<Op> = [
        code::BALANCE_TRANSFER,
        code::FEE_SPONSOR_SET,
        code::ASSET_BURN,
        code::ASSET_CREATE,
        // And the 6529 NFT's (rule version 12): units out of W, and the
        // creates' fees.
        code::NFT_TRANSFER,
        code::NFT_BURN,
        code::COLLECTION_CREATE,
        code::WORK_CREATE,
        // And the market's (rule version 14).
        code::ORDER_CREATE,
        code::ORDER_FILL,
        // And the pools' (rule version 19).
        code::POOL_CREATE,
        code::POOL_ADD_LIQUIDITY,
        code::POOL_SWAP,
    ]
    .into_iter()
    .chain(crate::escrow::OPS)
    .flat_map(|c| bodies(c, 1, &cur))
    .collect();
    let money_use_cases = [use_case::ALL, use_case::MINTING, use_case::AIRDROPS, use_case::PRIMARY_ADDRESS];
    let delegations = bodies(code::DELEGATION_SET, 1, &cur).into_iter();
    out.extend(delegations.filter(|op| matches!(op, Op::DelegationSet(d) if money_use_cases.contains(&d.use_case))));
    assert_eq!(out.iter().filter(|op| matches!(op, Op::DelegationSet(_))).count(), 4, "the four use cases");
    for op in out {
        for e in escrow_cases(&cur) {
            let class = wallet_op_in(&op, 1_000, &r, e);
            let returns_only = matches!(op, Op::EscrowRefund(_) | Op::EscrowCancel(_))
                && matches!(e, EscrowRead::Found(f) if f.refund_to_wallet);
            match class {
                Some(WalletOp::Payment { .. } | WalletOp::Money) => {}
                Some(WalletOp::Everyday) if returns_only => {}
                other => panic!("0x{:04X} {op:?} with {e:?}: {other:?}", op.code()),
            }
        }
    }
}

/// Rule version 11's one class change (P61 1.29 at rule version 11): a
/// wallet's DELEGATION_SET of use case 3, airdrops, is MONEY from rule
/// version 11, the row that ships it, as an identity's policy classes it;
/// rule versions 9 and 10 keep POLICY, as shipped, and `wallet_op`, which
/// reads no rule version, keeps it too. Every other use case's class is
/// the same at each. Judged:
/// - the default wallet: P and B meet POLICY and MONEY alike, so they set
///   it under either class, by MONEY's path from rule version 11. The
///   contact R is a helper, which signs only `HELPER_OPS`: P and R are
///   0x0205 naming R's entry at every rule version;
/// - a wallet whose POLICY rule is weaker than its MONEY rule (any one of
///   P and B, against both): B alone points the airdrops elsewhere under
///   rule version 10 and is 0x0212 under rule version 11.
///
/// The gate is the row that ships escrow and the sponsors: once that row
/// is in the table, the first rule version whose definition runs
/// ESCROW_CREATE must be `AIRDROPS_MONEY_RULE_VERSION`. No row before the
/// switch runs it on this branch, so the check binds when the row lands.
#[test]
fn a_delegation_for_airdrops_is_money_from_rule_version_11() {
    let escrow_row = (1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)
        .find(|&v| crate::versions::definition(v).is_some_and(|d| d.runs(code::ESCROW_CREATE, 1)));
    if let Some(v) = escrow_row {
        assert_eq!(v, AIRDROPS_MONEY_RULE_VERSION, "the row that opens escrow");
    }
    let delegation = |use_case| {
        Op::DelegationSet(DelegationSet {
            collection: [1; 20],
            delegate: [2; 20],
            use_case,
            all_tokens: 1,
            token_id: ZERO32,
            expiry: 0,
        })
    };
    let at = |version| Rules { version, ..rules() };
    for v in [9, 10, 11, 12] {
        let r = at(v);
        let airdrops = if v >= 11 { WalletOp::Money } else { WalletOp::Policy };
        let want =
            [(1, WalletOp::Money), (2, WalletOp::Money), (997, WalletOp::Money), (3, airdrops), (4, WalletOp::Policy)];
        for (u, op_class) in want {
            assert_eq!(
                wallet_op_in(&delegation(u), 1_000, &r, EscrowRead::NotRead),
                Some(op_class),
                "v{v} use case {u}"
            );
        }
        assert_eq!(wallet_op(&delegation(3), 1_000, &r.currency_asset), Some(WalletOp::Policy), "v{v}");
    }
    let judged_at = |st: &WalletState<'_>, v, signers: &[[u8; 20]]| {
        judge(st, &adm(delegation(use_case::AIRDROPS), 0, 0), signers, 1_000, &at(v)).map(|verdict| verdict.path)
    };
    let pol = default_wallet();
    let st = state(&pol);
    assert_eq!((judged_at(&st, 10, &[P, B]), judged_at(&st, 11, &[P, B])), (Ok(Path::Policy), Ok(Path::Money)));
    for v in [10, 11] {
        assert_eq!(judged_at(&st, v, &[P, R]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 2)), "v{v}");
    }
    let weak = WalletPolicy::from_rules(
        vec![member(P, MEMBER_WALLET), member(B, MEMBER_WALLET)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), any(&[0, 1])]),
            (class::EVERYDAY, vec![m(0)]),
        ],
        100 * ONE,
        7,
    );
    assert_eq!(weak.check(&rules()), Ok(()), "a wallet step 6 admits");
    let st = state(&weak);
    assert_eq!(judged_at(&st, 10, &[B]), Ok(Path::Policy));
    assert_eq!(judged_at(&st, 11, &[B]), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
    assert_eq!(judged_at(&st, 11, &[P, B]), Ok(Path::Money));
}

/// Rule version 11's rows over the table's last row (`rule_version_11`):
/// every wallet operation has a class through `wallet_op_with_escrow`,
/// with every body and every Escrow its class reads, and an escrow
/// operation has none through `wallet_op` alone, which reads no Escrow.
#[test]
fn every_operation_rule_version_11s_rows_run_has_a_class() {
    let cur = rules().currency_asset;
    let d = rule_version_11();
    assert!(d.runs(code::POLICY_SET, OP_VERSION_2), "wallet policies are open");
    for &(code, ver) in &d.ops {
        for op in bodies(code, ver, &cur) {
            for e in escrow_cases(&cur) {
                let class = checked_class(&op, &cur, e);
                // Only a group's epoch key signs KEY_EPOCH_PROPOSAL.
                let wallet = !unclassified(code);
                assert_eq!(class.is_some(), wallet, "0x{code:04X} v{ver}");
            }
        }
    }
    for c in crate::escrow::OPS {
        assert_eq!(wallet_op(&zero_op(c, 1), 1_000, &cur), None, "0x{c:04X}");
    }
}

/// Rule version 11's classes, each from the body and the Escrow it reads.
#[test]
fn rule_version_11s_classes() {
    let cur = rules().currency_asset;
    let c = |op: &Op, e: EscrowRead| wallet_op_with_escrow(op, 1_000, &cur, e).unwrap();
    let mine = |refund_to_wallet| EscrowRead::Found(EscrowFacts { asset_id: cur, refund_to_wallet });
    let other = EscrowRead::Found(EscrowFacts { asset_id: [9; 32], refund_to_wallet: true });
    let (not_read, absent) = (EscrowRead::NotRead, EscrowRead::Absent);
    assert_eq!(c(&escrow_create(cur, 7 * ONE), not_read), WalletOp::Payment { amount: 7 * ONE, field: 4 });
    assert_eq!(c(&escrow_create([9; 32], 7 * ONE), not_read), WalletOp::Money);
    let fund = Op::EscrowFund(crate::escrow::EscrowFund { escrow_id: [1; 32], amount: 3 * ONE });
    assert_eq!(c(&fund, mine(false)), WalletOp::Payment { amount: 3 * ONE, field: 2 });
    assert_eq!(c(&fund, other), WalletOp::Money);
    assert_eq!(c(&fund, absent), WalletOp::Money, "an absent Escrow");
    let release = Op::EscrowRelease(crate::escrow::EscrowRelease { escrow_id: [1; 32] });
    for e in escrow_cases(&cur) {
        assert_eq!(c(&release, e), WalletOp::Money, "{e:?}");
    }
    let refund = Op::EscrowRefund(crate::escrow::EscrowRefund { escrow_id: [1; 32] });
    let cancel = Op::EscrowCancel(crate::escrow::EscrowCancel { escrow_id: [1; 32] });
    for op in [&refund, &cancel] {
        assert_eq!(c(op, mine(true)), WalletOp::Everyday, "{op:?}: all back to W");
        assert_eq!(c(op, mine(false)), WalletOp::Money, "{op:?}: to another address");
        assert_eq!(c(op, absent), WalletOp::Money, "{op:?}: an absent Escrow");
    }
    // A fund, refund or cancel whose Escrow was not read has no class, so
    // step 9 refuses it; an operation whose class reads no Escrow is
    // unchanged.
    for op in [&fund, &refund, &cancel] {
        assert_eq!(wallet_op_with_escrow(op, 1_000, &cur, not_read), None, "{op:?}");
    }
    assert_eq!(c(&release, not_read), WalletOp::Money);
    assert_eq!(c(&zero_op(code::FEE_SPONSOR_SET, 1), not_read), WalletOp::Money);
    assert_eq!(c(&zero_op(code::FEE_SPONSOR_REVOKE, 1), not_read), WalletOp::Revoke);
    // Only the three escrow operations whose class reads their Escrow read
    // it.
    assert_eq!(escrow_read(&fund), Some([1; 32]));
    assert_eq!((escrow_read(&refund), escrow_read(&cancel)), (Some([1; 32]), Some([1; 32])));
    assert_eq!((escrow_read(&release), escrow_read(&escrow_create(cur, 1)), escrow_read(&pay(1))), (None, None, None));
}

/// Step 9 for rule version 11's operations over the default wallet: the
/// phone alone within the bucket, the bucket, the lock, the quorum, the
/// MONEY operations, the revoke, and the refund and cancel to W, the
/// lock holding the cancel and not the refund.
#[test]
fn step_9_judges_rule_version_11s_operations() {
    let pol = default_wallet();
    let st = state(&pol);
    let cur = rules().currency_asset;
    let mine = |refund_to_wallet| WalletState {
        escrow: EscrowRead::Found(EscrowFacts { asset_id: cur, refund_to_wallet }),
        ..st
    };
    let absent = WalletState { escrow: EscrowRead::Absent, ..st };
    let fund = |amount| Op::EscrowFund(crate::escrow::EscrowFund { escrow_id: [1; 32], amount });
    // The phone alone funds an escrow within the bucket, which it charges,
    // and the fee allowance counts it.
    let v = judged(&st, escrow_create(cur, 5 * ONE), &[P]).unwrap();
    assert_eq!((v.path, v.everyday_spend, v.counts), (Path::Everyday, Some(5 * ONE), true));
    let v = judged(&mine(false), fund(5 * ONE), &[P]).unwrap();
    assert_eq!((v.path, v.everyday_spend), (Path::Everyday, Some(5 * ONE)));
    // Above the bucket, or locked, the phone alone is refused; P and B are
    // MONEY for any amount, locked or not, and the bucket is left alone.
    // Each names its amount's body field: ESCROW_CREATE's initialAmount 4,
    // ESCROW_FUND's amount 2; over the reserve too.
    assert_eq!(
        judged(&st, escrow_create(cur, 101 * ONE), &[P]).map(|v| v.path),
        Err(Reject::field(OVER_DAILY_LIMIT, 4, 0))
    );
    assert_eq!(judged(&mine(false), fund(101 * ONE), &[P]).map(|v| v.path), Err(Reject::field(OVER_DAILY_LIMIT, 2, 0)));
    let poor = WalletState { spendable: 5 * ONE, ..st };
    assert_eq!(
        judged(&poor, escrow_create(cur, 6 * ONE), &[P]).map(|v| v.path),
        Err(Reject::field(OVER_DAILY_LIMIT, 4, 0))
    );
    let poor_mine = WalletState { spendable: 5 * ONE, ..mine(false) };
    assert_eq!(judged(&poor_mine, fund(6 * ONE), &[P]).map(|v| v.path), Err(Reject::field(OVER_DAILY_LIMIT, 2, 0)));
    let locked = WalletState { locked: true, ..st };
    assert_eq!(code_of(judged(&locked, escrow_create(cur, 5 * ONE), &[P])), WALLET_LOCKED);
    let v = judged(&locked, escrow_create(cur, 500 * ONE), &[P, B]).unwrap();
    assert_eq!((v.path, v.everyday_spend, v.counts), (Path::Money, None, false));
    // A fund whose Escrow is absent or in another asset is MONEY; one whose
    // Escrow was not read has no class, 0x0212 naming no field.
    assert_eq!(code_of(judged(&absent, fund(ONE), &[P])), codes::SIGNER_THRESHOLD);
    assert_eq!(judged(&absent, fund(ONE), &[P, B]).unwrap().path, Path::Money);
    assert_eq!(judged(&st, fund(ONE), &[P, B]).map(|v| v.path), Err(Reject::new(codes::SIGNER_THRESHOLD)));
    // A release is MONEY; a refund or cancel to W the phone's alone, to
    // another address MONEY.
    let release = Op::EscrowRelease(crate::escrow::EscrowRelease { escrow_id: [1; 32] });
    assert_eq!(code_of(judged(&mine(true), release.clone(), &[P])), codes::SIGNER_THRESHOLD);
    assert_eq!(judged(&mine(true), release, &[P, B]).unwrap().path, Path::Money);
    let refund = Op::EscrowRefund(crate::escrow::EscrowRefund { escrow_id: [1; 32] });
    let v = judged(&mine(true), refund.clone(), &[P]).unwrap();
    assert_eq!((v.path, v.everyday_spend), (Path::Everyday, None));
    assert_eq!(code_of(judged(&mine(false), refund.clone(), &[P])), codes::SIGNER_THRESHOLD);
    // The lock does not hold a refund to W, which anyone may send and
    // which only returns the escrow's money: the phone alone, locked. It
    // holds a cancel to W, which ends the payees' claim: MONEY's signers
    // then. A refund to another address is MONEY, locked or not.
    let locked_mine = WalletState { locked: true, ..mine(true) };
    let v = judged(&locked_mine, refund.clone(), &[P]).unwrap();
    assert_eq!((v.path, v.everyday_spend), (Path::Everyday, None));
    let cancel = Op::EscrowCancel(crate::escrow::EscrowCancel { escrow_id: [1; 32] });
    assert_eq!(judged(&locked_mine, cancel.clone(), &[P]).map(|v| v.path), Err(Reject::new(WALLET_LOCKED)));
    assert_eq!(judged(&locked_mine, cancel, &[P, B]).unwrap().path, Path::Money);
    let locked_other = WalletState { locked: true, ..mine(false) };
    assert_eq!(code_of(judged(&locked_other, refund.clone(), &[P])), codes::SIGNER_THRESHOLD);
    assert_eq!(judged(&locked_other, refund, &[P, B]).unwrap().path, Path::Money);
    // FEE_SPONSOR_SET is MONEY whatever its reserve; its revoke any one
    // non-helper member, locked or not, never the helper.
    let set = zero_op(code::FEE_SPONSOR_SET, 1);
    assert_eq!(code_of(judged(&st, set.clone(), &[P])), codes::SIGNER_THRESHOLD);
    assert_eq!(judged(&st, set, &[P, B]).unwrap().path, Path::Money);
    let revoke = zero_op(code::FEE_SPONSOR_REVOKE, 1);
    assert_eq!(judged(&st, revoke.clone(), &[B]).unwrap().path, Path::Revoke);
    assert_eq!(judged(&locked, revoke.clone(), &[P]).unwrap().path, Path::Revoke);
    assert_eq!(code_of(judged(&st, revoke, &[R])), codes::KEY_NOT_BOUND);
}

/// The admission bound counts W's AccountPolicy write for the row's
/// operations at version 1's 4,120 bytes (5.4), above the largest version 2
/// record: its key, 4,020 value bytes and the leaf.
#[test]
fn the_row_bounds_its_policy_write() {
    let r = rules();
    let want = 34 + crate::work::POLICY_VALUE_MAX_BYTES + crate::work::LEAF_OVERHEAD;
    assert_eq!(want, 4_120);
    assert!(want >= 34 + WALLET_POLICY_VALUE_MAX_BYTES + crate::work::LEAF_OVERHEAD);
    let recovery = Op::RecoveryStart2(RecoveryStart2 { policy: default_wallet(), starters: 1 });
    for op in [Op::PolicySet2(default_wallet()), recovery, Op::WalletLock(WalletLock { action: 1 })] {
        assert_eq!(crate::work::handler_bound_bytes_under(&op, &r), want, "{op:?}");
    }
}

/// The worst POLICY_SET at opVersion 2: a policy of 16 members signed by entry 0 and 15 NEW_SIGNER
/// entries, all passkeys at their largest proof, comes to 7,183,920 RU,
/// 7,232,160 with step 8's AccountPolicy read at its most, past maxTxWork
/// (6,000,000): any maxWork it may carry is below its bound, so step 9
/// refuses it 0x1009 naming maxWork, before execution, with no state
/// change and no charge. With that policy at most 6 NEW_SIGNER passkeys
/// fit, each 139,500 RU (135,000 sigWork and its 90 bytes of
/// Receivable).
#[test]
fn the_largest_first_policy_is_past_max_tx_work() {
    let r = rules();
    let members: Vec<PolicyMember> = (1..=16u8).map(|i| member([i; 20], MEMBER_WALLET)).collect();
    let nodes = |n: u8| (0..n).map(m).collect::<Vec<_>>();
    let mut money = nodes(16);
    money.push(all(&(0..16).collect::<Vec<u8>>()));
    let policy = WalletPolicy::from_rules(
        members,
        vec![
            (class::MONEY, money.clone()),
            (class::POLICY, money.clone()),
            (class::RECOVERY, money.clone()),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, money),
        ],
        100 * ONE,
        7,
    );
    let entry = |role: u8| crate::header::SigEntry {
        role,
        key_type: crate::passkeys::KEY_TYPE_WEBAUTHN,
        sig: vec![0; 64],
        proof: vec![0; crate::sig::WEBAUTHN_PROOF_MAX],
    };
    let bound_with = |news: usize| {
        let sigs: Vec<_> = std::iter::once(entry(crate::header::ROLE_SIGNER))
            .chain((0..news).map(|_| entry(ROLE_NEW_SIGNER)))
            .collect();
        crate::work::admission_bound(&Op::PolicySet2(policy.clone()), &sigs, &r, false).unwrap()
    };
    let with_read = |news: usize| bound_with(news) + WALLET_POLICY_READ_MAX;
    assert_eq!((bound_with(15), with_read(15)), (7_183_920, 7_232_160));
    assert_eq!(r.max_tx_work, 6_000_000);
    assert_eq!(
        crate::work::check_bound(r.max_tx_work, with_read(15)),
        Err(Reject::header(crate::codes::WORK_EXHAUSTED, 14))
    );
    assert_eq!(bound_with(1) - bound_with(0), 139_500);
    assert_eq!((0..=15).rev().find(|n| with_read(*n) <= r.max_tx_work), Some(6));
}

/// PRIVATE_GROUP_PAYER_SET reads its body
/// ("Who signs under a policy" of P61 "Private groups"): at
/// cap 0 the revoke exception, any one member that is not a helper, locked
/// or not; with a non-zero cap MONEY, a standing permission to spend. On
/// the default wallet, locked: B alone and P alone stop it at cap 0, B
/// alone is refused 0x0212 at a cap of 1, and R, a helper, is refused
/// 0x0205 at either; unlocked, P and B set a cap.
#[test]
fn private_group_payer_set_reads_its_cap() {
    let cur = rules().currency_asset;
    let set = |day_cap| {
        Op::PrivateGroupPayerSet(crate::private_groups::PrivateGroupPayerSet { g: [5; 32], day_cap, pay_until_ms: 0 })
    };
    assert_eq!(wallet_op(&set(0), 1_000, &cur), Some(WalletOp::Revoke));
    for cap in [1, ONE, u128::MAX] {
        assert_eq!(wallet_op(&set(cap), 1_000, &cur), Some(WalletOp::Money), "{cap}");
    }
    assert_eq!(fixed_class(code::PRIVATE_GROUP_PAYER_SET), None, "its body decides");
    let pol = default_wallet();
    let locked = WalletState { locked: true, ..state(&pol) };
    assert_eq!(judged(&locked, set(0), &[B]).map(|v| v.path), Ok(Path::Revoke));
    assert_eq!(judged(&locked, set(0), &[P]).map(|v| v.path), Ok(Path::Revoke));
    assert_eq!(code_of(judged(&locked, set(1), &[B])), codes::SIGNER_THRESHOLD);
    assert_eq!(judged(&state(&pol), set(1), &[P, B]).map(|v| v.path), Ok(Path::Money));
    for cap in [0, 1] {
        assert_eq!(code_of(judged(&locked, set(cap), &[R])), codes::KEY_NOT_BOUND, "{cap}");
    }
}

/// `NO_CLASS`'s reason ("Who signs under a policy"): under a rule set with
/// private groups step 5 refuses KEY_EPOCH_PROPOSAL signed with every key
/// type but 4, 0x0204 naming header field 3, the wallets' 1, 5 and 6 and a
/// session key's 2 among them, so no wallet's policy ever meets it.
#[test]
fn no_wallet_signs_key_epoch_proposal() {
    use crate::private_groups::{key_type_allowed, KeyEpochProposal, KEY_TYPE_EPOCH};
    let r = crate::private_groups::preview([1; 32]);
    assert!([1, 2, 5, 6, KEY_TYPE_EPOCH].iter().all(|k| r.key_types.contains(k)), "{:?}", r.key_types);
    let op = Op::KeyEpochProposal(KeyEpochProposal { g: [5; 32], n: 1, index: 0, entry_hash: [6; 32] });
    for kt in (0..=u8::MAX).filter(|k| *k != KEY_TYPE_EPOCH) {
        let mut a = adm(op.clone(), 0, 0);
        a.tx.header.key_type = kt;
        a.tx.header.principal = [5; 32];
        let refused = Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
        assert_eq!(crate::envelope::check_header(&a.tx, &r), refused, "keyType {kt}");
        assert!(!key_type_allowed(code::KEY_EPOCH_PROPOSAL, kt, &r), "keyType {kt}");
    }
    assert!(key_type_allowed(code::KEY_EPOCH_PROPOSAL, KEY_TYPE_EPOCH, &r));
    assert_eq!(NO_CLASS.iter().map(|(c, _)| *c).collect::<Vec<_>>(), [code::KEY_EPOCH_PROPOSAL]);
}

fn private_groups_vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../../vectors/spec/vectors-private-groups.json"))
        .expect("vectors-private-groups.json")
}

/// A vectors' body of operation `code`, decoded.
fn private_groups_op(code: u16, hex: &serde_json::Value) -> Op {
    let raw = crate::hash::unhex(hex.as_str().unwrap()).unwrap();
    let mut r = crate::schema::Reader::new(&raw);
    let name = format!("{}Body", registry().primary_type(code, 1).unwrap());
    let body = registry().decode_body(&name, &mut r).unwrap();
    r.finish().unwrap();
    Op::from_value(code, &body).unwrap()
}

/// Private groups' classes, every `walletClasses` row of
/// vectors-private-groups.json through `judge` on the default personal
/// wallet ("Who signs under a policy"): CREATE, RESTART and a PAYER_SET with
/// a non-zero cap MONEY, so P alone is refused 0x0212 and P and B pass;
/// KEY_EPOCH_COMMIT's joiner form and KEY_EPOCH_REPAIR EVERYDAY, P alone
/// refused 0x0216 while locked; a PAYER_SET at cap 0 the revoke exception,
/// any one member that is not a helper, locked or not; R, a helper, 0x0205
/// on every row. Each row's class is also the section's own reading
/// (`private_groups::wallet_class`), and its `identityClass` the identity
/// policy's (`private_groups::identity_class`, 1.30).
#[test]
fn private_groups_classes() {
    use crate::private_groups::{identity_class, wallet_class, WalletClass};
    let v = private_groups_vectors();
    let pol = default_wallet();
    let cur = rules().currency_asset;
    let mut n = 0;
    for c in v["walletClasses"].as_array().unwrap() {
        let name = c["op"].as_str().unwrap();
        let code = registry().ops().iter().find(|o| o.name == name).map(|o| o.code).unwrap();
        let op = private_groups_op(code, &c["body"]);
        let (want, section) = match c["class"].as_str().unwrap() {
            "MONEY" => (WalletOp::Money, WalletClass::Money),
            "EVERYDAY" => (WalletOp::Everyday, WalletClass::Everyday),
            "REVOKE" => (WalletOp::Revoke, WalletClass::Revoke),
            other => panic!("{other}"),
        };
        assert_eq!(wallet_op(&op, 1_000, &cur), Some(want), "{name}");
        assert_eq!(wallet_class(&op), Some(section), "{name}");
        let identity = c["identityClass"].as_str().map(|k| match k {
            "MONEY" => class::MONEY,
            other => panic!("{other}"),
        });
        assert_eq!(identity_class(&op), identity, "{name}");
        for row in c["rows"].as_array().unwrap() {
            let label = row["signers"].as_str().unwrap();
            let signers: &[[u8; 20]] = match label.trim_end_matches(", locked") {
                "P alone" => &[P],
                "P and B" => &[P, B],
                "B alone" => &[B],
                "R alone" => &[R],
                other => panic!("{other}"),
            };
            let st = WalletState { locked: label.ends_with(", locked"), ..state(&pol) };
            let want = match row["expect"].as_str().unwrap() {
                "admitted" => 0,
                hex => u16::from_str_radix(&hex[2..], 16).unwrap(),
            };
            assert_eq!(code_of(judged(&st, op.clone(), signers)), want, "{name} {label}");
            n += 1;
        }
    }
    assert_eq!(n, 30);
}

/// The three `walletReserve.stops` of vectors-private-groups.json through
/// `judge` on the default personal wallet, locked, on lane 8 (1.29's "Safety
/// transactions are never starved"): B alone stops the group, the revoke
/// exception on a lane whose STOP B meets, and the verdict counts it, so
/// the allowances are checked unless step 9 finds the stop free
/// (`private_groups::group_stop_free`, chain-exec's `safety_stop`). So the
/// first stop is admitted with W's allowance spent, and the second, the cap
/// already 0, passes `judge` and is refused 0x0214 by W's allowance. P alone
/// on lane 8 meets no POLICY, RECOVERY or STOP: 0x0212 naming header field
/// 6. chain-exec's tests/private_groups_wallet_stop.rs runs the three
/// through admission and the fee step.
#[test]
fn private_groups_stops() {
    let v = private_groups_vectors();
    let pol = default_wallet();
    let stops = v["walletReserve"]["stops"].as_array().unwrap();
    assert_eq!(stops.len(), 3);
    for stop in stops {
        let name = stop["name"].as_str().unwrap();
        let op = private_groups_op(code::PRIVATE_GROUP_PAYER_SET, &stop["body"]);
        assert_eq!(wallet_op(&op, 1_000, &rules().currency_asset), Some(WalletOp::Revoke), "{name}");
        let signers: &[[u8; 20]] = match stop["signers"].as_str().unwrap() {
            "B" => &[B],
            "P" => &[P],
            other => panic!("{other}"),
        };
        let st = WalletState { locked: stop["locked"].as_bool().unwrap(), ..state(&pol) };
        let lane = u32::try_from(stop["lane"].as_u64().unwrap()).unwrap();
        let got = judge(&st, &adm(op, lane, 0), signers, 1_000, &rules());
        let free = stop["safetyStop"].as_bool().unwrap();
        let checked: Vec<&str> =
            stop["allowancesChecked"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
        assert_eq!(checked.is_empty(), free, "{name}");
        match stop["expect"].as_str().unwrap() {
            "admitted" => {
                let v = got.unwrap();
                assert!(free && v.path == Path::Revoke && v.counts, "{name}");
            }
            "0x0214" => {
                let v = got.unwrap();
                assert!(!free && v.path == Path::Revoke && v.counts && checked == ["W"], "{name}");
            }
            "0x0212" => assert_eq!(got.map(|v| v.path), Err(Reject::header(codes::SIGNER_THRESHOLD, 6)), "{name}"),
            other => panic!("{name}: {other}"),
        }
    }
}

/// The 6529 NFT's operations under the default wallet's policy (rule
/// version 12, P61 1.22): the five its identity signs and NFT_TRANSFER and
/// NFT_BURN are MONEY, so P's key alone is refused; RECEIPT_ACCEPT with no
/// receipt fee is EVERYDAY and, like PENDING_CLAIM, passes a lock; with a
/// fee it is a payment of the fee, within the bucket for EVERYDAY's signers
/// and held by a lock.
#[test]
fn the_nfts_wallet_operations() {
    use crate::nft_ops as no;
    let cur = rules().currency_asset;
    let pol = default_wallet();
    let st = state(&pol);
    let locked = WalletState { locked: true, ..state(&pol) };
    for c in [code::COLLECTION_CREATE, code::WORK_CREATE, code::NFT_MINT, code::CREATOR_ACCEPT, code::CLASS_ADD] {
        assert_eq!(fixed_class(c), Some(WalletOp::Money), "0x{c:04X}");
        assert_eq!(code_of(judged(&st, zero_op(c, 1), &[P])), codes::SIGNER_THRESHOLD, "0x{c:04X}: one key");
        assert_eq!(judged(&st, zero_op(c, 1), &[P, B]).unwrap().path, Path::Money, "0x{c:04X}");
    }
    let send = Op::NftTransfer(no::NftTransfer { quantity: 1, ..no::NftTransfer::default() });
    let burn = Op::NftBurn(no::NftBurn { quantity: 1, ..no::NftBurn::default() });
    let take = |fee| Op::ReceiptAccept(no::ReceiptAccept { receipt_id: [5; 32], fee });
    for op in [send, burn] {
        assert_eq!(wallet_op(&op, 1_000, &cur), Some(WalletOp::Money), "{op:?}");
        assert_eq!(code_of(judged(&st, op.clone(), &[P])), codes::SIGNER_THRESHOLD, "{op:?}: one key");
        assert_eq!(judged(&st, op.clone(), &[P, B]).unwrap().path, Path::Money, "{op:?}");
        assert_eq!(judged(&locked, op.clone(), &[P, B]).unwrap().path, Path::Money, "{op:?}: locked, MONEY");
    }
    // No receipt fee: P alone, locked or not.
    assert_eq!(wallet_op(&take(0), 1_000, &cur), Some(WalletOp::Everyday));
    assert_eq!(judged(&st, take(0), &[P]).unwrap().path, Path::Everyday);
    assert_eq!(judged(&locked, take(0), &[P]).unwrap().path, Path::Everyday, "a locked wallet takes it");
    // A receipt fee: a payment, within the bucket for P alone; held by
    // the lock but for MONEY's signers; above the bucket MONEY's too.
    assert_eq!(wallet_op(&take(3 * ONE), 1_000, &cur), Some(WalletOp::Payment { amount: 3 * ONE, field: 2 }));
    let v = judged(&st, take(3 * ONE), &[P]).unwrap();
    assert_eq!((v.path, v.everyday_spend), (Path::Everyday, Some(3 * ONE)));
    assert_eq!(code_of(judged(&locked, take(3 * ONE), &[P])), WALLET_LOCKED);
    assert_eq!(judged(&locked, take(3 * ONE), &[P, B]).unwrap().path, Path::Money);
    // Above the bucket: 0x0217 naming the fee, ReceiptAcceptBody's field 2.
    assert_eq!(judged(&st, take(101 * ONE), &[P]), Err(Reject::field(OVER_DAILY_LIMIT, 2, 0)));
    assert_eq!(judged(&st, take(101 * ONE), &[P, B]).unwrap().path, Path::Money);
}

/// The messaging devices' vectors (`vectors-rv15.json`, pinned in
/// the fixture manifest).
fn device_vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../../vectors/spec/vectors-rv15.json")).expect("vectors-rv15.json")
}

/// Messaging devices' classes (P61 "Messaging devices and records",
/// "Wallet classes", the draft rules in
/// draft F), every `walletClasses` row of the two operations through
/// `judge` on the default personal wallet. MLS_DEVICE_SET is POLICY, the
/// POLICY rule ALL [P, ANY [B, R]], which a lock leaves alone: P with B,
/// locked or not; P alone or B alone refused 0x0212. MLS_DEVICE_REMOVE is
/// the revoke exception, any one member that is not a helper, locked or
/// not. R, a helper, is refused 0x0205 for each. The records' rows
/// (opTypes 0x1A01 and 0x1A02) are skipped: the records stay reserved, so
/// no row of ours runs them and they have no class here.
#[test]
fn the_messaging_devices_classes() {
    let v = device_vectors();
    let pol = default_wallet();
    let cur = rules().currency_asset;
    let op_of = |c: u16| match c {
        code::MLS_DEVICE_SET => Op::MlsDeviceSet(crate::mls_devices::MlsDeviceSet::default()),
        code::MLS_DEVICE_REMOVE => Op::MlsDeviceRemove(crate::mls_devices::MlsDeviceRemove::default()),
        other => panic!("0x{other:04X}"),
    };
    let (mut n, mut skipped) = (0, 0);
    for c in v["walletClasses"].as_array().unwrap() {
        let code = u16::from_str_radix(&c["op"].as_str().unwrap()[2..], 16).unwrap();
        if [0x1A01, 0x1A02].contains(&code) {
            assert_eq!(fixed_class(code), None, "0x{code:04X}");
            skipped += 1;
            continue;
        }
        let class = match c["class"].as_str().unwrap() {
            "POLICY" => WalletOp::Policy,
            "REVOKE" => WalletOp::Revoke,
            other => panic!("{other}"),
        };
        assert_eq!(wallet_op(&op_of(code), 1_000, &cur), Some(class), "0x{code:04X}");
        assert_eq!(fixed_class(code), Some(class), "0x{code:04X}");
        for row in c["rows"].as_array().unwrap() {
            let label = row["signers"].as_str().unwrap();
            let signers: &[[u8; 20]] = match label.trim_end_matches(", locked") {
                "P alone" => &[P],
                "P and B" => &[P, B],
                "B alone" => &[B],
                "R alone" => &[R],
                other => panic!("{other}"),
            };
            let st = WalletState { locked: label.ends_with(", locked"), ..state(&pol) };
            let want = match row["expect"].as_str().unwrap() {
                "admitted" => 0,
                hex => u16::from_str_radix(&hex[2..], 16).unwrap(),
            };
            assert_eq!(code_of(judged(&st, op_of(code), signers)), want, "0x{code:04X} {label}");
            n += 1;
        }
    }
    assert_eq!((n, skipped), (12, 2));
}

/// A grant that lists MLS_DEVICE_SET (P61 "Messaging devices and records",
/// the draft rules), every `grants`
/// case of the vectors. A row with wallet policies but no devices
/// refuses it at the grant's own
/// step 6 (0x010D, field 5, the item; `ops::check_grant`'s
/// `rules.grant_ops`), before step 9 takes any class. From row 18 it
/// admits MLS_DEVICE_SET, and MLS_DEVICE_REMOVE stays unlisted
/// (0x010D, field 5, its item). Since MLS_DEVICE_SET is not among
/// `EVERYDAY_GRANT_OPS` (1.29's default bounds leave opType 0x0210 out), a
/// grant that lists it is outside the default bounds and its class is
/// POLICY, each case's `class`.
#[test]
fn a_grant_listing_mls_device_set_is_refused_before_devices_and_policy_with_them() {
    let v = device_vectors();
    let now = v["devices"]["now"].as_u64().unwrap();
    let h = TxHeader {
        principal: [1; 32],
        key_type: 1,
        key_id: address_word(&W),
        not_before: now - 3_600_000,
        expires_at: now + 3_600_000,
        ..TxHeader::default()
    };
    let cur = crate::ids::asset_fake6529();
    let rules_of = |d: &crate::versions::Definition| {
        let mut r = rules();
        r.define(d);
        r.currency_asset = cur;
        r
    };
    let open: Vec<_> = rows().into_iter().filter(|(_, d)| d.runs(code::POLICY_SET, OP_VERSION_2)).collect();
    assert!(open.len() >= 2, "rule version 9 and the rows after it");
    assert!(!rules_of(open.first().unwrap().1).devices());
    assert!(rules_of(open.last().unwrap().1).devices());
    assert!(!EVERYDAY_GRANT_OPS.contains(&code::MLS_DEVICE_SET));
    let got = |op: &Op, r: &Rules| match op.check(&h, r) {
        Ok(()) => (0, 0),
        Err(e) => (u64::from(e.code), u64::from(e.detail)),
    };
    let cases = v["grants"].as_array().unwrap();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let raw = crate::hash::unhex(case["body"].as_str().unwrap()).unwrap();
        let mut r = crate::schema::Reader::new(&raw);
        let body = registry().decode_body("CapabilityGrantBody", &mut r).unwrap();
        r.finish().unwrap();
        let op = Op::from_value(code::CAPABILITY_GRANT, &body).unwrap();
        let Op::CapabilityGrant(g) = &op else { unreachable!() };
        let listed: Vec<String> = g.ops.iter().map(|c| format!("0x{c:04X}")).collect();
        assert_eq!(serde_json::json!(listed), case["ops"], "{name}");
        let want = case["result"].as_array().unwrap();
        let want = (want[0].as_u64().unwrap(), want[1].as_u64().unwrap());
        for (row, d) in &open {
            let rules = rules_of(d);
            assert_eq!(rules.devices(), *row >= 18, "rule version {row}");
            assert_eq!(d.grant_ops.contains(&code::MLS_DEVICE_SET), rules.devices(), "rule version {row}");
            if case["devices"] == rules.devices() {
                assert_eq!(got(&op, &rules), want, "{name}: rule version {row}");
            }
        }
        assert_eq!(case["class"], "POLICY", "{name}");
        assert!(!within_default_bounds(g, now, &cur), "{name}");
        assert_eq!(wallet_op(&op, now, &cur), Some(WalletOp::Policy), "{name}");
    }
    assert_eq!(cases.len(), 4);
    // Without devices the refusal is the grant's own: field 5's item 1.
    let first = &cases.iter().find(|c| c["devices"] == false).unwrap()["result"];
    let item_1 = Reject::field(codes::FIELD_RULE, 5, 1);
    assert_eq!(*first, serde_json::json!([item_1.code, item_1.detail]));
}

// Rule version 12's created assets under a wallet's policy.
mod created_assets;

// Rule version 12's created assets: the spec's class vectors (P61 1.18).
mod assets_classes;

// Rule version 12's 6529 NFT: the spec's class vectors (P61 1.22).
mod nft_classes;

// Rule version 14's market under a wallet's policy.
mod market;

// The spec's class vectors for the market, replayed through `judge`.
mod market_classes;

// The spec's class vectors for the 6529 NFT's content changes (rule
// version 18), replayed through `judge`.
mod content_classes;
// The spec's class vectors for rule version 13's Ethereum inputs and rule
// version 18's batch payments, replayed through `judge`.
mod rv13_classes;
// Rule version 19's pools under a wallet's policy.
mod pools;

// Rule version 19's pools: the spec's class vectors (P61 "Pools").
mod pools_classes;

// Only a complete selected rule set may classify a mixed request. In
// particular, passing a currency to the old classifier is insufficient.
fn checked_class(op: &Op, cur: &B32, e: EscrowRead) -> Option<WalletOp> {
    let legacy = wallet_op_with_escrow(op, 1_000, cur, e);
    if matches!(op, Op::MixedRequest(_)) {
        assert_eq!(legacy, None);
        let mut selected = None;
        for version in [18, 19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let mut r = Rules::v1(crate::ids::NETWORK_ID_CHAIN_1);
            for v in 1..=version.min(19) {
                r.version = v;
                r.define(crate::versions::definition(v).expect("published rule"));
                if let Some(params) = crate::versions::entry_params(v) {
                    r.apply_params(&params).unwrap();
                }
            }
            if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                r.version = version;
                r.define(crate::versions::definition(version).unwrap());
                r.currency_asset = crate::ids::asset_6529();
                r.min_tx_rule_version = version;
            }
            let want = (version >= 19).then_some(WalletOp::Everyday);
            selected = wallet_op_in(op, 1_000, &r, e);
            assert_eq!(selected, want);
            if version >= 19 {
                r.ops.retain(|&(c, _)| c != code::MIXED_REQUEST);
                assert_eq!(wallet_op_in(op, 1_000, &r, e), None);
            }
        }
        return selected;
    }
    if crate::binding_release::FORMS.contains(&(op.code(), op.version())) {
        let expected = if op.code() == crate::binding_release::OPEN { WalletOp::Money } else { WalletOp::Revoke };
        assert_eq!(legacy, Some(expected));
    }
    legacy
}
