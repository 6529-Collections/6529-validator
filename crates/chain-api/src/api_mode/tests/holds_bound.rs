//! From rule version 17 step 9's bound counts the delayed large payments'
//! section (P61 1.29, its prices in 5.4): a payment of wallet W under
//! MONEY, a tipped transaction of W's, a tipped stop of a recovery, and a
//! tip whose charge falls on the wallet that pays a shared account's fee.
//! A draft counts each term at its most, so its bound covers step 9's,
//! and the bound less the term, a draft's without it, is under step 9's:
//! at that maxTxWork it hands out a transaction step 9 refuses.

use chain_exec::typed::{AccountPolicy, PendingStarters};
use chain_exec::wallet::{self as wallet_state, WalletPending, WalletRecord};
use chain_tx::ops::{Op, PolicyCancel, CANCEL_RECOVERY};
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::wallet_rules::{RecoveryStart2, WalletPolicy};

use super::entry0::{drafted, max_work, pay, shared_rule_sets, signed_at, views_with, wallet_rule_sets, X18};
use super::*;

/// W's own rule with an EVERYDAY rule, so the section holds W: W's own key
/// meets MONEY, POLICY and EVERYDAY; B meets STOP alone; R, a helper,
/// RECOVERY. A daily limit of 100.
fn held_policy(w: &[u8; 20], b: &[u8; 20], r: &[u8; 20]) -> WalletPolicy {
    let m = |i: u8| vec![PolicyNode::new(node::MEMBER, vec![], vec![i])];
    let members = vec![
        PolicyMember { kind: MEMBER_WALLET, id: address_word(w) },
        PolicyMember { kind: MEMBER_WALLET, id: address_word(b) },
        PolicyMember { kind: MEMBER_HELPER, id: address_word(r) },
    ];
    let rules = vec![
        (class::MONEY, m(0)),
        (class::POLICY, m(0)),
        (class::EVERYDAY, m(0)),
        (class::STOP, m(1)),
        (class::RECOVERY, m(2)),
    ];
    WalletPolicy::from_rules(members, rules, 100 * X18, 7)
}

/// W, B and R of `held_policy`, from `seed`.
fn keys_of(seed: &str) -> [Wallet; 3] {
    ["w", "b", "r"].map(|k| Wallet::from_seed(format!("{seed} {k}").as_bytes()))
}

/// The head's state with W's rule in force and 100 in W, each key's
/// Receivable written.
fn held_state([w, b, r]: &[Wallet; 3]) -> State {
    let mut s = state();
    for x in [w, b, r] {
        records::write(&mut s, &keys::receivable(&x.address()), vec![]).unwrap();
    }
    let rec = WalletRecord::first(held_policy(&w.address(), &b.address(), &r.address()));
    wallet_state::put(&mut s, &w.address(), &rec, false).unwrap();
    let (cur, holder) = (chain_tx::ids::asset_fake6529(), address_word(&w.address()));
    chain_exec::money::credit(&mut s, keys::HolderKind::Address, &holder, &cur, 100 * X18).unwrap();
    s
}

/// The rule set's stateRuPerByte at the next slot.
fn rate(v: &Views) -> u64 {
    u64::from(v.schedule.rules_at(v.head.at.slot + 1).unwrap().state_ru_per_byte)
}

/// Steps 1 to 10 of `whole` on the head's state, in the block after the
/// head, with fee coverage as a block runs it (`tx::execute_charged`, at
/// the rule set's floor base fees): its run, or `None` when it is refused.
/// Nothing is written.
fn run(v: &Views, whole: &[u8]) -> Option<chain_exec::Executed> {
    use chain_exec::params::{Block, Env, Params};
    let slot = v.head.at.slot + 1;
    let rules = v.schedule.rules_at(slot).unwrap().clone();
    let block = Block { height: v.head.at.height + 1, time_ms: v.schedule.slot_start_ms(slot).unwrap() };
    let (a, signers) =
        chain_exec::tx::admit_signed_at(&v.head.state, whole, &rules, &block, &chain_tx::sig::Native).ok()?;
    let fee_rules = chain_node::read::fee_rules_of(&rules).unwrap();
    let base_fees = crate::fees::floors(&fee_rules);
    let fees =
        chain_exec::fees::BlockFees { fee_rules: &fee_rules, base_fees, ru_so_far: 0, proposer: (ZERO32, ZERO32) };
    let step = chain_exec::fees::FeeStep::new(&fees, signers.fee_allowance, &rules);
    let epochs = chain_exec::EpochClock::of(&v.schedule).expect("a schedule with an entry");
    let params = Params { epochs, ..Params::new(rules.clone()) };
    let held = held_lists();
    let env = Env { block, params: &params, tdh: &held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match chain_exec::tx::execute_charged(&v.head.state, &env, &a, &signers.cosigners, &step).unwrap() {
        chain_exec::TxOutcome::Executed(e) => Some(e),
        chain_exec::TxOutcome::Inadmissible(_) => None,
    }
}

/// The least maxWork `run` admits `d`'s transaction at with entry 0
/// signed by `key`, at most the draft's own: found by bisection.
fn least(v: &Views, d: &J, key: &Wallet) -> u64 {
    let (mut lo, mut hi) = (1u64, max_work(d));
    assert!(run(v, &signed_at(d, key, hi)).is_some(), "admitted at the draft's maxWork");
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match run(v, &signed_at(d, key, mid)) {
            Some(_) => hi = mid,
            None => lo = mid + 1,
        }
    }
    lo
}

/// `req`'s draft over `s` under `rules` with the section open, entry 0
/// signed by `key`, and the section's term in step 9's bound, `term` of the
/// draft and the rate: the draft's bound covers step 9's least maxWork L,
/// and the bound less the term is under L. With maxTxWork L - 1 no draft is
/// made, and the transaction a draft without the term hands out there,
/// at maxWork L - 1, step 9 refuses; with maxTxWork at the bound it is
/// drafted at it and runs.
fn covered(name: &str, s: &State, rules: fn(&Rules, bool) -> Rules, req: &J, key: &Wallet, term: fn(&J, u64) -> u64) {
    let hub = hub(name);
    hub.set_views(views_with(s, rules, true, None));
    let d = drafted(&hub, req);
    let bound = max_work(&d) - draft::DRAFT_WORK_MARGIN;
    let v = hub.views().unwrap();
    let (l, t) = (least(&v, &d, key), term(&d, rate(&v)));
    assert!(bound >= l, "the draft's bound {bound} covers step 9's least maxWork {l}");
    assert!(bound - t < l, "less the term {t}, the bound {bound} is under step 9's least maxWork {l}");

    let most = l - 1;
    hub.set_views(views_with(s, rules, true, Some(most)));
    let r = post(&hub, "/v1/draft", req);
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    let want = format!(
        "This transaction needs at least {bound}, more than the {most} a transaction may reserve, so it can't be \
         drafted."
    );
    assert_eq!(r.json()["error"]["message"].as_str(), Some(want.as_str()));
    assert!(run(&hub.views().unwrap(), &signed_at(&d, key, most)).is_none(), "refused at maxWork {most}");

    hub.set_views(views_with(s, rules, true, Some(bound)));
    let d = drafted(&hub, req);
    assert_eq!(max_work(&d), bound, "drafted at maxTxWork");
    let e = run(&hub.views().unwrap(), &signed_at(&d, key, bound)).expect("admitted at the draft's bound");
    assert_eq!((e.code, e.detail), (0, 0), "it runs");
}

/// A tip of 1 RU's price a RU, on `req`.
fn tipped(mut req: J) -> J {
    req["tipPerRu"] = json!("1");
    req
}

/// W's payment, signed by W's own key, which meets MONEY: from rule
/// version 17 step 9's bound adds a payment of W under MONEY (5.4's table):
/// two reads, `stampWork` at its most and `holdIdWork` at the body's
/// length, and MoneySpend's and HeldPayments' bytes.
#[test]
fn a_payments_draft_counts_the_sections_payment_work() {
    let k = keys_of("held payment");
    covered("holds-payment", &held_state(&k), wallet_rule_sets, &pay(&ZERO32, &k[0], &k[0]), &k[0], |d, rate| {
        let mut whole = chain_tx::hash::unhex(d["unsigned"].as_str().unwrap()).unwrap();
        chain_tx::header::encode_signatures(&[], &mut whole);
        let tx = chain_tx::envelope::SignedTx::decode(&whole).unwrap();
        let len = tx.body_bytes().unwrap().len() as u64;
        chain_tx::holds::payment_work(chain_tx::holds::STAMP_WORK_MOST, len)
            + chain_tx::holds::PAYMENT_STATE_BYTES * rate
    });
}

/// W's tipped WALLET_LOCK, signed by W's own key, which meets MONEY: from
/// rule version 17 step 9's bound adds a tipped transaction of W under
/// MONEY that is no payment (5.4's table): MoneySpend's read and its bytes.
#[test]
fn a_tipped_locks_draft_counts_the_tips_read_and_bytes() {
    let k = keys_of("held tipped lock");
    let req = tipped(json!({
        "opType": "WALLET_LOCK", "principal": h32(&ZERO32), "signer": h(&k[0].address()),
        "member": h(&k[0].address()), "body": { "action": 1 },
    }));
    covered("holds-tip", &held_state(&k), wallet_rule_sets, &req, &k[0], |_, rate| {
        chain_tx::work::COLD_PRESENT_READ + chain_tx::holds::MONEY_SPEND_STATE_BYTES * rate
    });
}

/// B's tipped stop of W's pending recovery at nonceLane 8, which R started: B
/// meets STOP, not MONEY, so the tip counts in the safety bucket, and from
/// rule version 17 step 9's bound adds a tipped stop of a recovery (5.4's
/// table): PendingStarters' read, MoneySpend's read and its bytes.
#[test]
fn a_tipped_recovery_stops_draft_counts_both_reads() {
    let k = keys_of("held recovery stop");
    let mut s = held_state(&k);
    let w = k[0].address();
    let applies_at_ms = views_of(&s, None).head.at.time_ms + 6 * 86_400_000;
    let mut rec = wallet_state::record(&s, &w).unwrap().unwrap();
    rec.pending = Some(WalletPending { kind: 2, policy: rec.policy.clone(), applies_at_ms });
    wallet_state::put(&mut s, &w, &rec, false).unwrap();
    let starters = PendingStarters { applies_at_ms, starters: vec![k[2].address()] };
    typed::put(&mut s, &keys::pending_starters(&address_word(&w)), &starters).unwrap();
    let stop = Op::PolicyCancel(PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 });
    let req = tipped(json!({
        "opType": "POLICY_CANCEL", "principal": h32(&ZERO32), "signer": h(&w), "member": h(&k[1].address()),
        "nonceLane": 8, "body": super::passkeys::body_json(&stop),
    }));
    covered("holds-stop", &s, wallet_rule_sets, &req, &k[1], |_, rate| {
        2 * chain_tx::work::COLD_PRESENT_READ + chain_tx::holds::MONEY_SPEND_STATE_BYTES * rate
    });
}

/// R's RECOVERY_START at opVersion 2, R a helper whose rule is RECOVERY:
/// from rule version 17 the handler writes W's PendingStarters naming R,
/// and step 9's bound adds its bytes, 114 and 20 for the one starter (5.4's
/// table, the RECOVERY_START row). The draft counts them, and against the
/// same draft with the section closed its maxWork rises by exactly
/// (114 + 20) x the rate and entry 0's Receivable check, R's key not being
/// W's own.
#[test]
fn a_helper_started_recoverys_draft_counts_its_starters() {
    let k = keys_of("held recovery start");
    let s = held_state(&k);
    let (w, r) = (k[0].address(), k[2].address());
    let mut next = held_policy(&w, &k[1].address(), &r);
    next.daily_limit = 50 * X18;
    let start = Op::RecoveryStart2(RecoveryStart2 { policy: next, starters: 1 << 2 });
    let req = json!({
        "opType": "RECOVERY_START", "opVersion": 2, "principal": h32(&ZERO32), "signer": h(&w), "member": h(&r),
        "body": super::passkeys::body_json(&start),
    });
    covered("holds-recovery", &s, wallet_rule_sets, &req, &k[2], |_, rate| (114 + 20) * rate);
    let drafted_at = |name: &str, held: bool| {
        let hub = hub(name);
        hub.set_views(views_with(&s, wallet_rule_sets, held, None));
        (max_work(&drafted(&hub, &req)), rate(&hub.views().unwrap()))
    };
    let ((open, rate), (closed, _)) =
        (drafted_at("holds-recovery-open", true), drafted_at("holds-recovery-closed", false));
    assert_eq!(open - closed, chain_tx::work::COLD_PRESENT_READ + (114 + 20) * rate);
}

/// A tipped payment of shared account S, signed by its member W's own key,
/// with S short of its fee: the fee falls on W, whose rule has an EVERYDAY
/// rule, so the tip counts in W's window, and from rule version 17 step
/// 9's bound adds its read and MoneySpend's bytes.
#[test]
fn a_shared_accounts_tipped_draft_counts_the_tip_on_its_members_wallet() {
    const S: B32 = [0x67; 32];
    let k = keys_of("held shared tip");
    let mut s = held_state(&k);
    let pr =
        Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 5, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
    let one = vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let member = PolicyMember { kind: MEMBER_WALLET, id: address_word(&k[0].address()) };
    let policy = Policy::from_rules(vec![member], vec![(class::MONEY, one.clone()), (class::POLICY, one)]);
    chain_exec::policy::put(&mut s, &S, &AccountPolicy { policy, pending: None, seq: 0 }).unwrap();
    // The 1 S pays and nothing for its fee.
    chain_exec::money::credit(&mut s, keys::HolderKind::Principal, &S, &chain_tx::ids::asset_fake6529(), 1).unwrap();
    covered("holds-shared", &s, shared_rule_sets, &tipped(pay(&S, &k[0], &k[0])), &k[0], |_, rate| {
        chain_tx::work::COLD_PRESENT_READ + chain_tx::holds::MONEY_SPEND_STATE_BYTES * rate
    });
}
