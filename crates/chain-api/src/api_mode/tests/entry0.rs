//! From rule version 17 the envelope's Receivable check of entry 0's key,
//! when the key is not wallet W's own, costs a read, 3,700 (P61 5.4 [16];
//! 1.29 "Receivables"), whatever the operation. A draft counts it in step
//! 9's bound and in the units a merge asks, as step 9 counts it: for W's
//! own operation, an IDENTITY_MERGE and a shared account's operation.

use chain_exec::typed::AccountPolicy;
use chain_exec::wallet::{self as wallet_state, WalletRecord};
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::WalletPolicy;

use super::*;

pub(super) const X18: u128 = 1_000_000_000_000_000_000;

/// `r` with rule version 17's section (`holds::open`) when `held`.
fn with_holds(mut r: Rules, held: bool) -> Rules {
    if held {
        let mut d = Definition::of(&r);
        chain_tx::holds::open(&mut d);
        r.define(&d);
    }
    assert_eq!(r.payments_held(), held);
    r
}

/// Rule version 9's wallet rules with the merges, as chain-exec's merge
/// tests run them (`multisig_preview` with `passkeys::open`,
/// `wallet_rules::open` and `merges::open`), and rule version 17's section
/// when `held`.
pub(super) fn wallet_rule_sets(r: &Rules, held: bool) -> Rules {
    let mut r = r.clone().into_multisig_preview();
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    chain_tx::wallet_rules::open(&mut d);
    chain_tx::merges::open(&mut d);
    r.define(&d);
    r.max_merged_aliases = 8;
    with_holds(r, held)
}

/// Rule version 10's rule set as policy.rs's `views10` makes it, row 9's
/// preview with the proposals row, whose shared accounts its members'
/// own rules sign; and rule version 17's section when `held`.
pub(super) fn shared_rule_sets(r: &Rules, held: bool) -> Rules {
    let mut r = r.clone().into_row9_preview();
    let mut d = Definition::of(&r);
    chain_tx::proposals::open(&mut d);
    r.define(&d);
    assert!(r.shared_signers_by_wallet_rules());
    with_holds(r, held)
}

/// `views_of(s)` over the rule sets `rules(_, held)` makes of its
/// schedule's, with maxTxWork `most` when given.
pub(super) fn views_with(s: &State, rules: fn(&Rules, bool) -> Rules, held: bool, most: Option<u64>) -> Views {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| {
        let mut r = rules(r, held);
        if let Some(m) = most {
            r.max_tx_work = m;
        }
        r
    });
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

/// Any one of `keys` for MONEY and POLICY: a wallet's own rule, with no
/// EVERYDAY rule, so rule version 17's section holds none of its payments.
fn any_of(keys: &[[u8; 20]]) -> WalletPolicy {
    let members = keys.iter().map(|a| PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }).collect();
    let n = keys.len() as u8;
    let mut nodes: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(node::MEMBER, vec![], vec![i])).collect();
    nodes.push(PolicyNode::new(node::ANY, (0..n).collect(), vec![]));
    WalletPolicy::from_rules(members, vec![(class::MONEY, nodes.clone()), (class::POLICY, nodes)], 0, 7)
}

/// A currency payment of 1 to wallet 9 by W (`signer`) at `principal`,
/// its entry 0 signed by `key`, W's own or a member's.
pub(super) fn pay(principal: &B32, signer: &Wallet, key: &Wallet) -> J {
    json!({
        "opType": "BALANCE_TRANSFER",
        "principal": h32(principal),
        "signer": h(&signer.address()),
        "member": h(&key.address()),
        "body": { "assetId": h32(&chain_tx::ids::asset_fake6529()), "amount": "1", "recipientKind": 2,
                  "recipient": h32(&address_word(&wallet(9))), "memo": null },
    })
}

/// An IDENTITY_MERGE of identity 8 into identity 7 by its wallet `a`,
/// asking `units` units, its entry 0 signed by `key`, A's own or a
/// member's.
fn merge(a: &Wallet, key: &Wallet, units: J) -> J {
    json!({
        "opType": "0x0113",
        "principal": h32(&pid(7)),
        "signer": h(&a.address()),
        "member": h(&key.address()),
        "body": { "from": h32(&pid(8)), "keepHandle": 0, "maxUnits": units },
    })
}

/// The draft of `req`, which must be drafted.
pub(super) fn drafted(hub: &Hub, req: &J) -> J {
    let r = post(hub, "/v1/draft", req);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    r.json()["data"].clone()
}

pub(super) fn max_work(d: &J) -> u64 {
    d["fee"]["maxWork"].as_str().unwrap().parse().unwrap()
}

/// Step 9's bound as `req`'s draft counts it: its default maxWork less
/// DRAFT_WORK_MARGIN, well below maxTxWork here.
fn bound(hub: &Hub, req: &J) -> u64 {
    max_work(&drafted(hub, req)) - draft::DRAFT_WORK_MARGIN
}

/// `d`'s transaction with entry 0 signed by `key` at maxWork `max_work`,
/// signed anew: its whole bytes.
pub(super) fn signed_at(d: &J, key: &Wallet, max_work: u64) -> Vec<u8> {
    let mut whole = chain_tx::hash::unhex(d["unsigned"].as_str().unwrap()).unwrap();
    chain_tx::header::encode_signatures(&[key.entry(&ZERO32)], &mut whole);
    let mut tx = chain_tx::envelope::SignedTx::decode(&whole).unwrap();
    tx.header.max_work = max_work;
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![key.entry(&id)];
    tx.encode().unwrap()
}

/// Steps 1 to 9 of `whole` on the head's state, in the block after the
/// head, as a block runs it: its run, or `None` when it is refused. Nothing
/// is written.
fn step9(v: &Views, whole: &[u8]) -> Option<chain_exec::Executed> {
    use chain_exec::params::{Block, Env, Params};
    let slot = v.head.at.slot + 1;
    let rules = v.schedule.rules_at(slot).unwrap().clone();
    let block = Block { height: v.head.at.height + 1, time_ms: v.schedule.slot_start_ms(slot).unwrap() };
    let (a, signers) =
        chain_exec::tx::admit_signed_at(&v.head.state, whole, &rules, &block, &chain_tx::sig::Native).ok()?;
    let epochs = chain_exec::EpochClock::of(&v.schedule).expect("a schedule with an entry");
    let params = Params { epochs, ..Params::new(rules) };
    let held = held_lists();
    let env = Env { block, params: &params, tdh: &held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match chain_exec::tx::execute_signed(&v.head.state, &env, &a, &signers.cosigners).unwrap() {
        chain_exec::TxOutcome::Executed(e) => Some(e),
        chain_exec::TxOutcome::Inadmissible(_) => None,
    }
}

/// The least maxWork step 9 admits `d`'s transaction at with entry 0 signed
/// by `key`, at most the draft's own: found by bisection.
fn least(v: &Views, d: &J, key: &Wallet) -> u64 {
    let (mut lo, mut hi) = (1u64, max_work(d));
    assert!(step9(v, &signed_at(d, key, hi)).is_some(), "admitted at the draft's maxWork");
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match step9(v, &signed_at(d, key, mid)) {
            Some(_) => hi = mid,
            None => lo = mid + 1,
        }
    }
    lo
}

/// W's payment with entry 0 signed by K, a member key of W's: from rule
/// version 17 its draft counts 3,700 more than W's own key's, as step 9
/// does, and below it nothing more. With maxTxWork 3,699 past what W's own
/// key's needs, under 3,700 to spare, step 9 admits K's at no maxWork, and
/// no draft of it is made; W's own key's is drafted at maxTxWork and runs,
/// and the same transaction signed by K, which a draft without the check
/// would hand out, step 9 refuses. With maxTxWork at K's bound, K's is
/// drafted at it and runs.
#[test]
fn a_member_keys_payment_draft_counts_entry_0s_check_up_to_max_tx_work() {
    let (w, k) = (Wallet::from_seed(b"entry 0 check w"), Wallet::from_seed(b"entry 0 check k"));
    let mut s = state();
    wallet_state::put(&mut s, &w.address(), &WalletRecord::first(any_of(&[w.address(), k.address()])), false).unwrap();
    let (cur, holder) = (chain_tx::ids::asset_fake6529(), address_word(&w.address()));
    chain_exec::money::credit(&mut s, keys::HolderKind::Address, &holder, &cur, 100 * X18).unwrap();
    let hub = hub("entry0-payment");
    hub.set_views(views_with(&s, wallet_rule_sets, false, None));
    assert_eq!(bound(&hub, &pay(&ZERO32, &w, &k)), bound(&hub, &pay(&ZERO32, &w, &w)), "below rule version 17");

    hub.set_views(views_with(&s, wallet_rule_sets, true, None));
    let (dw, dk) = (drafted(&hub, &pay(&ZERO32, &w, &w)), drafted(&hub, &pay(&ZERO32, &w, &k)));
    let (bw, bk) = (max_work(&dw) - draft::DRAFT_WORK_MARGIN, max_work(&dk) - draft::DRAFT_WORK_MARGIN);
    assert_eq!(bk - bw, 3_700, "the draft's bounds, W's own key {bw}, K {bk}");
    let v = hub.views().unwrap();
    let (lw, lk) = (least(&v, &dw, &w), least(&v, &dk, &k));
    assert_eq!(lk - lw, 3_700, "step 9's least maxWork, W's own key {lw}, K {lk}");
    assert!(bw >= lw && bk >= lk, "the draft's bounds {bw} and {bk} cover step 9's {lw} and {lk}");

    let most = lk - 1;
    hub.set_views(views_with(&s, wallet_rule_sets, true, Some(most)));
    let r = post(&hub, "/v1/draft", &pay(&ZERO32, &w, &k));
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    let want = format!(
        "This transaction needs at least {bk}, more than the {most} a transaction may reserve, so it can't be \
         drafted."
    );
    assert_eq!(r.json()["error"]["message"].as_str(), Some(want.as_str()));
    let d = drafted(&hub, &pay(&ZERO32, &w, &w));
    assert_eq!(max_work(&d), most, "W's own key's, at maxTxWork");
    let v = hub.views().unwrap();
    let e = step9(&v, &signed_at(&d, &w, most)).expect("W's own key's is admitted");
    assert_eq!((e.code, e.detail), (0, 0), "W's own key's runs");
    assert!(step9(&v, &signed_at(&d, &k, most)).is_none(), "K's at the same maxWork is refused");

    hub.set_views(views_with(&s, wallet_rule_sets, true, Some(bk)));
    let d = drafted(&hub, &pay(&ZERO32, &w, &k));
    assert_eq!(max_work(&d), bk, "K's, at maxTxWork");
    let e = step9(&hub.views().unwrap(), &signed_at(&d, &k, bk)).expect("K's is admitted at its bound");
    assert_eq!((e.code, e.detail), (0, 0), "K's runs");
}

/// An IDENTITY_MERGE whose entry 0 is K, a member key of A's: from rule
/// version 17 its draft counts 3,700 more than A's own key's, and below it
/// nothing more. Its maxUnits "max" leaves room for the check: with
/// maxTxWork 3,699 past what 20 units need with A's own key, under 3,700
/// to spare, A's own key's asks 20 units and K's 19, each at maxTxWork;
/// with 3,700 to spare K's asks 20 too.
#[test]
fn a_merges_max_units_leave_room_for_entry_0s_check() {
    let (a, k) = (Wallet::from_seed(b"entry 0 check merge a"), Wallet::from_seed(b"entry 0 check merge k"));
    let theirs = [Wallet::from_seed(b"entry 0 check merge q one"), Wallet::from_seed(b"entry 0 check merge q two")];
    let mut s = state();
    identity(&mut s, &pid(7), &[a.address()], "");
    identity(&mut s, &pid(8), &[theirs[0].address(), theirs[1].address()], "");
    wallet_state::put(&mut s, &a.address(), &WalletRecord::first(any_of(&[a.address(), k.address()])), false).unwrap();
    let hub = hub("entry0-merge");
    hub.set_driver(driver(ZERO32));
    hub.set_views(views_with(&s, wallet_rule_sets, false, None));
    assert_eq!(bound(&hub, &merge(&a, &k, json!(20))), bound(&hub, &merge(&a, &a, json!(20))), "below 17");

    hub.set_views(views_with(&s, wallet_rule_sets, true, None));
    let own = bound(&hub, &merge(&a, &a, json!(20)));
    assert_eq!(bound(&hub, &merge(&a, &k, json!(20))) - own, 3_700, "20 units, K against A's own key");
    let most_units = |key: &Wallet| {
        let d = drafted(&hub, &merge(&a, key, json!("max")));
        (d["merge"]["maxUnits"].clone(), max_work(&d))
    };
    hub.set_views(views_with(&s, wallet_rule_sets, true, Some(own + 3_699)));
    assert_eq!(most_units(&a), (json!(20), own + 3_699), "A's own key");
    assert_eq!(most_units(&k), (json!(19), own + 3_699), "K, under 3,700 to spare at 20 units");
    hub.set_views(views_with(&s, wallet_rule_sets, true, Some(own + 3_700)));
    assert_eq!(most_units(&k), (json!(20), own + 3_700), "K, 3,700 to spare");
}

/// A shared account's payment whose keyId names its member W, with entry 0
/// signed by P, a member key of W's: from rule version 17 its draft counts
/// 3,700 more than W's own key's, and below it nothing more.
#[test]
fn a_shared_accounts_draft_by_a_member_key_counts_entry_0s_check() {
    const S: B32 = [0x66; 32];
    let (w, p) = (Wallet::from_seed(b"entry 0 check shared w"), Wallet::from_seed(b"entry 0 check shared p"));
    let mut s = state();
    for x in [&w, &p] {
        records::write(&mut s, &keys::receivable(&x.address()), vec![]).unwrap();
    }
    wallet_state::put(&mut s, &w.address(), &WalletRecord::first(any_of(&[w.address(), p.address()])), false).unwrap();
    let pr =
        Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 5, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
    let one = vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let member = PolicyMember { kind: MEMBER_WALLET, id: address_word(&w.address()) };
    let policy = Policy::from_rules(vec![member], vec![(class::MONEY, one.clone()), (class::POLICY, one)]);
    chain_exec::policy::put(&mut s, &S, &AccountPolicy { policy, pending: None, seq: 0 }).unwrap();
    let hub = hub("entry0-shared");
    hub.set_views(views_with(&s, shared_rule_sets, false, None));
    assert_eq!(bound(&hub, &pay(&S, &w, &p)), bound(&hub, &pay(&S, &w, &w)), "below rule version 17");
    hub.set_views(views_with(&s, shared_rule_sets, true, None));
    assert_eq!(bound(&hub, &pay(&S, &w, &p)) - bound(&hub, &pay(&S, &w, &w)), 3_700, "P against W's own key");
}
