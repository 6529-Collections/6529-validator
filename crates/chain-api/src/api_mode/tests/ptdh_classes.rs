//! describe's classes for a wallet with its own rules acting for an
//! identity, before rule version 12's pTDH classes and with them
//! (`Rules::ptdh_classes`): the wallet's class (`rule.class`) is the one
//! step 9 judges by (`wallet_rules::wallet_op_in`, with the Escrow read an
//! escrow operation's class needs), and the identity's own check with W as
//! its one signer (`rule.principalAlone`) is step 9's, so a lending the
//! identity's MONEY rule governs from rule version 12 is refused there as
//! step 9 refuses it. The rule sets are the shared accounts row's with the
//! passkeys and the wallet rules opened, escrow opened over them, and
//! `ptdh_classes::open` for rule version 12.

use chain_exec::wallet::{self as wallet_state, WalletRecord};
use chain_tx::ops::{Op, RatingSet};
use chain_tx::passkeys::{self, KEY_TYPE_WEBAUTHN};
use chain_tx::ptdh_ops::{scope, GrantScope, PtdhGrant, PtdhGrantee, PtdhRate, PtdhRevoke};
use chain_tx::shared::{class, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::testing::Passkey;
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::{self as wr, WalletPolicy};

use super::passkeys::{agrees, body_json};
use super::*;

const ONE: u128 = 1_000_000_000_000_000_000;

/// The rule sets, rule version 12's pTDH classes or not.
fn views_at(s: &State, ptdh_classes: bool) -> Views {
    let mut v = views_of(s, None);
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| {
        let mut r = r.clone().into_multisig_preview();
        let mut d = Definition::of(&r);
        passkeys::open(&mut d);
        wr::open(&mut d);
        r.define(&d);
        let r = chain_tx::escrow::opened(r, false);
        if ptdh_classes {
            r.with_ptdh_classes()
        } else {
            r
        }
    });
    v.schedule = Arc::new(sched);
    v
}

/// W's own rules: every class by any one of `ids`.
fn any_of(ids: &[[u8; 20]]) -> WalletPolicy {
    let n = ids.len() as u8;
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(4, (0..n).collect(), vec![1]));
        nodes
    };
    let members = ids.iter().map(|a| PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }).collect();
    let classes = [class::MONEY, class::POLICY, class::RECOVERY, class::EVERYDAY];
    WalletPolicy::from_rules(members, classes.iter().map(|c| (*c, rule())).collect(), 100 * ONE, 7)
}

/// A draft of `op` for identity `p`, entry 0 W's, signed by W's member
/// passkey `member`.
fn draft(hub: &Hub, op: &Op, w: &[u8; 20], member: &[u8; 20], p: &B32) -> J {
    let req = json!({
        "opType": format!("0x{:04x}", op.code()),
        "keyType": KEY_TYPE_WEBAUTHN,
        "signer": h(w),
        "member": h(member),
        "principal": h32(p),
        "body": body_json(op),
    });
    let r = post(hub, "/v1/draft", &req);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    r.json()["data"].clone()
}

/// `POST /v1/describe` of draft `d`'s transaction, signed at entry 0 by
/// `key`.
fn describe(hub: &Hub, d: &J, key: &Passkey) -> J {
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let e = key.entry(&tx_id);
    let item = json!({ "sig": h(&e.sig), "keyType": e.key_type, "proof": h(&e.proof) });
    let req = json!({ "unsigned": d["unsigned"], "signatures": [item] });
    let r = post(hub, "/v1/describe", &req);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    r.json()["data"].clone()
}

fn grant() -> Op {
    Op::PtdhGrant(Box::new(PtdhGrant {
        scope: GrantScope { flags: scope::REP, ..GrantScope::default() },
        end_day: 0,
        grantees: vec![PtdhGrantee { kind: 1, id: [0x55; 32] }],
        amounts: vec![10],
    }))
}

fn rate() -> Op {
    let rating = RatingSet {
        matter: 1,
        target_kind: 1,
        target: [0x53; 32],
        category: [0x54; 32],
        category_name: String::new(),
        value: 5,
        prior_version: 0,
    };
    Op::PtdhRate(PtdhRate { rating, grant_id: [0x56; 32] })
}

/// Identity p of W and `others`, W with its own rules over its own key,
/// `member` and `code`, W funded; with `two_for_money`, p's own policy
/// needs every one of its wallets for MONEY and POLICY.
fn world(w: &[u8; 20], member: &[u8; 20], code: &[u8; 20], others: &[[u8; 20]], two_for_money: bool) -> (State, B32) {
    let p = pid(8);
    let mut s = state();
    let wallets: Vec<[u8; 20]> = std::iter::once(*w).chain(others.iter().copied()).collect();
    identity(&mut s, &p, &wallets, "");
    wallet_state::put(&mut s, w, &WalletRecord::first(any_of(&[*w, *member, *code])), false).unwrap();
    let cur = chain_tx::ids::asset_fake6529();
    chain_exec::money::credit(&mut s, keys::HolderKind::Address, &address_word(w), &cur, 100 * ONE).unwrap();
    if two_for_money {
        let n = wallets.len() as u8;
        let all = || {
            let mut nodes: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
            nodes.push(PolicyNode::new(4, (0..n).collect(), vec![n]));
            nodes
        };
        let members = wallets.iter().map(|a| PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }).collect();
        let rule = Policy::from_rules(members, vec![(class::MONEY, all()), (class::POLICY, all())]);
        let rec = chain_exec::typed::AccountPolicy { policy: rule, pending: None, seq: 0 };
        chain_exec::policy::put(&mut s, &p, &rec).unwrap();
    }
    (s, p)
}

/// A lending through W, for identity p whose own rules need both its
/// wallets for MONEY: before rule version 12 no rule of p governs it, and
/// W alone is p's one signer; from 12 it is MONEY, and describe's
/// `principalAlone` refuses it 0x0212 as step 9 does. Each answer agrees
/// with step 9 on the same list.
#[test]
fn describe_refuses_one_wallet_lending_under_the_identitys_money_rule_from_rule_version_12() {
    let hub = hub("describe-ptdh-lending");
    let phone = Passkey::new(b"describe ptdh lending phone", "example.com");
    let laptop = Passkey::new(b"describe ptdh lending laptop", "example.com");
    let code = Passkey::new(b"describe ptdh lending code", "example.com");
    let w = phone.address();
    let other = Wallet::from_seed(b"describe ptdh lending other wallet").address();
    let (s, p) = world(&w, &laptop.address(), &code.address(), &[other], true);
    hub.set_views(views_at(&s, false));
    let d = draft(&hub, &grant(), &w, &laptop.address(), &p);
    let before = describe(&hub, &d, &laptop);
    let alone = |r: &J| (r["rule"]["principalAlone"]["ok"].clone(), r["rule"]["principalAlone"]["code"].clone());
    assert_eq!(before["rule"]["kind"], json!("wallet"));
    assert_eq!(alone(&before), (json!(true), J::Null));
    agrees(&hub, &d["unsigned"], &before);
    hub.set_views(views_at(&s, true));
    let from_12 = describe(&hub, &d, &laptop);
    assert_eq!(alone(&from_12), (json!(false), json!("0x0212")));
    assert_eq!(from_12["complete"], false);
    agrees(&hub, &d["unsigned"], &from_12);
}

/// describe's class for W is the one step 9 judges by: PTDH_REVOKE a
/// revoke and PTDH_RATE EVERYDAY from rule version 12, POLICY before; and
/// an escrow refund to W's own address EVERYDAY under both, its Escrow
/// read as step 9 reads it.
#[test]
fn describe_gives_a_wallets_class_as_step_9_judges_it() {
    let hub = hub("describe-ptdh-wallet-class");
    let phone = Passkey::new(b"describe ptdh class phone", "example.com");
    let laptop = Passkey::new(b"describe ptdh class laptop", "example.com");
    let code = Passkey::new(b"describe ptdh class code", "example.com");
    let w = phone.address();
    let (mut s, p) = world(&w, &laptop.address(), &code.address(), &[], false);
    let id = [0x5e; 32];
    let escrow = chain_exec::typed::Escrow {
        template: 1,
        funder: w,
        controller_kind: 2,
        controller: address_word(&[0x44; 20]),
        asset_id: chain_tx::ids::asset_fake6529(),
        target: 50 * ONE,
        status: 1,
        deadline: T0 + 30 * 86_400_000,
        refund_to: w,
        ..chain_exec::typed::Escrow::default()
    };
    chain_exec::typed::put(&mut s, &keys::escrow(&id), &escrow).unwrap();
    let revoke = Op::PtdhRevoke(PtdhRevoke { grant_ids: vec![[0x56; 32]] });
    let refund = Op::EscrowRefund(chain_tx::escrow::EscrowRefund { escrow_id: id });
    for (ptdh_classes, op, want) in [
        (false, &revoke, "policy"),
        (true, &revoke, "revoke"),
        (false, &rate(), "policy"),
        (true, &rate(), "everyday"),
        (false, &refund, "everyday"),
        (true, &refund, "everyday"),
    ] {
        hub.set_views(views_at(&s, ptdh_classes));
        let d = draft(&hub, op, &w, &laptop.address(), &p);
        let r = describe(&hub, &d, &laptop);
        assert_eq!(r["rule"]["class"], json!(want), "0x{:04x}, pTDH classes {ptdh_classes}", op.code());
    }
}
