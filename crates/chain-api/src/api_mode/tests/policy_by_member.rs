//! `GET /v1/policy/by-member/{address}` beside a wallet's own rules: rule
//! version 9's wallet rules keep a wallet's rules in the same family as an
//! account's, at schemaVersion 2 and the wallet's address word. The scan
//! passes over them and lists the accounts whose schemaVersion 1 rules
//! name the wallet, as it did before any wallet had rules.

use chain_exec::typed::AccountPolicy;
use chain_exec::wallet::{self as wallet_state, WalletRecord};
use chain_state::state::StateView;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
use chain_tx::wallet_rules::WalletPolicy;

use super::*;

const S_ID: B32 = [0x5e; 32];

fn wallets() -> [Wallet; 2] {
    [Wallet::from_seed(b"by-member route a"), Wallet::from_seed(b"by-member route b")]
}

/// Both of `ws`, for MONEY and POLICY.
fn both(ws: &[[u8; 20]]) -> (Vec<PolicyMember>, Vec<(u8, Vec<PolicyNode>)>) {
    let members = ws.iter().map(|a| PolicyMember { kind: 1, id: address_word(a) }).collect();
    let n = ws.len() as u8;
    let all = || {
        let mut v: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(node::MEMBER, vec![], vec![i])).collect();
        v.push(PolicyNode::new(node::ALL, (0..n).collect(), vec![]));
        v
    };
    (members, vec![(class::MONEY, all()), (class::POLICY, all())])
}

/// Shared account S of a and b, its rules at schemaVersion 1; wallet a's
/// own rules, naming a and b, at schemaVersion 2; both wallets proven.
fn with_wallet_rules() -> State {
    let mut s = state();
    let ws: Vec<[u8; 20]> = wallets().iter().map(Wallet::address).collect();
    for w in &ws {
        records::write(&mut s, &keys::receivable(w), vec![]).unwrap();
    }
    let pr =
        Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 5, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S_ID), &pr).unwrap();
    let (members, rules) = both(&ws);
    let shared = AccountPolicy { policy: Policy::from_rules(members, rules), pending: None, seq: 0 };
    chain_exec::policy::put(&mut s, &S_ID, &shared).unwrap();
    let (members, rules) = both(&ws);
    let own = WalletPolicy::from_rules(members, rules, 100 * 10u128.pow(18), 7);
    wallet_state::put(&mut s, &ws[0], &WalletRecord::first(own), false).unwrap();
    s
}

#[test]
fn the_accounts_that_name_a_wallet_read_past_a_wallets_own_rules() {
    let s = with_wallet_rules();
    let [a, b] = wallets();
    // The control: a's own rules are schemaVersion 2, which the
    // schemaVersion 1 decode refuses, and the scan meets them before S's.
    let own = s.get(&wallet_state::key(&a.address())).unwrap().unwrap();
    assert_eq!(records::schema_version_of(&own), Some(2));
    assert!(records::decode_value(keys::family::ACCOUNT_POLICY, &own).is_err(), "the old decode refuses it");
    assert!(wallet_state::key(&a.address()) < keys::account_policy(&S_ID));
    let hub = hub("policy-by-member-wallet-rules");
    hub.set_views(views_of(&s, None));
    for w in [&a, &b] {
        let r = get(&hub, &format!("/v1/policy/by-member/{}?at=head", h(&w.address())));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let m = r.json()["data"].clone();
        assert_eq!(m["proven"], true);
        assert_eq!(
            m["accounts"],
            json!([{ "account": h32(&S_ID), "kind": "shared", "handle": null, "member": true, "inWaitingChange": false, "classes": ["money", "policy"] }]),
            "S alone: a wallet's own rules are no account's"
        );
    }
}
