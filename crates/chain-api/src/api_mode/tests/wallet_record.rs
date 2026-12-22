//! A wallet's own rules record that can't be read (chain-tx's
//! `wallet_record`): a draft and a submit's step 8 refuse it with the
//! chain's code and words under the strict reading, and answer 422
//! `unreadable_rules` under the rule versions before it, never a 500;
//! `GET /v1/wallets/{W}` answers 422 `unreadable_rules`; and
//! `GET /v1/policy/by-member/{a}` passes over every wallet's own record.

use chain_exec::wallet::{self as wallet_state, WalletRecord};
use chain_state::state::{StateView, StateWrite};
use chain_tx::passkeys;
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::{self as wr, WalletPolicy};

use super::*;

/// The wallet rules' rule sets, with the strict reading when `strict`.
fn views_with(s: &State, strict: bool) -> Views {
    let mut v = views_of(s, None);
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| {
        let mut r = r.clone().into_multisig_preview();
        let mut d = Definition::of(&r);
        passkeys::open(&mut d);
        wr::open(&mut d);
        if strict {
            chain_tx::wallet_record::open(&mut d);
        }
        r.define(&d);
        r
    });
    v.schedule = Arc::new(sched);
    v
}

fn w_key() -> Wallet {
    Wallet::from_seed(b"api mode wallet record")
}

/// W alone, for every class a payment reads.
fn alone(w: &[u8; 20]) -> WalletPolicy {
    let m = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    WalletPolicy::from_rules(
        vec![PolicyMember { kind: MEMBER_WALLET, id: address_word(w) }],
        vec![(class::MONEY, m()), (class::POLICY, m()), (class::EVERYDAY, m())],
        100 * 10u128.pow(18),
        7,
    )
}

/// The state with `value` at W's record.
fn planted(value: &[u8]) -> State {
    let mut s = state();
    s.set(&wallet_state::key(&w_key().address()), value.to_vec()).unwrap();
    s
}

/// A record `put` wrote, cut short; and W's policy as an identity's record,
/// schemaVersion 1.
fn unreadable_values() -> [(&'static str, Vec<u8>); 2] {
    let w = w_key().address();
    let mut s = State::new();
    wallet_state::put(&mut s, &w, &WalletRecord::first(alone(&w)), false).unwrap();
    let whole = s.get(&wallet_state::key(&w)).unwrap().unwrap();
    let v1 = typed::AccountPolicy { policy: alone(&w).policy, pending: None, seq: 0 };
    let v1 = records::encode_value(keys::family::ACCOUNT_POLICY, typed::Record::to_fields(&v1)).unwrap();
    [("cut short", whole[..whole.len() - 9].to_vec()), ("schemaVersion 1", v1)]
}

fn pay(hub: &Hub) -> Response {
    post(
        hub,
        "/v1/draft",
        &json!({
            "opType": "BALANCE_TRANSFER",
            "keyType": 1,
            "signer": h(&w_key().address()),
            "body": { "assetId": h32(&chain_tx::ids::asset_fake6529()), "amount": "1", "recipientKind": 2,
                      "recipient": h32(&address_word(&wallet(9))), "memo": null },
        }),
    )
}

fn message(r: &Response) -> String {
    r.json()["error"]["message"].as_str().unwrap_or_default().to_string()
}

#[test]
fn a_draft_and_a_submit_get_the_chains_refusal_and_never_a_500() {
    let hub = hub("wallet-record-draft");
    // W's payment drafted and signed while W has no rules.
    hub.set_views(views_with(&state(), true));
    let r = pay(&hub);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let signed = json!({ "unsigned": d["unsigned"], "signatures": [{ "role": 0, "keyType": 1, "sig": h(&w_key().sign(&tx_id)) }] });
    for (name, value) in unreadable_values() {
        // The strict reading: the block's refusal, 0x0219, with its words.
        hub.set_views(views_with(&planted(&value), true));
        for r in [pay(&hub), post(&hub, "/v1/submit", &signed)] {
            assert_eq!((r.status, r.json()["error"]["code"].clone()), (422, json!("inadmissible")), "{name}");
            let m = message(&r);
            assert!(
                m.starts_with("0x0219 WALLET_POLICY_UNREADABLE") && m.ends_with(crate::words::UNREADABLE_RULES),
                "{m}"
            );
        }
        // Before it: the block would stop, the answer is 422 with the same
        // words, never a 500.
        hub.set_views(views_with(&planted(&value), false));
        for r in [pay(&hub), post(&hub, "/v1/submit", &signed)] {
            assert_eq!((r.status, r.json()["error"]["code"].clone()), (422, json!("unreadable_rules")), "{name}");
            assert_eq!(message(&r), crate::words::UNREADABLE_RULES, "{name}");
        }
    }
    // A record longer than 4,020 bytes: 0x1009 under the strict reading.
    let w = w_key().address();
    let mut big = alone(&w);
    for _ in 0..96 {
        let v = records::encode_value_in(
            keys::family::ACCOUNT_POLICY,
            wallet_state::SCHEMA_VERSION,
            WalletRecord::first(big.clone()).to_fields(),
        )
        .unwrap();
        if v.len() > 4_020 {
            hub.set_views(views_with(&planted(&v), true));
            let r = pay(&hub);
            assert_eq!(r.status, 422);
            assert!(message(&r).starts_with("0x1009 WORK_EXHAUSTED"), "{}", message(&r));
            return;
        }
        big.policy.nodes.push(PolicyNode { class: class::STOP, op: node::MEMBER, inputs: vec![], arg: vec![0; 64] });
    }
    panic!("no record passed 4,020 bytes");
}

#[test]
fn the_wallet_read_is_422_and_the_by_member_scan_passes_over_wallets() {
    let hub = hub("wallet-record-read");
    let w = w_key().address();
    for (name, value) in unreadable_values() {
        hub.set_views(views_with(&planted(&value), true));
        let r = get(&hub, &format!("/v1/wallets/{}?at=head", h(&w)));
        assert_eq!((r.status, r.json()["error"]["code"].clone()), (422, json!("unreadable_rules")), "{name}");
        assert_eq!(message(&r), crate::words::UNREADABLE_RULES, "{name}");
        // The scan still answers. A record cut short names no one; one at
        // schemaVersion 1 reads as an account's rules, whatever its key.
        let m = ok(&hub, &format!("/v1/policy/by-member/{}?at=head", h(&w)));
        let listed = m["data"]["accounts"].as_array().map_or(usize::MAX, Vec::len);
        assert_eq!(listed, usize::from(name == "schemaVersion 1"), "{name}: {m}");
    }
    // A wallet's record `put` wrote is schemaVersion 2: the scan, which reads
    // identities' and shared accounts' records, passes over it too.
    let mut s = state();
    wallet_state::put(&mut s, &w, &WalletRecord::first(alone(&w)), false).unwrap();
    hub.set_views(views_with(&s, true));
    let m = ok(&hub, &format!("/v1/policy/by-member/{}?at=head", h(&w)));
    assert_eq!(m["data"]["accounts"], json!([]));
    assert_eq!(ok(&hub, &format!("/v1/wallets/{}?at=head", h(&w)))["data"]["seq"], 0);
}

/// The mirror case: identity X's AccountPolicy key holds a wallet's
/// schemaVersion 2 record, which an identity's reader can't take. Its rules
/// read and a co-signer's description of its transaction answer 422
/// `unreadable_rules`, never a 500.
#[test]
fn an_identitys_rules_record_that_cant_be_read_is_422() {
    let hub = hub("wallet-record-identity");
    let x: B32 = [0xa9; 32];
    let w = w_key().address();
    let mut s = state();
    identity(&mut s, &x, &[w], "");
    let mut scratch = State::new();
    wallet_state::put(&mut scratch, &w, &WalletRecord::first(alone(&w)), false).unwrap();
    let v2 = scratch.get(&wallet_state::key(&w)).unwrap().unwrap();
    s.set(&keys::account_policy(&x), v2).unwrap();
    let op = chain_tx::ops::Op::BalanceTransfer(chain_tx::ops::BalanceTransfer {
        asset_id: chain_tx::ids::asset_fake6529(),
        amount: 1,
        recipient_kind: chain_tx::ops::RECIPIENT_ADDRESS,
        recipient: address_word(&wallet(9)),
        memo: ZERO32,
    });
    let header = chain_tx::header::TxHeader {
        rule_version: 1,
        principal: x,
        key_type: 1,
        key_id: address_word(&w),
        not_before: T0,
        expires_at: T0 + 3_600_000,
        fee_mode: 3,
        max_fee: 1,
        max_work: 1_000_000,
        ..chain_tx::header::TxHeader::default()
    };
    let tx = chain_tx::envelope::SignedTx {
        network_id: NID,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let unsigned = tx.unsigned_bytes().unwrap();
    for strict in [true, false] {
        hub.set_views(views_with(&s, strict));
        let r = get(&hub, &format!("/v1/policy/{}?at=head", h32(&x)));
        assert_eq!((r.status, r.json()["error"]["code"].clone()), (422, json!("unreadable_rules")), "{strict}");
        let r = post(&hub, "/v1/describe", &json!({ "unsigned": h(&unsigned), "signatures": [] }));
        assert_eq!((r.status, r.json()["error"]["code"].clone()), (422, json!("unreadable_rules")), "{strict}");
        assert_eq!(message(&r), crate::words::UNREADABLE_RULES);
    }
}
