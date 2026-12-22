//! Rule version 9's reads under the shared accounts row's preview rule set
//! (`Rules::into_multisig_preview`): an account's signing rules, a shared
//! account, the accounts that name a wallet, and `POST /v1/describe`, a
//! co-signer's reading of a request from its bytes alone: a 2-of-3
//! transfer from a shared account (its nonce from the account's own
//! namespace), each signature placed by what it recovers to, the third
//! one past the rule, a stranger's, the list a submit takes passing steps
//! 1 to 8, another network's bytes; and an identity's first rules, which
//! every wallet signs.

use chain_exec::typed::{AccountPolicy, Nonce};
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};

use super::*;

const S_ID: B32 = [0x5e; 32];
const X_ID: B32 = [0xa7; 32];

fn wallets() -> [Wallet; 3] {
    [Wallet::from_seed(b"policy route a"), Wallet::from_seed(b"policy route b"), Wallet::from_seed(b"policy route c")]
}

pub(super) fn k_of(k: u8, n: u8) -> Vec<PolicyNode> {
    let mut v: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(node::MEMBER, vec![], vec![i])).collect();
    v.push(PolicyNode::new(node::AT_LEAST, (0..n).collect(), vec![k]));
    v
}

fn two_of(ws: &[[u8; 20]]) -> Policy {
    let members = ws.iter().map(|a| PolicyMember { kind: 1, id: address_word(a) }).collect();
    let n = ws.len() as u8;
    Policy::from_rules(members, vec![(class::MONEY, k_of(2, n)), (class::POLICY, k_of(2, n))])
}

/// The base state, identity X of a, b and c with no rules, and shared
/// account S of a, b and c under 2 of 3; every wallet proven.
fn policy_state() -> State {
    let mut s = state();
    let ws: Vec<[u8; 20]> = wallets().iter().map(Wallet::address).collect();
    identity(&mut s, &X_ID, &ws, "");
    for w in &ws {
        records::write(&mut s, &keys::receivable(w), vec![]).unwrap();
    }
    let pr =
        Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 5, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S_ID), &pr).unwrap();
    chain_exec::policy::put(&mut s, &S_ID, &AccountPolicy { policy: two_of(&ws), pending: None, seq: 0 }).unwrap();
    s
}

fn views9(s: &State) -> Views {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|r| r.clone().into_multisig_preview());
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

/// `views9`'s with proposals, as row 10 opens them: E29's rule on.
fn views10_e29(s: &State) -> Views {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| {
        let mut r = r.clone().into_multisig_preview();
        let mut d = chain_tx::versions::Definition::of(&r);
        d.ops.push((chain_tx::ops::code::PROPOSAL_CREATE, 1));
        r.define(&d);
        r
    });
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

fn hub9(name: &str, s: &State) -> Arc<Hub> {
    let hub = Hub::open(&dir(name)).unwrap();
    hub.set_views(views9(s));
    hub
}

fn describe(hub: &Hub, unsigned: &J, sigs: &[[u8; 65]]) -> J {
    let list: Vec<J> = sigs.iter().map(|s| json!({ "sig": h(s) })).collect();
    let r = post(hub, "/v1/describe", &json!({ "unsigned": unsigned, "signatures": list }));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    r.json()["data"].clone()
}

#[test]
fn a_shared_accounts_rules_read_with_its_balance_and_the_accounts_that_name_a_wallet() {
    let hub = hub9("policy-reads", &policy_state());
    let [a, ..] = wallets();
    let p = ok(&hub, &format!("/v1/policy/{}?at=head", h32(&S_ID)))["data"].clone();
    assert_eq!(p["kind"], "shared");
    assert_eq!(p["seq"], "0");
    assert_eq!(p["pending"], J::Null);
    assert_eq!(p["policy"]["members"][0]["address"], h(&a.address()));
    assert_eq!(p["policy"]["rules"][0]["class"], "money");
    assert_eq!(p["policy"]["rules"][0]["tree"]["op"], "atLeast");
    assert_eq!(
        (p["policy"]["rules"][0]["fewest"].clone(), p["policy"]["rules"][0]["most"].clone()),
        (json!(2), json!(2))
    );
    assert_eq!(p["policy"]["recovery"], false);
    let sh = ok(&hub, &format!("/v1/shared/{}?at=head", h32(&S_ID)))["data"].clone();
    assert_eq!(sh["balance"]["available"], "0");
    assert_eq!(sh["nextNonce"], "0");
    assert_eq!(sh["createdHeight"], 5);
    // an identity is no shared account
    assert_eq!(get(&hub, &format!("/v1/shared/{}?at=head", h32(&X_ID))).status, 404);
    // X has no rules; its wallets, each proven
    let x = ok(&hub, &format!("/v1/policy/{}?at=head", h32(&X_ID)))["data"].clone();
    assert_eq!((x["kind"].clone(), x["policy"].clone()), (json!("identity"), J::Null));
    assert_eq!(x["wallets"].as_array().unwrap().len(), 3);
    assert_eq!(x["wallets"][0]["proven"], true);
    let m = ok(&hub, &format!("/v1/policy/by-member/{}?at=head", h(&a.address())))["data"].clone();
    assert_eq!((m["proven"].clone(), m["boundTo"].clone()), (json!(true), json!(h32(&X_ID))));
    assert_eq!(
        m["accounts"],
        json!([{ "account": h32(&S_ID), "kind": "shared", "handle": null, "member": true, "inWaitingChange": false, "classes": ["money", "policy"] }])
    );
    assert_eq!(get(&hub, &format!("/v1/policy/{}?at=head", h32(&[9; 32]))).status, 404);
    // what a form asks of a wallet, with no scan of the rules
    let w = ok(&hub, &format!("/v1/policy/wallet/{}?at=head", h(&a.address())))["data"].clone();
    assert_eq!(w, json!({ "wallet": h(&a.address()), "proven": true, "boundTo": h32(&X_ID) }));
    let never = ok(&hub, &format!("/v1/policy/wallet/{}?at=head", h(&wallet(7))))["data"].clone();
    assert_eq!((never["proven"].clone(), never["boundTo"].clone()), (json!(false), J::Null));
    // the waits and the day's fee allowance, the chain's own figures
    let ops = ok(&hub, "/v1/ops")["data"].clone();
    let r9 = views9(&policy_state()).schedule.rules_at(1).unwrap().clone();
    assert_eq!(ops["policyDelayMs"], json!(r9.policy_delay_ms.to_string()));
    assert_eq!(ops["recoveryDelayMs"], json!(r9.recovery_delay_ms.to_string()));
    assert_eq!(ops["policyFeePerDay"], json!(r9.policy_fee_per_day.to_string()));
}

#[test]
fn a_two_of_three_transfer_reads_who_signed_and_refuses_a_third() {
    let mut s = policy_state();
    // Another transfer of S went first: its namespace is (S, 0, lane 0),
    // whoever signed it, so the draft takes the next number there.
    typed::put(&mut s, &keys::nonce(&S_ID, &ZERO32, 0), &Nonce { next: 3 }).unwrap();
    let hub = hub9("policy-describe", &s);
    let [a, b, c] = wallets();
    let to = wallet(9);
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "BALANCE_TRANSFER",
            "principal": h32(&S_ID),
            "signer": h(&a.address()),
            "cosigners": [h(&b.address())],
            "validForMs": 23 * 3_600_000u64,
            "body": { "assetId": h32(&chain_tx::ids::asset_fake6529()), "amount": "1000", "recipientKind": 2, "recipient": h32(&address_word(&to)), "memo": h32(&ZERO32) },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    assert_eq!(d["envelope"]["header"]["nonce"], "3", "the account's own namespace");
    // S holds nothing: entry 0's wallet pays
    assert_eq!(d["feePayer"], json!({ "kind": "wallet", "account": h(&a.address()) }));
    let unsigned = d["unsigned"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let (sa, sb, sc) = (a.sign(&tx_id), b.sign(&tx_id), c.sign(&tx_id));

    let none = describe(&hub, &unsigned, &[]);
    assert_eq!(none["txId"], d["txId"]);
    assert_eq!(none["typedData"], d["typedData"]);
    assert_eq!(none["opName"], "BALANCE_TRANSFER");
    assert_eq!((none["principal"]["kind"].clone(), none["entry0"].clone()), (json!("shared"), json!(h(&a.address()))));
    let rule = &none["rule"];
    assert_eq!(
        (rule["kind"].clone(), rule["class"].clone(), rule["entry0Member"].clone()),
        (json!("rule"), json!("money"), json!(true))
    );
    assert_eq!(rule["fewestMore"], 2);
    assert!(rule["members"].as_array().unwrap().iter().all(|m| m["helps"] == true));
    assert_eq!((none["complete"].clone(), none["ready"].clone()), (json!(false), json!(false)));
    assert_eq!(none["nonce"]["state"], "ready");
    assert_eq!(none["window"]["state"], "open");
    assert!(none["room"].as_u64().unwrap() >= 1, "maxWork holds a co-signer: {}", none["room"]);
    assert_eq!(none["effect"]["kind"], "transfer");

    let one = describe(&hub, &unsigned, &[sa]);
    assert_eq!(
        one["signatures"][0],
        json!({ "address": h(&a.address()), "keyType": 1, "role": 0, "ok": true, "problem": null,
                "wallet": h(&a.address()) })
    );
    assert_eq!(one["rule"]["fewestMore"], 1);
    assert_eq!(
        (one["rule"]["members"][1]["helps"].clone(), one["rule"]["members"][2]["helps"].clone()),
        (json!(true), json!(true))
    );

    // A and B: met by the minimal-set rule, ready, and C no longer helps
    let two = describe(&hub, &unsigned, &[sa, sb]);
    assert_eq!(
        (two["complete"].clone(), two["ready"].clone(), two["workOk"].clone()),
        (json!(true), json!(true), json!(true))
    );
    assert_eq!(two["rule"]["members"][2]["helps"], false);
    let submit = two["submit"].clone();
    assert_eq!(
        submit.as_array().unwrap().iter().map(|e| e["role"].clone()).collect::<Vec<_>>(),
        vec![json!(0), json!(2)]
    );
    // the list as given passes steps 1 to 8 here
    let req = json!({ "unsigned": unsigned, "signatures": submit });
    let bytes = draft::signed_bytes(req.as_object().unwrap()).unwrap();
    assert!(
        draft::precheck(&views9(&s), &bytes).is_ok(),
        "{:?}",
        draft::precheck(&views9(&s), &bytes).err().map(|e| e.message)
    );
    // B's signature given first: placed by whose it is
    assert_eq!(describe(&hub, &unsigned, &[sb, sa])["submit"], submit);
    // a record's details: who signed, by role
    let signed = chain_tx::envelope::SignedTx::decode(&bytes).unwrap();
    let details = super::super::policy::tx_details(&signed);
    assert_eq!(
        details["signers"],
        json!([{ "role": 0, "keyType": 1, "address": h(&a.address()) }, { "role": 2, "keyType": 1, "address": h(&b.address()) }])
    );
    assert_eq!(details["fields"], J::Null, "a transfer's own fields are the explorer's");

    // C as well (codes joined from two members who signed apart): three is
    // more than 2 of 3 needs (0x0212), so it goes with A and one other, the
    // third left out
    let three = describe(&hub, &unsigned, &[sa, sb, sc]);
    assert_eq!((three["complete"].clone(), three["rule"]["canComplete"].clone()), (json!(true), json!(true)));
    assert_eq!(three["rule"]["leftOut"].as_array().unwrap().len(), 1);
    assert_eq!(three["submit"].as_array().unwrap().len(), 2);
    assert_eq!(three["submit"][0]["sig"], json!(h(&sa)));
    assert!(three["rule"]["members"].as_array().unwrap().iter().all(|m| m["helps"] == false));
    // a stranger's signature counts for nothing; a doubled one once
    let stranger = Wallet::from_seed(b"policy route stranger").sign(&tx_id);
    let odd = describe(&hub, &unsigned, &[sa, stranger, sa]);
    assert_eq!(odd["signatures"][1]["problem"], "not_member");
    assert_eq!(odd["signatures"][2]["problem"], "twice");
    assert_eq!(odd["rule"]["fewestMore"], 1);
    // a signature over other bytes recovers to someone else
    let other = a.sign(&[0x44; 32]);
    assert_eq!(describe(&hub, &unsigned, &[other])["signatures"][0]["ok"], false);

    // the number used meanwhile: void
    let mut later = s.fork();
    typed::put(&mut later, &keys::nonce(&S_ID, &ZERO32, 0), &Nonce { next: 4 }).unwrap();
    hub.set_views(views9(&later));
    assert_eq!(describe(&hub, &unsigned, &[sa, sb])["nonce"]["state"], "used");
    assert_eq!(describe(&hub, &unsigned, &[sa, sb])["ready"], false);
    // S with money of its own pays from its balance, named as a shared
    // account's
    let mut funded = s.fork();
    chain_exec::money::credit(
        &mut funded,
        chain_state::keys::HolderKind::Principal,
        &S_ID,
        &chain_tx::ids::asset_fake6529(),
        100 * 10u128.pow(18),
    )
    .unwrap();
    hub.set_views(views9(&funded));
    assert_eq!(describe(&hub, &unsigned, &[sa])["fee"]["payer"], json!({ "kind": "shared", "account": h32(&S_ID) }));
    hub.set_views(views9(&later));

    // another network's bytes, and bytes that aren't one transaction
    let mut whole = chain_tx::hash::unhex(unsigned.as_str().unwrap()).unwrap();
    chain_tx::header::encode_signatures(&[], &mut whole);
    let mut tx = chain_tx::envelope::SignedTx::decode(&whole).unwrap();
    tx.network_id = [0x77; 32];
    let foreign = h(&tx.unsigned_bytes().unwrap());
    let r = post(&hub, "/v1/describe", &json!({ "unsigned": foreign, "signatures": [] }));
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (422, json!("other_network")));
    let r = post(
        &hub,
        "/v1/describe",
        &json!({ "unsigned": format!("{}00", unsigned.as_str().unwrap()), "signatures": [] }),
    );
    assert!(matches!(r.status, 400 | 422), "{}", String::from_utf8_lossy(&r.body));
}

#[test]
fn an_identitys_first_rules_are_signed_by_every_wallet() {
    let s = policy_state();
    let hub = hub9("policy-first", &s);
    let [a, b, c] = wallets();
    let ws: Vec<[u8; 20]> = [&a, &b, &c].iter().map(|w| w.address()).collect();
    let body = super::super::policy::body_json(&two_of(&ws));
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "POLICY_SET",
            "principal": h32(&X_ID),
            "signer": h(&a.address()),
            "cosigners": [h(&b.address()), h(&c.address())],
            "validForMs": 23 * 3_600_000u64,
            "body": body,
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let unsigned = d["unsigned"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let (sa, sb, sc) = (a.sign(&tx_id), b.sign(&tx_id), c.sign(&tx_id));
    let two = describe(&hub, &unsigned, &[sa, sb]);
    assert_eq!(two["rule"]["kind"], "every");
    assert_eq!(two["rule"]["wallets"].as_array().unwrap().iter().filter(|w| w["signed"] == true).count(), 2);
    assert_eq!(two["complete"], false);
    assert_eq!(two["effect"]["kind"], "policy_set");
    assert_eq!(
        (two["effect"]["first"].clone(), two["effect"]["atOnce"].clone(), two["effect"]["fails"].clone()),
        (json!(true), json!(true), J::Null)
    );
    assert_eq!(two["effect"]["policy"]["members"][1]["bound"], true);
    let all = describe(&hub, &unsigned, &[sc, sa, sb]);
    assert_eq!((all["complete"].clone(), all["ready"].clone()), (json!(true), json!(true)));
    let roles: Vec<J> = all["submit"].as_array().unwrap().iter().map(|e| e["role"].clone()).collect();
    assert_eq!(roles, vec![json!(0), json!(2), json!(2)]);
    let req = json!({ "unsigned": unsigned, "signatures": all["submit"] });
    let bytes = draft::signed_bytes(req.as_object().unwrap()).unwrap();
    assert!(
        draft::precheck(&views9(&s), &bytes).is_ok(),
        "{:?}",
        draft::precheck(&views9(&s), &bytes).err().map(|e| e.message)
    );
    let details = super::super::policy::tx_details(&chain_tx::envelope::SignedTx::decode(&bytes).unwrap());
    assert_eq!(details["signers"].as_array().unwrap().len(), 3);
    assert_eq!(details["fields"]["policy"]["members"].as_array().unwrap().len(), 3);
    assert_eq!(details["fields"]["policy"]["rules"][1]["class"], "policy");
}

/// Under X's rules (2 of a, b and c for money and for its wallets), adding
/// a wallet takes the POLICY signers and the joining wallet: entry 0, the
/// joiner (role 4), then the co-signers; removing another wallet takes the
/// POLICY signers, and its effect is the rule over the members that stay.
#[test]
fn a_wallet_joins_and_another_leaves_under_an_identitys_rules() {
    let mut s = policy_state();
    let [a, b, c] = wallets();
    let ws: Vec<[u8; 20]> = [&a, &b, &c].iter().map(|w| w.address()).collect();
    chain_exec::policy::put(&mut s, &X_ID, &AccountPolicy { policy: two_of(&ws), pending: None, seq: 0 }).unwrap();
    let hub = hub9("policy-join", &s);
    let new = Wallet::from_seed(b"policy route joiner");
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "IDENTITY_JOIN",
            "principal": h32(&X_ID),
            "signer": h(&a.address()),
            "cosigners": [h(&b.address())],
            "validForMs": 23 * 3_600_000u64,
            "body": { "wallet": h(&new.address()) },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let unsigned = d["unsigned"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let (sa, sb, sn) = (a.sign(&tx_id), b.sign(&tx_id), new.sign(&tx_id));
    let two = describe(&hub, &unsigned, &[sa, sb]);
    assert_eq!((two["rule"]["class"].clone(), two["joiner"].clone()), (json!("policy"), json!(h(&new.address()))));
    assert_eq!(two["complete"], false, "the joining wallet hasn't signed");
    let all = describe(&hub, &unsigned, &[sb, sn, sa]);
    assert_eq!((all["complete"].clone(), all["ready"].clone()), (json!(true), json!(true)));
    let roles: Vec<J> = all["submit"].as_array().unwrap().iter().map(|e| e["role"].clone()).collect();
    assert_eq!(roles, vec![json!(0), json!(4), json!(2)]);
    let req = json!({ "unsigned": unsigned, "signatures": all["submit"] });
    let bytes = draft::signed_bytes(req.as_object().unwrap()).unwrap();
    assert!(
        draft::precheck(&views9(&s), &bytes).is_ok(),
        "{:?}",
        draft::precheck(&views9(&s), &bytes).err().map(|e| e.message)
    );

    // a and b remove c: a POLICY operation; the rules then need a and b
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "IDENTITY_REMOVE",
            "principal": h32(&X_ID),
            "signer": h(&a.address()),
            "cosigners": [h(&b.address())],
            "body": { "wallet": h(&c.address()) },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let rm = describe(&hub, &d["unsigned"], &[a.sign(&tx_id), b.sign(&tx_id)]);
    assert_eq!((rm["rule"]["class"].clone(), rm["complete"].clone()), (json!("policy"), json!(true)));
    let after = &rm["effect"]["rulesAfter"];
    assert_eq!(after["members"].as_array().unwrap().len(), 2);
    assert_eq!(after["rules"][0]["tree"]["op"], "all");
    // c alone: one of 2 of 3, never complete
    let alone = describe(&hub, &d["unsigned"], &[c.sign(&tx_id)]);
    assert_eq!(alone["complete"], false);
}

/// A shared wallet made by one identity's wallet: one signer, the new
/// account's id from the txId, and a recovery person who is a member of
/// the recovery rule alone; a member that never signed on the chain is
/// read as the handler's 0x2206.
#[test]
fn a_shared_wallet_with_a_recovery_person_is_made_by_one_signer() {
    let mut s = policy_state();
    let [a, b, c] = wallets();
    let person = Wallet::from_seed(b"policy route recovery person");
    records::write(&mut s, &keys::receivable(&person.address()), vec![]).unwrap();
    let hub = hub9("policy-create", &s);
    let members: Vec<PolicyMember> =
        [&a, &b, &c, &person].iter().map(|w| PolicyMember { kind: 1, id: address_word(&w.address()) }).collect();
    let policy = Policy::from_rules(
        members,
        vec![
            (class::MONEY, k_of(2, 3)),
            (class::POLICY, k_of(2, 3)),
            (class::RECOVERY, vec![PolicyNode::new(node::MEMBER, vec![], vec![3])]),
        ],
    );
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "SHARED_CREATE",
            "principal": h32(&X_ID),
            "signer": h(&a.address()),
            "body": super::super::policy::body_json(&policy),
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let one = describe(&hub, &d["unsigned"], &[a.sign(&tx_id)]);
    assert_eq!(one["rule"]["kind"], "one");
    assert_eq!((one["complete"].clone(), one["ready"].clone()), (json!(true), json!(true)));
    let account = h32(&chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PRINCIPAL));
    assert_eq!(one["effect"]["kind"], "shared_create");
    assert_eq!(one["effect"]["account"], account);
    assert_eq!(one["effect"]["fails"], J::Null);
    let rules = &one["effect"]["policy"]["rules"];
    assert_eq!(rules[2]["class"], "recovery");
    assert_eq!(rules[2]["tree"], json!({ "op": "member", "member": 3 }));
    assert_eq!(rules[0]["tree"]["of"].as_array().unwrap().len(), 3, "the person signs no spending");
    let req = json!({ "unsigned": d["unsigned"], "signatures": one["submit"] });
    let bytes = draft::signed_bytes(req.as_object().unwrap()).unwrap();
    let details = super::super::policy::tx_details(&chain_tx::envelope::SignedTx::decode(&bytes).unwrap());
    assert_eq!(details["fields"]["account"], account);
    // a person who never signed on the chain: the handler's 0x2206, read here
    let stranger = Wallet::from_seed(b"policy route never signed");
    let mut unproven = policy.clone();
    unproven.members[3] = PolicyMember { kind: 1, id: address_word(&stranger.address()) };
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "SHARED_CREATE",
            "principal": h32(&X_ID),
            "signer": h(&a.address()),
            "body": super::super::policy::body_json(&unproven),
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let fails = describe(&hub, &d["unsigned"], &[])["effect"]["fails"].clone();
    assert_eq!(fails["name"], "MEMBER_UNPROVEN");
    // signed as its rule needs, it is still never ready: its handler
    // would refuse it
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let signed = describe(&hub, &d["unsigned"], &[a.sign(&tx_id)]);
    assert_eq!((signed["complete"].clone(), signed["ready"].clone()), (json!(true), json!(false)));
}

/// Under X's rules a wallet the rules name removes itself only with the
/// POLICY rule (chain-tx's `self_removal_governed`): c alone is one of 2
/// of 3; c with a meets it. A wallet no rule names still leaves alone.
#[test]
fn a_member_leaving_needs_the_rule_for_wallets_and_rules() {
    let mut s = policy_state();
    let [a, b, c] = wallets();
    let ws: Vec<[u8; 20]> = [&a, &b].iter().map(|w| w.address()).collect();
    // X's rules name a and b; c is in the identity but no rule names it
    let members = ws.iter().map(|w| PolicyMember { kind: 1, id: address_word(w) }).collect();
    let both = Policy::from_rules(members, vec![(class::MONEY, k_of(1, 2)), (class::POLICY, k_of(2, 2))]);
    chain_exec::policy::put(&mut s, &X_ID, &AccountPolicy { policy: both, pending: None, seq: 0 }).unwrap();
    let hub = hub9("policy-leave", &s);
    let leave = |w: &Wallet, cosigners: J| {
        let r = post(
            &hub,
            "/v1/draft",
            &json!({
                "opType": "IDENTITY_REMOVE",
                "principal": h32(&X_ID),
                "signer": h(&w.address()),
                "cosigners": cosigners,
                "body": { "wallet": h(&w.address()) },
            }),
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"].clone()
    };
    let d = leave(&b, json!([h(&a.address())]));
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let alone = describe(&hub, &d["unsigned"], &[b.sign(&tx_id)]);
    assert_eq!((alone["class"].clone(), alone["rule"]["kind"].clone()), (json!("policy"), json!("rule")));
    assert_eq!(alone["complete"], false, "b alone is half of both");
    let with_a = describe(&hub, &d["unsigned"], &[b.sign(&tx_id), a.sign(&tx_id)]);
    assert_eq!((with_a["complete"].clone(), with_a["ready"].clone()), (json!(true), json!(true)));
    assert_eq!(
        with_a["effect"]["rulesAfter"]["members"],
        json!([{ "index": 0, "address": h(&a.address()), "bound": true }])
    );
    // c, named by no rule, leaves alone
    let d = leave(&c, json!([]));
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let free = describe(&hub, &d["unsigned"], &[c.sign(&tx_id)]);
    assert_eq!((free["rule"]["kind"].clone(), free["ready"].clone()), (json!("one"), json!(true)));
}

/// Rule version 10 (E29): no draft of a wallet's own airdrop delegation,
/// at principal zero, while its identity has rules: 0x0212 naming the
/// principal (header field 2), with the words; rule version 9 drafts it,
/// and an identity's own one is drafted under either.
#[test]
fn no_draft_of_a_bound_wallets_own_airdrop_delegation_once_its_identity_has_rules() {
    let mut s = policy_state();
    let [a, b, c] = wallets();
    let ws: Vec<[u8; 20]> = [&a, &b, &c].iter().map(|w| w.address()).collect();
    chain_exec::policy::put(&mut s, &X_ID, &AccountPolicy { policy: two_of(&ws), pending: None, seq: 0 }).unwrap();
    let body = |principal: B32, cosigners: J| {
        json!({
            "opType": "DELEGATION_SET",
            "principal": h32(&principal),
            "signer": h(&a.address()),
            "cosigners": cosigners,
            "body": { "collection": h(&[0xc0; 20]), "delegate": h(&[0xd0; 20]), "useCase": 3, "allTokens": 1, "tokenId": h32(&ZERO32), "expiry": 0 },
        })
    };
    let nine = hub9("e29-draft-9", &s);
    let r = post(&nine, "/v1/draft", &body(ZERO32, json!([])));
    assert_eq!(r.status, 200, "rule version 9: {}", String::from_utf8_lossy(&r.body));
    let ten = Hub::open(&dir("e29-draft-10")).unwrap();
    ten.set_views(views10_e29(&s));
    let r = post(&ten, "/v1/draft", &body(ZERO32, json!([])));
    assert_eq!(r.status, 422, "{}", String::from_utf8_lossy(&r.body));
    let m = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert_eq!(m, format!("0x0212 SIGNER_THRESHOLD, detail 16908288: {}", super::super::draft::BOUND_DELEGATION_WORDS));
    assert_eq!(0x0102_0000, 16_908_288, "header field 2");
    let r = post(&ten, "/v1/draft", &body(X_ID, json!([h(&b.address())])));
    assert_eq!(r.status, 200, "the identity's own: {}", String::from_utf8_lossy(&r.body));
}

/// Under X's rules (2 of a, b and c for money): a delegation of airdrops
/// (use case 3) redirects value, so it needs the money rule, as all uses,
/// minting and the primary address do; voting (4) is one wallet's. A
/// wallet only the waiting change names can't start its own removal.
#[test]
fn airdrops_need_the_money_rule_and_a_wallet_only_the_waiting_change_names_cant_leave_alone() {
    let mut s = policy_state();
    let [a, b, c] = wallets();
    let ws: Vec<[u8; 20]> = [&a, &b, &c].iter().map(|w| w.address()).collect();
    chain_exec::policy::put(&mut s, &X_ID, &AccountPolicy { policy: two_of(&ws), pending: None, seq: 0 }).unwrap();
    let hub = hub9("policy-airdrops", &s);
    let deleg = |use_case: u16, cosigners: J| {
        let r = post(
            &hub,
            "/v1/draft",
            &json!({
                "opType": "DELEGATION_SET",
                "principal": h32(&X_ID),
                "signer": h(&a.address()),
                "cosigners": cosigners,
                "body": { "collection": h(&[0xc0; 20]), "delegate": h(&[0xd0; 20]), "useCase": use_case, "allTokens": 1, "tokenId": h32(&ZERO32), "expiry": 0 },
            }),
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"].clone()
    };
    let d = deleg(3, json!([h(&b.address())]));
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let one = describe(&hub, &d["unsigned"], &[a.sign(&tx_id)]);
    assert_eq!((one["class"].clone(), one["rule"]["kind"].clone()), (json!("money"), json!("rule")));
    assert_eq!((one["complete"].clone(), one["rule"]["fewestMore"].clone()), (json!(false), json!(1)));
    let two = describe(&hub, &d["unsigned"], &[a.sign(&tx_id), b.sign(&tx_id)]);
    assert_eq!((two["complete"].clone(), two["ready"].clone()), (json!(true), json!(true)));
    // voting: no class, one wallet
    let d = deleg(4, json!([]));
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let vote = describe(&hub, &d["unsigned"], &[a.sign(&tx_id)]);
    assert_eq!(
        (vote["class"].clone(), vote["rule"]["kind"].clone(), vote["ready"].clone()),
        (J::Null, json!("one"), json!(true))
    );

    // a waiting change names j, which the rules in force don't: j can't
    // be the first signer of its own removal, whoever co-signs
    let j = Wallet::from_seed(b"policy route waiting member");
    let mut s2 = s.fork();
    let mut all = ws.clone();
    all.push(j.address());
    identity(&mut s2, &X_ID, &all, "");
    records::write(&mut s2, &keys::receivable(&j.address()), vec![]).unwrap();
    let rec = AccountPolicy {
        policy: two_of(&ws),
        pending: Some(chain_exec::typed::PendingPolicy {
            kind: chain_exec::typed::PendingPolicy::WEAKENING,
            policy: two_of(&all),
            applies_at_ms: u64::MAX / 4,
        }),
        seq: 1,
    };
    chain_exec::policy::put(&mut s2, &X_ID, &rec).unwrap();
    hub.set_views(views9(&s2));
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "IDENTITY_REMOVE",
            "principal": h32(&X_ID),
            "signer": h(&j.address()),
            "cosigners": [h(&a.address())],
            "body": { "wallet": h(&j.address()) },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let left = describe(&hub, &d["unsigned"], &[j.sign(&tx_id), a.sign(&tx_id), b.sign(&tx_id)]);
    assert_eq!((left["class"].clone(), left["rule"]["entry0Member"].clone()), (json!("policy"), json!(false)));
    assert_eq!((left["complete"].clone(), left["ready"].clone()), (json!(false), json!(false)));
}

/// Rule version 10's rule set over the wallet rules: row 9's preview with
/// the proposals row's operations, so a shared account's members that
/// hold a wallet policy count by their own rule.
fn views10(s: &State) -> Views {
    views_from_10(s, &[])
}

/// One of row 13's rules, put into a definition (`member_helpers::open`,
/// `shared_cancels::open`).
type Opens = fn(&mut chain_tx::versions::Definition);

/// `views10`'s rule set, with each of `opens`, rule version 13's rules, over
/// it.
fn views_from_10(s: &State, opens: &[Opens]) -> Views {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| {
        let mut x = r.clone().into_row9_preview();
        let mut d = chain_tx::versions::Definition::of(&x);
        chain_tx::proposals::open(&mut d);
        for open in opens {
            open(&mut d);
        }
        x.define(&d);
        x
    });
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

const S2_ID: B32 = [0x5f; 32];

/// Shared account S2, 1 of W and A for money and its rules: W a member
/// with wallet rules naming P and Q, not W's address; A a plain wallet.
/// S2 holds nothing. Returns the state, W and P.
fn s2_state() -> (State, Wallet, Wallet) {
    use chain_exec::wallet::{self, WalletRecord};
    use chain_tx::wallet_rules::WalletPolicy;
    let mut s = policy_state();
    let [a, ..] = wallets();
    let w = Wallet::from_seed(b"policy route w");
    let p = Wallet::from_seed(b"policy route p");
    let q = Wallet::from_seed(b"policy route q");
    for x in [&w, &p, &q] {
        records::write(&mut s, &keys::receivable(&x.address()), vec![]).unwrap();
    }
    let key = |x: &Wallet| PolicyMember { kind: 1, id: address_word(&x.address()) };
    let one = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let rules = vec![(class::MONEY, one()), (class::POLICY, one())];
    let wp = WalletPolicy::from_rules(vec![key(&p), key(&q)], rules, 0, 7);
    wallet::put(&mut s, &w.address(), &WalletRecord::first(wp), false).unwrap();
    let pr =
        Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 5, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S2_ID), &pr).unwrap();
    let pol = Policy::from_rules(vec![key(&w), key(&a)], vec![(class::MONEY, k_of(1, 2)), (class::POLICY, k_of(1, 2))]);
    chain_exec::policy::put(&mut s, &S2_ID, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    (s, w, p)
}

/// From rule version 10 a short shared account's fee falls back to the
/// member entry 0's key counts for, which step 9 binds to the member
/// `keyId` names (`s2_state`). A transfer whose keyId is W, entry 0
/// signed by P, reads W as its payer in the draft and in its description.
/// One whose keyId is P, a key that names no member, reads W too, P
/// counting for W.
#[test]
fn a_shared_accounts_fee_payer_is_the_member_the_key_id_names() {
    let (s, w, p) = s2_state();
    let hub = Hub::open(&dir("policy-rv10-payer")).unwrap();
    hub.set_views(views10(&s));
    let draft_of = |signer: &Wallet| {
        let r = post(
            &hub,
            "/v1/draft",
            &json!({
                "opType": "BALANCE_TRANSFER",
                "principal": h32(&S2_ID),
                "signer": h(&signer.address()),
                "validForMs": 3_600_000u64,
                "body": { "assetId": h32(&chain_tx::ids::asset_fake6529()), "amount": "1000", "recipientKind": 2, "recipient": h32(&address_word(&wallet(9))), "memo": h32(&ZERO32) },
            }),
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"].clone()
    };
    let paid_by_w = json!({ "kind": "wallet", "account": h(&w.address()) });
    // keyId W, a member with wallet rules: W pays, though W's address is no
    // key of its own rules.
    let d = draft_of(&w);
    assert_eq!(d["feePayer"], paid_by_w, "the draft, keyId W");
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    assert_eq!(describe(&hub, &d["unsigned"], &[p.sign(&tx_id)])["fee"]["payer"], paid_by_w, "described, P signing");
    // keyId P, which names no member: P counts for W, so W pays.
    assert_eq!(draft_of(&p)["feePayer"], paid_by_w, "the draft, keyId P");
}

/// From rule version 10 a shared account's payment reads no wallet's
/// bucket, only its members' wallet records (chain-exec's `tx`): with
/// keyId W, a member with wallet rules, the draft reserves for a payment
/// of the currency what it reserves for a transfer of another asset.
#[test]
fn a_shared_accounts_payment_reserves_no_wallet_bucket_read() {
    let (s, w, _) = s2_state();
    let hub = Hub::open(&dir("policy-rv10-bucket")).unwrap();
    hub.set_views(views10(&s));
    let work = |asset: B32| {
        let r = post(
            &hub,
            "/v1/draft",
            &json!({
                "opType": "BALANCE_TRANSFER",
                "principal": h32(&S2_ID),
                "signer": h(&w.address()),
                "validForMs": 3_600_000u64,
                "body": { "assetId": h32(&asset), "amount": "1000", "recipientKind": 2, "recipient": h32(&address_word(&wallet(9))), "memo": h32(&ZERO32) },
            }),
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"]["fee"]["maxWork"].as_str().unwrap().parse::<u64>().unwrap()
    };
    assert_eq!(work(chain_tx::ids::asset_fake6529()), work(chain_tx::ids::asset_6529()));
}

/// Rule version 10's proposal reads over a shared account S4 of A and B
/// whose MONEY rule is "both, then a 48-hour wait" (ALL [A, B] and a DELAY
/// of 48 hours): one proposal A approved, one that ended, and one of
/// another account. The proposal reads its terms, its members' approvals,
/// its approver, the approval's digest and what an EXECUTE would do now:
/// nothing yet with A alone; start the wait once B approves too; carry it
/// out once the wait is over. A change of S4's rules closes it. The list
/// gives S4's two, the open one first.
#[test]
fn a_shared_accounts_proposals_read_with_what_an_execute_would_do() {
    use chain_exec::typed::{ApprovalAt, Proposal, WeightSum};
    use chain_tx::ops::{BalanceTransfer, ProposalCreate, RECIPIENT_ADDRESS};
    const S4: B32 = [0x64; 32];
    const OTHER: B32 = [0x65; 32];
    let mut s = policy_state();
    let [a, b, ..] = wallets();
    let key = |x: &Wallet| PolicyMember { kind: 1, id: address_word(&x.address()) };
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let both = || vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])];
    let mut money = both();
    money.push(PolicyNode::new(node::DELAY, vec![], 48u32.to_be_bytes().to_vec()));
    money.push(PolicyNode::new(node::ALL, vec![2, 3], vec![]));
    let pol = Policy::from_rules(vec![key(&a), key(&b)], vec![(class::MONEY, money), (class::POLICY, both())]);
    let pr =
        Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 5, ..Principal::default() };
    for acct in [S4, OTHER] {
        typed::put(&mut s, &keys::principal(&acct), &pr).unwrap();
        chain_exec::policy::put(&mut s, &acct, &AccountPolicy { policy: pol.clone(), pending: None, seq: 0 }).unwrap();
    }
    let hash = chain_exec::policy::hash(&chain_exec::policy::in_force(&s, &S4, 0).unwrap().unwrap()).unwrap();
    let now = views10(&s).made_ms;
    let to = wallet(9);
    let action = BalanceTransfer {
        asset_id: chain_tx::ids::asset_fake6529(),
        amount: 1_000,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&to),
        memo: ZERO32,
    };
    let open = Proposal {
        account: S4,
        rule_version: 10,
        op_type: chain_tx::ops::code::BALANCE_TRANSFER,
        action: action.clone(),
        policy_hash: hash,
        created_ms: now - 2_000,
        expires_ms: now + 7 * 86_400_000,
        status: Proposal::OPEN,
        member_bits: 0b01,
        approvals: 1,
        sums: Vec::<WeightSum>::new(),
        ..Proposal::default()
    };
    let (id, ended_id, other_id) = ([0x71; 32], [0x72; 32], [0x73; 32]);
    let ended = Proposal { status: Proposal::ENDED, created_ms: now - 9_000, ..open.clone() };
    let theirs = Proposal { account: OTHER, ..open.clone() };
    let put = |s: &mut State, i: &B32, p: &Proposal| typed::put(s, &keys::proposal(i), p).unwrap();
    put(&mut s, &id, &open);
    put(&mut s, &ended_id, &ended);
    put(&mut s, &other_id, &theirs);
    typed::put(&mut s, &keys::approval_at(&id, 0), &ApprovalAt { principal_id: X_ID, cluster: [3; 32] }).unwrap();
    let hub = Hub::open(&dir("policy-rv10-proposals")).unwrap();
    hub.set_views(views10(&s));
    let read = |hub: &Hub| ok(hub, &format!("/v1/proposal/{}?at=head", h32(&id)))["data"].clone();
    let d = read(&hub);
    assert_eq!((d["account"].clone(), d["status"].clone()), (json!(h32(&S4)), json!("open")));
    assert_eq!((d["takesApprovals"].clone(), d["closedWhy"].clone()), (json!(true), J::Null));
    assert_eq!(d["action"]["to"], json!({ "kind": "address", "address": h(&to) }));
    assert_eq!(d["action"]["amount"], "1000");
    assert_eq!(
        d["members"],
        json!([{ "address": h(&a.address()), "approved": true }, { "address": h(&b.address()), "approved": false }])
    );
    assert_eq!((d["approvals"].clone(), d["approvers"].clone()), (json!(1), json!([h32(&X_ID)])));
    assert_eq!(d["creator"], json!({ "member": true }));
    assert_eq!(d["execute"], "notYet", "B hasn't approved");
    let terms = ProposalCreate { account: S4, expires_at: open.expires_ms, op_type: open.op_type, action };
    assert_eq!(d["approve"]["digest"], json!(h32(&chain_tx::shared::approve_digest(&NID, &id, &terms))));
    assert_eq!(d["approve"]["expiresAt"], json!(open.expires_ms.to_string()));
    // B approves: the rule holds but for the wait, which an EXECUTE starts.
    put(&mut s, &id, &Proposal { member_bits: 0b11, approvals: 2, ..open.clone() });
    hub.set_views(views10(&s));
    assert_eq!(read(&hub)["execute"], "startsWait");
    // Queued 48 hours ago: an EXECUTE carries it out.
    put(&mut s, &id, &Proposal { member_bits: 0b11, approvals: 2, queued_ms: now - 48 * 3_600_000, ..open.clone() });
    hub.set_views(views10(&s));
    assert_eq!(read(&hub)["execute"], "carriesOut");
    // The list: S4's open one, then its ended one; not the other account's.
    let list = ok(&hub, &format!("/v1/shared/{}/proposals?at=head", h32(&S4)))["data"].clone();
    let ids: Vec<J> = list.as_array().unwrap().iter().map(|r| r["proposalId"].clone()).collect();
    assert_eq!(ids, vec![json!(h32(&id)), json!(h32(&ended_id))]);
    assert_eq!(list[1]["closedWhy"], "ended");
    // Describe: A's approval over the proposal's digest reads as A's, a
    // member's; a proposal of S, whose spending rule co-signs, would be
    // refused 0x220A before anyone signs it.
    let draft = |body: J, op: &str| {
        let r = post(
            &hub,
            "/v1/draft",
            &json!({ "opType": op, "principal": h32(&X_ID), "signer": h(&a.address()), "validForMs": 3_600_000u64, "body": body }),
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"].clone()
    };
    let approval = a.sign(&chain_tx::shared::approve_digest(&NID, &id, &terms));
    let d = draft(json!({ "proposalId": h32(&id), "approvals": [h(&approval)] }), "PROPOSAL_APPROVE");
    let e = describe(&hub, &d["unsigned"], &[])["effect"].clone();
    assert_eq!((e["kind"].clone(), e["fails"].clone()), (json!("proposal_approve"), J::Null));
    assert_eq!(e["approvers"], json!([{ "address": h(&a.address()), "member": true, "ownRules": false }]));
    // B's wallet with signing rules of its own: its approval would fail the
    // batch 0x220C at its entry (rule version 10 under the wallet rules)
    {
        use chain_exec::wallet::{self, WalletRecord};
        let k = PolicyMember { kind: 1, id: address_word(&wallet(5)) };
        let one = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
        let rules = vec![(class::MONEY, one()), (class::POLICY, one())];
        let wp = chain_tx::wallet_rules::WalletPolicy::from_rules(vec![k], rules, 0, 7);
        let mut s2 = s.fork();
        wallet::put(&mut s2, &b.address(), &WalletRecord::first(wp), false).unwrap();
        hub.set_views(views10(&s2));
        let mine = b.sign(&chain_tx::shared::approve_digest(&NID, &id, &terms));
        let d = draft(json!({ "proposalId": h32(&id), "approvals": [h(&approval), h(&mine)] }), "PROPOSAL_APPROVE");
        let e = describe(&hub, &d["unsigned"], &[])["effect"].clone();
        assert_eq!(e["approvers"][1], json!({ "address": h(&b.address()), "member": true, "ownRules": true }));
        let f = &e["fails"];
        assert_eq!((f["name"].clone(), f["detail"].clone()), (json!("PROPOSAL_APPROVAL_INVALID"), json!(2 << 16 | 2)));
        hub.set_views(views10(&s));
    }
    // the cap a batch keeps to, the chain's own: 43 under the wallet rules
    let ops = ok(&hub, "/v1/ops")["data"].clone();
    assert_eq!(ops["maxApprovalsPerTx"], json!(chain_tx::proposals::MAX_APPROVALS_PER_TX_WALLET_RULES));
    assert_eq!(ops["maxApprovalsPerTx"], json!(43));
    let pay = json!({ "assetId": h32(&chain_tx::ids::asset_fake6529()), "amount": "1000", "recipientKind": 2, "recipient": h32(&address_word(&to)), "memo": h32(&ZERO32) });
    let body = json!({ "account": h32(&S_ID), "expiresAt": now + 86_400_000, "opType": 2305, "action": pay });
    let d = draft(body, "PROPOSAL_CREATE");
    let e = describe(&hub, &d["unsigned"], &[])["effect"].clone();
    assert_eq!((e["kind"].clone(), e["fails"]["name"].clone()), (json!("proposal_create"), json!("NOT_PROPOSAL_MODE")));
    // A change of S4's rules closes it.
    let changed = Policy::from_rules(vec![key(&a), key(&b)], vec![(class::MONEY, both()), (class::POLICY, both())]);
    chain_exec::policy::put(&mut s, &S4, &AccountPolicy { policy: changed, pending: None, seq: 1 }).unwrap();
    hub.set_views(views10(&s));
    let d = read(&hub);
    assert_eq!((d["closedWhy"].clone(), d["execute"].clone()), (json!("rulesChanged"), json!("closed")));
    // and an approval drafted now reads as refused 0x2208 before it's signed
    let d = draft(json!({ "proposalId": h32(&id), "approvals": [h(&approval)] }), "PROPOSAL_APPROVE");
    let e = describe(&hub, &d["unsigned"], &[])["effect"].clone();
    assert_eq!((e["closedWhy"].clone(), e["fails"]["name"].clone()), (json!("rulesChanged"), json!("PROPOSAL_CLOSED")));
    // No such proposal; an identity is no shared account.
    assert_eq!(get(&hub, &format!("/v1/proposal/{}?at=head", h32(&[0x7f; 32]))).status, 404);
    assert_eq!(get(&hub, &format!("/v1/shared/{}/proposals?at=head", h32(&X_ID))).status, 404);
}

/// From rule version 10 a shared account's co-signer that is a key of a
/// member's own wallet policy counts for that member (step 9's
/// `check_shared_signers`, which describe calls): S2 under 2 of W and A
/// for money, A at entry 0 and P, a key of W's rules, co-signing. Its row
/// names W, W's `keys` and `met` say why W counts, and step 9 admits the
/// submit list. Q, W's other key, doesn't meet W's money rule alone, so W
/// isn't counted: refused 0x0212. Under rule version 9 the same P is no
/// member.
#[test]
fn a_shared_accounts_member_counts_through_its_own_wallet_from_rule_version_10() {
    let (mut s, w, p) = s2_state();
    let [a, ..] = wallets();
    let q = Wallet::from_seed(b"policy route q");
    let key = |x: &[u8; 20]| PolicyMember { kind: 1, id: address_word(x) };
    let both = Policy::from_rules(
        vec![key(&w.address()), key(&a.address())],
        vec![(class::MONEY, k_of(2, 2)), (class::POLICY, k_of(2, 2))],
    );
    chain_exec::policy::put(&mut s, &S2_ID, &AccountPolicy { policy: both, pending: None, seq: 0 }).unwrap();
    let hub = Hub::open(&dir("policy-rv10-members")).unwrap();
    hub.set_views(views10(&s));
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "BALANCE_TRANSFER",
            "principal": h32(&S2_ID),
            "signer": h(&a.address()),
            "cosigners": [h(&p.address())],
            "validForMs": 3_600_000u64,
            "body": { "assetId": h32(&chain_tx::ids::asset_fake6529()), "amount": "1000", "recipientKind": 2, "recipient": h32(&address_word(&wallet(9))), "memo": h32(&ZERO32) },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let (sa, sp, sq) = (a.sign(&tx_id), p.sign(&tx_id), q.sign(&tx_id));
    let two = describe(&hub, &d["unsigned"], &[sa, sp]);
    let row = &two["signatures"][1];
    assert_eq!(
        (row["role"].clone(), row["ok"].clone(), row["member"].clone()),
        (json!(2), json!(true), json!(h(&w.address())))
    );
    let wm = &two["rule"]["members"][0];
    assert_eq!(
        (wm["wallet"].clone(), wm["keys"].clone(), wm["met"].clone()),
        (json!("ruled"), json!([h(&p.address())]), json!(true))
    );
    assert_eq!(two["rule"]["members"][1]["wallet"], "plain");
    assert_eq!((two["rule"]["verdict"]["ok"].clone(), two["complete"].clone()), (json!(true), json!(true)));
    super::passkeys::agrees(&hub, &d["unsigned"], &two);
    // Q alone for W: W's money rule names P alone, so W isn't counted.
    let with_q = describe(&hub, &d["unsigned"], &[sa, sq]);
    assert_eq!(
        (with_q["signatures"][1]["member"].clone(), with_q["rule"]["members"][0]["met"].clone()),
        (json!(h(&w.address())), json!(false))
    );
    assert_eq!(
        (with_q["rule"]["verdict"]["code"].clone(), with_q["complete"].clone()),
        (json!("0x0212"), json!(false))
    );
    super::passkeys::agrees(&hub, &d["unsigned"], &with_q);
    // Rule version 9: P is no member of S2.
    hub.set_views(views9(&s));
    let old = describe(&hub, &d["unsigned"], &[sa, sp]);
    assert_eq!((old["signatures"][1]["problem"].clone(), old["complete"].clone()), (json!("not_member"), json!(false)));
    assert!(old["signatures"][1].get("member").is_none(), "{old}");
}

const S3_ID: B32 = [0x60; 32];

/// The default wallet's own rules with a recovery contact: P a passkey, B
/// the recovery code, R a contact (HELPER). MONEY needs P and B; POLICY P
/// and (B or R); STOP B, or P and R; RECOVERY B or R; EVERYDAY P.
fn default_wallet(p: &[u8; 20], b: &[u8; 20], r: &[u8; 20]) -> chain_tx::wallet_rules::WalletPolicy {
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let at = |k: u8, of: Vec<u8>| PolicyNode::new(node::AT_LEAST, of, vec![k]);
    let member = |kind: u8, a: &[u8; 20]| PolicyMember { kind, id: address_word(a) };
    let members = vec![
        member(chain_tx::shared::MEMBER_WALLET, p),
        member(chain_tx::shared::MEMBER_WALLET, b),
        member(chain_tx::shared::MEMBER_HELPER, r),
    ];
    let rules = vec![
        (class::MONEY, vec![m(0), m(1), at(2, vec![0, 1])]),
        (class::POLICY, vec![m(0), m(1), m(2), at(1, vec![1, 2]), at(2, vec![0, 3])]),
        (class::STOP, vec![m(0), m(1), m(2), at(2, vec![0, 2]), at(1, vec![1, 3])]),
        (class::RECOVERY, vec![m(1), m(2), at(1, vec![0, 1])]),
        (class::EVERYDAY, vec![m(0)]),
    ];
    chain_tx::wallet_rules::WalletPolicy::from_rules(members, rules, 0, 7)
}

/// Shared wallet S3, 1 of W and A for money, its rules and recovery: W
/// the default wallet (`default_wallet`) of the passkey P, the code B and
/// the contact R; A the first of `wallets`.
struct S3 {
    s: State,
    rules: Policy,
    w: Wallet,
    pk: Wallet,
    code: Wallet,
    contact: Wallet,
}

fn s3_state() -> S3 {
    let mut s = policy_state();
    let [a, ..] = wallets();
    let w = Wallet::from_seed(b"default wallet w");
    let pk = Wallet::from_seed(b"default wallet passkey");
    let code = Wallet::from_seed(b"default wallet code");
    let contact = Wallet::from_seed(b"default wallet contact");
    for x in [&w, &pk, &code, &contact] {
        records::write(&mut s, &keys::receivable(&x.address()), vec![]).unwrap();
    }
    let rules_of_w = default_wallet(&pk.address(), &code.address(), &contact.address());
    chain_exec::wallet::put(&mut s, &w.address(), &chain_exec::wallet::WalletRecord::first(rules_of_w), false).unwrap();
    let pr =
        Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 5, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S3_ID), &pr).unwrap();
    let key = |x: &[u8; 20]| PolicyMember { kind: 1, id: address_word(x) };
    let rules = Policy::from_rules(
        vec![key(&w.address()), key(&a.address())],
        vec![(class::MONEY, k_of(1, 2)), (class::POLICY, k_of(1, 2)), (class::RECOVERY, k_of(1, 2))],
    );
    chain_exec::policy::put(&mut s, &S3_ID, &AccountPolicy { policy: rules.clone(), pending: None, seq: 0 }).unwrap();
    S3 { s, rules, w, pk, code, contact }
}

/// A draft of `op_type` from S3 with keyId `signer`, at the most work the
/// next slot's rules take.
fn s3_draft(hub: &Hub, signer: &Wallet, op_type: &str, body: J) -> J {
    let v = hub.views().unwrap();
    let most = v.schedule.rules_at(v.head.at.slot + 1).unwrap().max_tx_work;
    let r = post(
        hub,
        "/v1/draft",
        &json!({
            "opType": op_type, "principal": h32(&S3_ID), "signer": h(&signer.address()),
            "validForMs": 3_600_000u64, "maxWork": most, "body": body,
        }),
    );
    assert_eq!(r.status, 200, "{op_type}: {}", String::from_utf8_lossy(&r.body));
    r.json()["data"].clone()
}

/// `describe` of draft `d` with `sigs` and the hints in `extra`
/// (`entry0Key`, `cosignKeys`).
fn describe_with(hub: &Hub, d: &J, sigs: &[[u8; 65]], extra: J) -> J {
    let list: Vec<J> = sigs.iter().map(|x| json!({ "sig": h(x) })).collect();
    let mut req = json!({ "unsigned": d["unsigned"], "signatures": list });
    for (k, x) in extra.as_object().unwrap() {
        req[k] = x.clone();
    }
    let r = post(hub, "/v1/describe", &req);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    r.json()["data"].clone()
}

/// From rule version 10 a member wallet with its own rules signs exactly
/// one of the key sets its own rule takes for its class of the operation
/// (`needs`, the sets chain-tx's member_minimal takes), and a key it
/// doesn't need refuses the whole transaction 0x0212. For shared wallet
/// S3, 1 of W and A, with W the default wallet:
/// - a stop (POLICY_CANCEL) needs the code alone, or P and the contact;
///   the code alone completes it, and the pair is refused 0x0212;
/// - a recovery (RECOVERY_START) needs the code alone, or the contact;
/// - once entry 0's key is in for W, only the sets that hold it: a stop
///   with P at entry 0 needs P and the contact;
/// - a payment needs P and the code: P alone isn't met, so W isn't
///   counted, and A can't help while W is short; with keyId P instead of
///   W, entry 0 is still W's; with A at entry 0, a P short of W's rule is
///   left out with W;
/// - a nonce skip, POLICY but no contact's operation, needs P and the code.
///
/// `cosignKeys` answers before the prompt, as step 9 would, and only when
/// the keys fit; each answer agrees with step 9.
#[test]
fn a_member_wallet_signs_one_of_its_minimal_sets_from_rule_version_10() {
    let [a, ..] = wallets();
    let S3 { s, rules: s3_rules, w, pk, code, contact } = s3_state();
    let hub = Hub::open(&dir("policy-rv10-needs")).unwrap();
    hub.set_views(views10(&s));
    let draft_by = |signer: &Wallet, op_type: &str, body: J| s3_draft(&hub, signer, op_type, body);
    let draft = |op_type: &str, body: J| draft_by(&w, op_type, body);
    let with = |d: &J, sigs: &[[u8; 65]], extra: J| describe_with(&hub, d, sigs, extra);
    let tx_of = |d: &J| chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let (hp, hb, hr) = (h(&pk.address()), h(&code.address()), h(&contact.address()));

    // A stop: the code alone, or P and the contact.
    let cancel = chain_tx::ops::Op::PolicyCancel(chain_tx::ops::PolicyCancel {
        kind: chain_tx::ops::CANCEL_WEAKENING,
        proposal_id: ZERO32,
    });
    let d = draft("POLICY_CANCEL", super::passkeys::body_json(&cancel));
    let t = tx_of(&d);
    let none = describe(&hub, &d["unsigned"], &[]);
    assert_eq!(none["rule"]["members"][0]["needs"], json!([[hb.clone()], [hp.clone(), hr.clone()]]));
    // Entry 0's key is in for W from then on: only the sets that hold it.
    let alone = describe(&hub, &d["unsigned"], &[code.sign(&t)]);
    let wm = &alone["rule"]["members"][0];
    assert_eq!(wm["needs"], json!([[hb.clone()]]));
    assert_eq!((wm["met"].clone(), wm["fits"].clone(), wm["locked"].clone()), (json!(true), json!(true), json!(false)));
    assert_eq!(
        (alone["rule"]["members"][1]["wallet"].clone(), alone["complete"].clone()),
        (json!("plain"), json!(true))
    );
    super::passkeys::agrees(&hub, &d["unsigned"], &alone);
    let pair = describe(&hub, &d["unsigned"], &[code.sign(&t), pk.sign(&t)]);
    assert_eq!(
        (pair["rule"]["members"][0]["met"].clone(), pair["rule"]["verdict"]["code"].clone()),
        (json!(false), json!("0x0212"))
    );
    super::passkeys::agrees(&hub, &d["unsigned"], &pair);
    // P at entry 0: the code would make P and the code, not minimal, so
    // only P and the contact follow, the contact alone to fit.
    let p_first = describe(&hub, &d["unsigned"], &[pk.sign(&t)]);
    let wm = &p_first["rule"]["members"][0];
    assert_eq!(
        (wm["needs"].clone(), wm["fits"].clone(), wm["met"].clone()),
        (json!([[hp.clone(), hr.clone()]]), json!(true), json!(false))
    );
    assert_eq!((p_first["rule"]["fewestMore"].clone(), p_first["complete"].clone()), (json!(1), json!(false)));
    super::passkeys::agrees(&hub, &d["unsigned"], &p_first);
    let with_contact = describe(&hub, &d["unsigned"], &[pk.sign(&t), contact.sign(&t)]);
    assert_eq!(with_contact["complete"], true);
    super::passkeys::agrees(&hub, &d["unsigned"], &with_contact);
    // Before the prompt: the code signing first completes it; adding P to
    // it doesn't.
    let first = with(&d, &[], json!({ "entry0Key": hb.clone(), "cosignKeys": [hb.clone()] }));
    let hint = &first["rule"]["withCosignKeys"];
    assert_eq!((hint["ok"].clone(), hint["counted"].clone()), (json!(true), json!([h(&w.address())])));
    let more = with(&d, &[code.sign(&t)], json!({ "cosignKeys": [hp.clone()] }));
    assert_eq!(
        (more["rule"]["withCosignKeys"]["ok"].clone(), more["rule"]["withCosignKeys"]["code"].clone()),
        (json!(false), json!("0x0212"))
    );

    // A recovery: the code alone, or the contact.
    let d = draft("RECOVERY_START", super::passkeys::body_json(&chain_tx::ops::Op::RecoveryStart(s3_rules)));
    let t = tx_of(&d);
    let none = describe(&hub, &d["unsigned"], &[]);
    assert_eq!(none["rule"]["members"][0]["needs"], json!([[hb.clone()], [hr.clone()]]));
    let alone = describe(&hub, &d["unsigned"], &[code.sign(&t)]);
    assert_eq!(alone["rule"]["members"][0]["needs"], json!([[hb.clone()]]));
    assert_eq!(alone["complete"], true);
    super::passkeys::agrees(&hub, &d["unsigned"], &alone);
    let pair = describe(&hub, &d["unsigned"], &[code.sign(&t), pk.sign(&t)]);
    assert_eq!(pair["rule"]["verdict"]["code"], "0x0212");
    super::passkeys::agrees(&hub, &d["unsigned"], &pair);

    // A payment of S3's money: MONEY for W, P and the code.
    let body = json!({ "assetId": h32(&chain_tx::ids::asset_fake6529()), "amount": "1000", "recipientKind": 2,
                       "recipient": h32(&address_word(&wallet(9))), "memo": h32(&ZERO32) });
    let d = draft("BALANCE_TRANSFER", body.clone());
    let t = tx_of(&d);
    let one = describe(&hub, &d["unsigned"], &[pk.sign(&t)]);
    let wm = &one["rule"]["members"][0];
    assert_eq!((wm["needs"].clone(), wm["met"].clone()), (json!([[hp.clone(), hb.clone()]]), json!(false)));
    assert_eq!((one["rule"]["verdict"]["code"].clone(), one["complete"].clone()), (json!("0x0212"), json!(false)));
    // W isn't counted on P alone: not signed, the rule not met, one more
    // member to go; entry 0 is still W's.
    assert_eq!(
        (wm["signed"].clone(), one["rule"]["meets"].clone(), one["rule"]["fewestMore"].clone()),
        (json!(false), json!(false), json!(1))
    );
    assert_eq!(one["rule"]["entry0Member"], true);
    // W must count for the payment to go, so A's signature can't help.
    assert_eq!(one["rule"]["members"][1]["helps"], false);
    super::passkeys::agrees(&hub, &d["unsigned"], &one);
    // A signs before W is complete: still one more (W, by its needs), A
    // left out; once the code makes W count, P and the code go alone.
    let early = describe(&hub, &d["unsigned"], &[pk.sign(&t), a.sign(&t)]);
    assert_eq!(
        (early["rule"]["meets"].clone(), early["rule"]["fewestMore"].clone(), early["rule"]["canComplete"].clone()),
        (json!(true), json!(1), json!(true))
    );
    assert_eq!(
        (early["rule"]["members"][1]["helps"].clone(), early["rule"]["members"][0]["needs"].clone()),
        (json!(false), json!([[hp.clone(), hb.clone()]]))
    );
    assert_eq!(
        (early["rule"]["leftOut"].clone(), early["complete"].clone(), early["rule"]["verdict"]["code"].clone()),
        (json!([h(&a.address())]), json!(false), json!("0x0212"))
    );
    super::passkeys::agrees(&hub, &d["unsigned"], &early);
    let late = describe(&hub, &d["unsigned"], &[pk.sign(&t), a.sign(&t), code.sign(&t)]);
    assert_eq!(
        (late["rule"]["leftOut"].clone(), late["submit"].as_array().unwrap().len(), late["complete"].clone()),
        (json!([h(&a.address())]), 2, json!(true))
    );
    super::passkeys::agrees(&hub, &d["unsigned"], &late);
    // A row that doesn't prove, or comes twice, counts for no member.
    let odd = describe(&hub, &d["unsigned"], &[pk.sign(&t), [0u8; 65], code.sign(&t), code.sign(&t)]);
    assert_eq!(odd["signatures"][3]["problem"], "twice");
    assert_eq!(
        (odd["signatures"][1].get("member"), odd["signatures"][3].get("member")),
        (Some(&J::Null), Some(&J::Null))
    );
    let ask = with(&d, &[pk.sign(&t)], json!({ "cosignKeys": [hb.clone()] }));
    assert_eq!(
        (ask["rule"]["withCosignKeys"]["ok"].clone(), ask["rule"]["withCosignKeys"]["fits"].clone()),
        (json!(true), json!(true))
    );
    // More keys than a transaction carries co-signers for never fit.
    let many: Vec<String> =
        (0..16).map(|i| h(&Wallet::from_seed(format!("default wallet stray {i}").as_bytes()).address())).collect();
    let crowd = with(&d, &[pk.sign(&t)], json!({ "cosignKeys": many }));
    assert_eq!(
        (crowd["rule"]["withCosignKeys"]["ok"].clone(), crowd["rule"]["withCosignKeys"]["fits"].clone()),
        (json!(false), json!(false))
    );
    let both = describe(&hub, &d["unsigned"], &[pk.sign(&t), code.sign(&t)]);
    assert_eq!(both["complete"], true);
    super::passkeys::agrees(&hub, &d["unsigned"], &both);

    // keyId P, one of W's keys rather than a member: entry 0 is still W's,
    // and P is in already, so W lacks only the code.
    let d = draft_by(&pk, "BALANCE_TRANSFER", body.clone());
    let t = tx_of(&d);
    let none = describe(&hub, &d["unsigned"], &[]);
    assert_eq!(
        (none["rule"]["entry0Member"].clone(), none["rule"]["members"][0]["fits"].clone()),
        (json!(true), json!(true))
    );
    let one = describe(&hub, &d["unsigned"], &[pk.sign(&t)]);
    assert_eq!(
        (one["rule"]["entry0Member"].clone(), one["rule"]["members"][0]["signed"].clone(), one["complete"].clone()),
        (json!(true), json!(false), json!(false))
    );
    super::passkeys::agrees(&hub, &d["unsigned"], &one);
    let both = describe(&hub, &d["unsigned"], &[pk.sign(&t), code.sign(&t)]);
    assert_eq!((both["rule"]["members"][0]["signed"].clone(), both["complete"].clone()), (json!(true), json!(true)));
    super::passkeys::agrees(&hub, &d["unsigned"], &both);

    // A at entry 0 meets 1 of 2 alone: W's P, short of W's rule, would
    // refuse the whole transaction, so it is left out with W.
    let d = draft_by(&a, "BALANCE_TRANSFER", body);
    let t = tx_of(&d);
    let extra = describe(&hub, &d["unsigned"], &[a.sign(&t), pk.sign(&t)]);
    assert_eq!(
        (extra["signatures"][1]["member"].clone(), extra["rule"]["members"][0]["met"].clone()),
        (json!(h(&w.address())), json!(false))
    );
    assert_eq!(
        (extra["rule"]["leftOut"].clone(), extra["submit"].as_array().unwrap().len()),
        (json!([h(&w.address())]), 1)
    );
    assert_eq!((extra["rule"]["verdict"]["ok"].clone(), extra["complete"].clone()), (json!(true), json!(true)));
    super::passkeys::agrees(&hub, &d["unsigned"], &extra);

    // A nonce skip: POLICY for W, but not one of the four operations a
    // contact signs, so P and the code alone; the contact's key counts for
    // no member.
    let d = draft("NONCE_SKIP", json!({ "keyId": h32(&ZERO32), "lane": 9, "newNext": 1u64 << 20 }));
    let t = tx_of(&d);
    let with_r = describe(&hub, &d["unsigned"], &[pk.sign(&t), contact.sign(&t)]);
    assert_eq!(with_r["rule"]["members"][0]["needs"], json!([[hp.clone(), hb.clone()]]));
    assert_eq!(
        (with_r["signatures"][1]["problem"].clone(), with_r["signatures"][1]["member"].clone()),
        (json!("not_member"), J::Null)
    );
    assert_eq!(with_r["complete"], false);
    super::passkeys::agrees(&hub, &d["unsigned"], &with_r);
    let pair = describe(&hub, &d["unsigned"], &[pk.sign(&t), code.sign(&t)]);
    assert_eq!(pair["complete"], true);
    super::passkeys::agrees(&hub, &d["unsigned"], &pair);
}

/// From rule version 13 a member wallet's contact (a HELPER key of its own
/// rules) counts for no member of a shared account, in describe as in step
/// 9; before it, as rule version 10 shipped, the contact counts for its
/// wallet on the four operations it may sign. For S3 (`s3_state`), W the
/// default wallet, at rule versions 12 and 13:
/// - a recovery (RECOVERY_START) needs the code alone or the contact
///   before, the code alone from rule version 13; the contact alone at
///   entry 0 counts for W and completes it before, and from rule version
///   13 counts for no member, refused 0x0205 naming entry 0;
/// - `cosignKeys` with the contact alone answers the same before the
///   prompt: W counted before, no member and 0x0205 from rule version 13;
/// - a stop (POLICY_CANCEL) needs the code alone, or P and the contact,
///   before, the code alone from rule version 13: P and the contact
///   complete it before, and from rule version 13 the contact's row names
///   no member and the stop is short;
/// - a change of S3's rules (POLICY_SET) needs P and the code, or P and
///   the contact, before, P and the code from rule version 13: P and the
///   contact complete it before, and from rule version 13 the contact's row
///   names no member and W, P alone, is short of its rule.
///
/// Each answer agrees with step 9.
#[test]
fn a_member_wallets_contact_counts_for_it_before_rule_version_13_and_never_from_it() {
    let S3 { s, rules: s3_rules, w, pk, code, contact } = s3_state();
    let (hp, hb, hr, hw) = (h(&pk.address()), h(&code.address()), h(&contact.address()), h(&w.address()));
    let tx_of = |d: &J| chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    for (helpers_never, at) in [(false, "rule version 12"), (true, "rule version 13")] {
        let hub = Hub::open(&dir(if helpers_never { "policy-rv13-contact" } else { "policy-rv12-contact" })).unwrap();
        let opens: &[Opens] = if helpers_never { &[chain_tx::member_helpers::open] } else { &[] };
        hub.set_views(views_from_10(&s, opens));
        let draft = |op_type: &str, body: J| s3_draft(&hub, &w, op_type, body);

        // A recovery: the contact alone counts for W only before.
        let recovery = chain_tx::ops::Op::RecoveryStart(s3_rules.clone());
        let d = draft("RECOVERY_START", super::passkeys::body_json(&recovery));
        let t = tx_of(&d);
        let none = describe(&hub, &d["unsigned"], &[]);
        let needs = match helpers_never {
            false => json!([[hb.clone()], [hr.clone()]]),
            true => json!([[hb.clone()]]),
        };
        assert_eq!(none["rule"]["members"][0]["needs"], needs, "{at}");
        let alone = describe(&hub, &d["unsigned"], &[contact.sign(&t)]);
        let wm = &alone["rule"]["members"][0];
        let row = &alone["signatures"][0];
        match helpers_never {
            false => {
                assert_eq!((row["role"].clone(), row["member"].clone()), (json!(0), json!(hw.clone())), "{at}");
                assert_eq!((wm["keys"].clone(), wm["met"].clone()), (json!([hr.clone()]), json!(true)), "{at}");
                assert_eq!(alone["complete"], true, "{at}");
            }
            true => {
                assert_eq!((row["role"].clone(), row["member"].clone()), (json!(0), J::Null), "{at}");
                assert_eq!((wm["keys"].clone(), wm["met"].clone()), (json!([]), J::Null), "{at}");
                assert_eq!(
                    (alone["rule"]["verdict"]["code"].clone(), alone["complete"].clone()),
                    (json!("0x0205"), json!(false)),
                    "{at}"
                );
            }
        }
        super::passkeys::agrees(&hub, &d["unsigned"], &alone);
        let hinted = describe_with(&hub, &d, &[], json!({ "entry0Key": hr.clone(), "cosignKeys": [hr.clone()] }));
        let hint = &hinted["rule"]["withCosignKeys"];
        let counted = match helpers_never {
            false => (json!([hw.clone()]), json!(true), J::Null),
            true => (json!([]), json!(false), json!("0x0205")),
        };
        assert_eq!((hint["counted"].clone(), hint["ok"].clone(), hint["code"].clone()), counted, "{at}");

        // A stop: P and the contact complete it only before.
        let cancel = chain_tx::ops::Op::PolicyCancel(chain_tx::ops::PolicyCancel {
            kind: chain_tx::ops::CANCEL_WEAKENING,
            proposal_id: ZERO32,
        });
        let d = draft("POLICY_CANCEL", super::passkeys::body_json(&cancel));
        let t = tx_of(&d);
        let none = describe(&hub, &d["unsigned"], &[]);
        let needs = match helpers_never {
            false => json!([[hb.clone()], [hp.clone(), hr.clone()]]),
            true => json!([[hb.clone()]]),
        };
        assert_eq!(none["rule"]["members"][0]["needs"], needs, "{at}");
        let pair = describe(&hub, &d["unsigned"], &[pk.sign(&t), contact.sign(&t)]);
        let row = &pair["signatures"][1];
        let read = (row["problem"].clone(), row["member"].clone(), pair["complete"].clone());
        match helpers_never {
            false => assert_eq!(read, (J::Null, json!(hw.clone()), json!(true)), "{at}"),
            true => assert_eq!(read, (json!("not_member"), J::Null, json!(false)), "{at}"),
        }
        super::passkeys::agrees(&hub, &d["unsigned"], &pair);

        // A change of S3's rules: P and the contact meet W's POLICY only
        // before.
        let set = chain_tx::ops::Op::PolicySet(s3_rules.clone());
        let d = draft("POLICY_SET", super::passkeys::body_json(&set));
        let t = tx_of(&d);
        let none = describe(&hub, &d["unsigned"], &[]);
        let needs = match helpers_never {
            false => json!([[hp.clone(), hb.clone()], [hp.clone(), hr.clone()]]),
            true => json!([[hp.clone(), hb.clone()]]),
        };
        assert_eq!(none["rule"]["members"][0]["needs"], needs, "{at}, POLICY_SET");
        let pair = describe(&hub, &d["unsigned"], &[pk.sign(&t), contact.sign(&t)]);
        let row = &pair["signatures"][1];
        let read = (row["problem"].clone(), row["member"].clone(), pair["complete"].clone());
        match helpers_never {
            false => assert_eq!(read, (J::Null, json!(hw.clone()), json!(true)), "{at}, POLICY_SET"),
            true => assert_eq!(read, (json!("not_member"), J::Null, json!(false)), "{at}, POLICY_SET"),
        }
        super::passkeys::agrees(&hub, &d["unsigned"], &pair);
    }
}

/// From rule version 13 a shared account's cancel that counts a member
/// through its STOP rule needs a change of its kind waiting in the
/// account's record, in describe as in step 9 (`shared_cancels`). On S3
/// (`s3_state`), W's code B alone, which meets W's STOP, cancels S3's
/// recovery:
/// - with nothing waiting it completes at rule version 12, and at 13 its
///   verdict is 0x1002, incomplete, as step 9 refuses it; `cosignKeys`
///   answers the same before the prompt;
/// - with a recovery waiting, not yet due, it completes at both;
/// - A alone, a plain member, completes at both with nothing waiting: its
///   handler's to refuse, as rule version 10 shipped it.
///
/// Each answer agrees with step 9.
#[test]
fn a_members_stop_cancel_needs_its_kind_waiting_in_describe_from_rule_version_13() {
    let [a, ..] = wallets();
    let S3 { s, rules: s3_rules, w, code, .. } = s3_state();
    let hb = h(&code.address());
    let tx_of = |d: &J| chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let cancel = chain_tx::ops::Op::PolicyCancel(chain_tx::ops::PolicyCancel {
        kind: chain_tx::ops::CANCEL_RECOVERY,
        proposal_id: ZERO32,
    });
    let body = super::passkeys::body_json(&cancel);
    let mut recovering = s.fork();
    let pending = chain_exec::typed::PendingPolicy {
        kind: chain_exec::typed::PendingPolicy::RECOVERY,
        policy: s3_rules.clone(),
        applies_at_ms: u64::MAX / 4,
    };
    let rec = AccountPolicy { policy: s3_rules, pending: Some(pending), seq: 0 };
    chain_exec::policy::put(&mut recovering, &S3_ID, &rec).unwrap();
    for (cancels_wait, at) in [(false, "rule version 12"), (true, "rule version 13")] {
        let opens: &[Opens] = if cancels_wait { &[chain_tx::shared_cancels::open] } else { &[] };
        for (state, what, tag) in [(&s, "nothing waiting", "none"), (&recovering, "a recovery waiting", "recovery")] {
            let hub = Hub::open(&dir(&format!("policy-rv13-cancel-{}-{tag}", u8::from(cancels_wait)))).unwrap();
            hub.set_views(views_from_10(state, opens));
            // W's code B alone: W counted through its STOP rule.
            let d = s3_draft(&hub, &w, "POLICY_CANCEL", body.clone());
            let by_b = describe(&hub, &d["unsigned"], &[code.sign(&tx_of(&d))]);
            assert_eq!(by_b["rule"]["members"][0]["met"], true, "{at}, {what}");
            let refused = cancels_wait && what == "nothing waiting";
            match refused {
                false => assert_eq!(by_b["complete"], true, "{at}, {what}"),
                true => assert_eq!(
                    (by_b["rule"]["verdict"]["code"].clone(), by_b["complete"].clone()),
                    (json!("0x1002"), json!(false)),
                    "{at}, {what}"
                ),
            }
            super::passkeys::agrees(&hub, &d["unsigned"], &by_b);
            let hinted = describe_with(&hub, &d, &[], json!({ "entry0Key": hb.clone(), "cosignKeys": [hb.clone()] }));
            let hint = &hinted["rule"]["withCosignKeys"];
            let want = if refused { (json!(false), json!("0x1002")) } else { (json!(true), J::Null) };
            assert_eq!((hint["ok"].clone(), hint["code"].clone()), want, "{at}, {what}: cosignKeys");
            // A alone, a plain member: left as shipped.
            let d = s3_draft(&hub, &a, "POLICY_CANCEL", body.clone());
            let by_a = describe(&hub, &d["unsigned"], &[a.sign(&tx_of(&d))]);
            assert_eq!(by_a["complete"], true, "A alone, {at}, {what}");
            super::passkeys::agrees(&hub, &d["unsigned"], &by_a);
        }
    }
}

/// From rule version 13 a shared account's cancel of a control change, which
/// it never holds, is refused at step 9, 0x1002 naming field 2, whoever
/// signs, in describe as in step 9 (`shared_cancels`); before it, it
/// completes, its handler's to refuse. On S3 (`s3_state`) under the identity
/// control rule, which takes kind 4, W's code B alone (keyId W), then A
/// alone, a plain member. Each answer agrees with step 9.
#[test]
fn a_shared_accounts_control_change_cancel_is_refused_in_describe_from_rule_version_13() {
    let [a, ..] = wallets();
    let S3 { s, w, code, .. } = s3_state();
    let tx_of = |d: &J| chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let cancel = chain_tx::ops::Op::PolicyCancel(chain_tx::ops::PolicyCancel {
        kind: chain_tx::ops::CANCEL_CONTROL,
        proposal_id: [4; 32],
    });
    let body = super::passkeys::body_json(&cancel);
    for (cancels_wait, at) in [(false, "rule version 12"), (true, "rule version 13")] {
        let opens: &[Opens] = match cancels_wait {
            false => &[chain_tx::control::open],
            true => &[chain_tx::control::open, chain_tx::shared_cancels::open],
        };
        let hub = Hub::open(&dir(&format!("policy-rv13-control-{}", u8::from(cancels_wait)))).unwrap();
        hub.set_views(views_from_10(&s, opens));
        for (by, key, who) in [(&w, &code, "W's B"), (&a, &a, "A alone")] {
            let d = s3_draft(&hub, by, "POLICY_CANCEL", body.clone());
            let answer = describe(&hub, &d["unsigned"], &[key.sign(&tx_of(&d))]);
            let verdict = &answer["rule"]["verdict"];
            match cancels_wait {
                false => assert_eq!(answer["complete"], true, "{who}, {at}"),
                true => assert_eq!(
                    (verdict["code"].clone(), verdict["detail"].clone(), answer["complete"].clone()),
                    (json!("0x1002"), json!(0x0002_0000), json!(false)),
                    "{who}, {at}"
                ),
            }
            super::passkeys::agrees(&hub, &d["unsigned"], &answer);
        }
    }
}

/// From rule version 10 a shared account of plain members answers as rule
/// version 9 does: S's 2 of 3 with all three signed goes with A and one
/// other, the third left out, complete, and step 9 admits the list it
/// sends.
#[test]
fn a_plain_shared_accounts_extra_signer_is_left_out_from_rule_version_10() {
    let s = policy_state();
    let hub = Hub::open(&dir("policy-rv10-three")).unwrap();
    hub.set_views(views10(&s));
    let [a, b, c] = wallets();
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "BALANCE_TRANSFER",
            "principal": h32(&S_ID),
            "signer": h(&a.address()),
            "cosigners": [h(&b.address())],
            "validForMs": 3_600_000u64,
            "body": { "assetId": h32(&chain_tx::ids::asset_fake6529()), "amount": "1000", "recipientKind": 2, "recipient": h32(&address_word(&wallet(9))), "memo": h32(&ZERO32) },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let (sa, sb, sc) = (a.sign(&tx_id), b.sign(&tx_id), c.sign(&tx_id));
    let two = describe(&hub, &d["unsigned"], &[sa, sb]);
    assert_eq!((two["complete"].clone(), two["rule"]["verdict"]["ok"].clone()), (json!(true), json!(true)));
    super::passkeys::agrees(&hub, &d["unsigned"], &two);
    let three = describe(&hub, &d["unsigned"], &[sa, sb, sc]);
    assert_eq!(
        (three["complete"].clone(), three["rule"]["canComplete"].clone(), three["rule"]["verdict"]["ok"].clone()),
        (json!(true), json!(true), json!(true))
    );
    assert_eq!(three["rule"]["leftOut"].as_array().unwrap().len(), 1);
    assert_eq!(three["submit"].as_array().unwrap().len(), 2);
    assert_eq!(three["submit"][0]["sig"], json!(h(&sa)));
    assert!(three["rule"]["members"].as_array().unwrap().iter().all(|m| m["helps"] == false));
    super::passkeys::agrees(&hub, &d["unsigned"], &three);
    // field by field, rule version 9's answer
    hub.set_views(views9(&s));
    let nine = describe(&hub, &d["unsigned"], &[sa, sb, sc]);
    for k in ["meets", "canComplete", "fewestMore", "leftOut", "entry0Member"] {
        assert_eq!(three["rule"][k], nine["rule"][k], "{k}");
    }
    assert_eq!(
        (three["complete"].clone(), three["submit"].clone()),
        (nine["complete"].clone(), nine["submit"].clone())
    );
}

/// `needs_of` lists exactly the key sets chain-tx's `member_minimal` takes
/// for every class, lock and set of the member's own keys, smallest first,
/// then in member order. An EVERYDAY class takes P alone, or P and the
/// code by MONEY's rule, while unlocked, and P and the code alone while
/// locked; none of a shared account's five operations is EVERYDAY for a
/// member, so no request reaches it today.
#[test]
fn a_member_wallets_key_sets_are_the_ones_member_minimal_takes() {
    let needs = super::super::policy::needs_of;
    let (p, b, r) = ([0x11; 20], [0x22; 20], [0x33; 20]);
    let wp = default_wallet(&p, &b, &r);
    assert_eq!(needs(&wp, Some(class::EVERYDAY), false, 0b111), vec![0b001, 0b011]);
    assert_eq!(needs(&wp, Some(class::EVERYDAY), true, 0b111), vec![0b011]);
    assert_eq!(needs(&wp, Some(class::POLICY), false, 0b111), vec![0b011, 0b101]);
    assert_eq!(needs(&wp, Some(class::POLICY), false, 0b011), vec![0b011], "the contact's key not its own");
    assert_eq!(needs(&wp, Some(class::STOP), false, 0b111), vec![0b010, 0b101]);
    assert_eq!(needs(&wp, Some(class::RECOVERY), false, 0b111), vec![0b010, 0b100]);
    assert!(needs(&wp, None, false, 0b111).is_empty());
    for cl in [class::MONEY, class::POLICY, class::STOP, class::RECOVERY, class::EVERYDAY] {
        for locked in [false, true] {
            for own in 0..=0b111u16 {
                let want: Vec<u16> = (1..=0b111u16)
                    .filter(|&x| x & !own == 0 && chain_tx::envelope::member_minimal(&wp, cl, x, locked))
                    .collect();
                let mut got = needs(&wp, Some(cl), locked, own);
                got.sort_unstable();
                assert_eq!(got, want, "class {cl} locked {locked} own {own:03b}");
            }
        }
    }
    // 2 of 4: in member order, [0, 3] before [1, 2].
    let key = |i: u8| PolicyMember { kind: chain_tx::shared::MEMBER_WALLET, id: address_word(&[i; 20]) };
    let four = chain_tx::wallet_rules::WalletPolicy::from_rules(
        (1..=4).map(key).collect(),
        vec![(class::MONEY, k_of(2, 4)), (class::POLICY, k_of(2, 4))],
        0,
        7,
    );
    assert_eq!(needs(&four, Some(class::MONEY), false, 0b1111), vec![0b0011, 0b0101, 0b1001, 0b0110, 0b1010, 0b1100]);
}

const S5_ID: B32 = [0x61; 32];

/// A member wallet of 16 keys under 8 of 16 has 12,870 key sets: describe
/// lists the first 16, smallest first then in member order, and says there
/// are more (`needsMore`).
#[test]
fn a_member_wallets_key_sets_are_listed_sixteen_at_most() {
    let mut s = policy_state();
    let [a, ..] = wallets();
    let w = Wallet::from_seed(b"sixteen keys w");
    let ks: Vec<[u8; 20]> =
        (0..16).map(|i| Wallet::from_seed(format!("sixteen keys {i}").as_bytes()).address()).collect();
    let key = |x: &[u8; 20]| PolicyMember { kind: 1, id: address_word(x) };
    let wp = chain_tx::wallet_rules::WalletPolicy::from_rules(
        ks.iter().map(key).collect(),
        vec![(class::MONEY, k_of(8, 16)), (class::POLICY, k_of(8, 16))],
        0,
        7,
    );
    assert_eq!(super::super::policy::needs_of(&wp, Some(class::MONEY), false, 0xffff).len(), 12_870);
    chain_exec::wallet::put(&mut s, &w.address(), &chain_exec::wallet::WalletRecord::first(wp), false).unwrap();
    let pr =
        Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 5, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S5_ID), &pr).unwrap();
    let pol = Policy::from_rules(
        vec![key(&w.address()), key(&a.address())],
        vec![(class::MONEY, k_of(1, 2)), (class::POLICY, k_of(1, 2))],
    );
    chain_exec::policy::put(&mut s, &S5_ID, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    let hub = Hub::open(&dir("policy-rv10-sixteen")).unwrap();
    hub.set_views(views10(&s));
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "BALANCE_TRANSFER",
            "principal": h32(&S5_ID),
            "signer": h(&a.address()),
            "validForMs": 3_600_000u64,
            "body": { "assetId": h32(&chain_tx::ids::asset_fake6529()), "amount": "1000", "recipientKind": 2, "recipient": h32(&address_word(&wallet(9))), "memo": h32(&ZERO32) },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let one = describe(&hub, &d["unsigned"], &[a.sign(&tx_id)]);
    let wm = &one["rule"]["members"][0];
    let listed = wm["needs"].as_array().unwrap();
    assert_eq!((listed.len(), wm["needsMore"].clone()), (16, json!(true)));
    let first: Vec<J> = ks[..8].iter().map(|k| json!(h(k))).collect();
    assert_eq!(listed[0], J::Array(first));
    assert_eq!(listed[1][7], json!(h(&ks[8])), "then the next in member order");
    assert_eq!(one["complete"], true);
}
