//! Drafts and submits for wallets that sign with keyType 5 (a raw P-256
//! key) or 6 (a passkey), rule version 9 (proposed): the draft's signer
//! and its stand-in proof, the co-signers' and the joiner's key types, and
//! the submit's step 8 with the proof. The rule sets here are the shared
//! accounts row's with the passkeys row's key types
//! (`chain_tx::passkeys::open`); the module's own, row 6's, takes neither.

use chain_exec::wallet::{self as wallet_state, WalletRecord};
use chain_tx::passkeys::{self, KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use chain_tx::shared::{class, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sig::auth_flag;
use chain_tx::testing::{P256Wallet, Passkey};
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::{self as wr, RecoveryStart2, WalletPolicy};

use super::*;

/// `views_of(s)` over the shared accounts row's rule sets, with the
/// passkeys row's key types when `open`.
fn views_with(s: &State, open: bool) -> Views {
    let mut v = views_of(s, None);
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| {
        let mut r = r.clone().into_multisig_preview();
        if open {
            let mut d = Definition::of(&r);
            passkeys::open(&mut d);
            r.define(&d);
        }
        r
    });
    v.schedule = Arc::new(sched);
    v
}

/// `views_of(s)` over a schedule whose rule sets take keyTypes 5 and 6.
fn passkey_views(s: &State) -> Views {
    views_with(s, true)
}

fn passkey_hub(name: &str) -> Arc<Hub> {
    let hub = hub(name);
    hub.set_views(passkey_views(&state()));
    hub
}

/// IDENTITY_CREATE at principal zero for the wallet at `signer`, signed
/// with `key_type`, and `extra` fields of the request.
fn create(key_type: u8, signer: &[u8; 20], extra: J) -> J {
    let mut req = json!({
        "opType": "IDENTITY_CREATE",
        "keyType": key_type,
        "signer": h(signer),
        "body": { "handle": "", "profileDocCid": "0x" },
    });
    for (k, v) in extra.as_object().unwrap() {
        req[k] = v.clone();
    }
    req
}

fn tx_id_of(d: &J) -> B32 {
    chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap()
}

fn submit_body(d: &J, e: &chain_tx::header::SigEntry) -> J {
    json!({
        "unsigned": d["unsigned"],
        "signatures": [{ "role": e.role, "keyType": e.key_type, "sig": h(&e.sig), "proof": h(&e.proof) }],
    })
}

#[test]
fn a_p256_wallets_draft_submits_with_its_key_in_the_proof() {
    let hub = passkey_hub("passkey-p256");
    let k = P256Wallet::from_seed(b"api mode recovery code");
    let r = post(&hub, "/v1/draft", &create(KEY_TYPE_P256, &k.address(), json!({})));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    assert_eq!(d["envelope"]["header"]["keyType"], 5);
    assert_eq!(d["envelope"]["header"]["keyId"], h32(&k.key_id()));
    assert_eq!(d["signatures"][0], json!({ "role": 0, "keyType": 5, "signer": h(&k.address()), "proofBytes": 33 }));
    let tx_id = tx_id_of(&d);
    let signed = submit_body(&d, &k.entry(&tx_id));
    // Step 8 passes here; no pool yet.
    assert_eq!(post(&hub, "/v1/submit", &signed).status, 503);
    hub.set_driver(driver(tx_id));
    let r = post(&hub, "/v1/submit", &signed);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["data"]["txId"], d["txId"]);
    // Another key, its own proof: its key address is not the wallet's.
    let other = P256Wallet::from_seed(b"api mode someone else's key");
    let r = post(&hub, "/v1/submit", &submit_body(&d, &other.entry(&tx_id)));
    assert_eq!(r.status, 422);
    assert!(r.json()["error"]["message"].as_str().unwrap().starts_with("0x0201 BAD_SIGNATURE"), "{}", r.json());
    // A key description that does not decode: KEY_DESC, before the pool.
    let mut bad = k.entry(&tx_id);
    bad.proof[0] = 4;
    let r = post(&hub, "/v1/submit", &submit_body(&d, &bad));
    assert_eq!(r.status, 422);
    let m = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(m.starts_with(&format!("0x{:04X} ", passkeys::KEY_DESC)), "{m}");
}

#[test]
fn a_passkeys_draft_counts_its_largest_proof_and_submits_with_it() {
    let hub = passkey_hub("passkey-webauthn");
    let pk = Passkey::new(b"api mode phone", "6529.io");
    let r = post(&hub, "/v1/draft", &create(KEY_TYPE_WEBAUTHN, &pk.address(), json!({})));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let row = &d["signatures"][0];
    assert_eq!((row["keyType"].clone(), row["proofBytes"].clone()), (json!(6), json!(draft::WEBAUTHN_DRAFT_PROOF)));
    // The draft's size counts the stand-in: a P-256 key's 33 bytes, or a
    // passkey's default 279, or what its caller says.
    let size = |req: J| {
        let r = post(&hub, "/v1/draft", &req);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"]["fee"]["sizeBytes"].as_u64().unwrap()
    };
    let k = P256Wallet::from_seed(b"api mode recovery code");
    let five = size(create(KEY_TYPE_P256, &k.address(), json!({})));
    let six = size(create(KEY_TYPE_WEBAUTHN, &pk.address(), json!({})));
    let small = size(create(KEY_TYPE_WEBAUTHN, &pk.address(), json!({ "proofBytes": 63 })));
    assert_eq!(six - five, (draft::WEBAUTHN_DRAFT_PROOF - 33) as u64);
    assert_eq!(six - small, (draft::WEBAUTHN_DRAFT_PROOF - 63) as u64);
    // Its signature, as Chrome writes it on 6529.io, submits.
    let tx_id = tx_id_of(&d);
    let signed = submit_body(&d, &pk.entry(&tx_id));
    assert_eq!(post(&hub, "/v1/submit", &signed).status, 503, "step 8 passes; no pool yet");
    // UV missing on a key that requires it: WEBAUTHN_FLAGS, named.
    let no_uv = Passkey { flags: auth_flag::UP, ..pk.clone() };
    let r = post(&hub, "/v1/submit", &submit_body(&d, &no_uv.entry(&tx_id)));
    assert_eq!(r.status, 422);
    assert!(r.json()["error"]["message"].as_str().unwrap().starts_with("0x0211 WEBAUTHN_FLAGS"), "{}", r.json());
}

#[test]
fn a_proof_size_its_key_type_cannot_have_is_refused() {
    let hub = passkey_hub("passkey-sizes");
    let k = P256Wallet::from_seed(b"api mode recovery code");
    let w = Wallet::from_seed(b"api mode an ethereum key");
    for (kt, a, n) in [(5u8, k.address(), 34u64), (6, k.address(), 56), (6, k.address(), 536), (1, w.address(), 10)] {
        let r = post(&hub, "/v1/draft", &create(kt, &a, json!({ "proofBytes": n })));
        assert_eq!(r.status, 400, "keyType {kt}, proofBytes {n}: {}", String::from_utf8_lossy(&r.body));
        assert!(r.json()["error"]["message"].as_str().unwrap().starts_with(&format!("proofBytes {n}")));
    }
    // Every other key type is named in the refusal.
    let r = post(&hub, "/v1/draft", &create(7, &k.address(), json!({})));
    assert_eq!(r.status, 400);
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("6 (a passkey)"), "{}", r.json());
}

#[test]
fn co_signers_and_joiners_of_keytypes_5_and_6_are_counted() {
    let hub = passkey_hub("passkey-cosigners");
    let a = Wallet::from_seed(b"api mode passkey cosigner a");
    let b = Wallet::from_seed(b"api mode passkey cosigner b");
    let pk = Passkey::new(b"api mode phone", "6529.io");
    let mut s = state();
    identity(&mut s, &pid(8), &[a.address(), b.address(), pk.address()], "");
    hub.set_views(passkey_views(&s));
    let remove = |cosigners: J| {
        let r = post(
            &hub,
            "/v1/draft",
            &json!({
                "opType": "IDENTITY_REMOVE",
                "principal": h32(&pid(8)),
                "signer": h(&a.address()),
                "cosigners": cosigners,
                "body": { "wallet": h(&a.address()) },
            }),
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"].clone()
    };
    let by_key1 = remove(json!([h(&b.address())]));
    let by_passkey = remove(json!([{ "signer": h(&pk.address()), "keyType": 6 }]));
    let rows = by_passkey["signatures"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1], json!({ "role": 2, "keyType": 6, "signer": h(&pk.address()), "proofBytes": 279 }));
    // A passkey's sigWork in place of an Ethereum key's: 135,000 against
    // 90,000.
    let work = |d: &J| d["fee"]["maxWork"].as_str().unwrap().parse::<u64>().unwrap();
    assert_eq!(work(&by_passkey) - work(&by_key1), 135_000 - 90_000);
    // Both kinds at once, ordered by address; a key type the rule version
    // doesn't take, and the signer as its own co-signer, refused.
    let both = remove(json!([{ "signer": h(&pk.address()), "keyType": 6 }, h(&b.address())]));
    let signers: Vec<J> = both["signatures"].as_array().unwrap()[1..].iter().map(|r| r["signer"].clone()).collect();
    let mut want = vec![h(&pk.address()), h(&b.address())];
    want.sort();
    assert_eq!(signers, want.into_iter().map(J::from).collect::<Vec<_>>());
    for bad in [json!([{ "signer": h(&b.address()), "keyType": 2 }]), json!([{ "signer": h(&a.address()) }])] {
        let r = post(
            &hub,
            "/v1/draft",
            &json!({
                "opType": "IDENTITY_REMOVE",
                "principal": h32(&pid(8)),
                "signer": h(&a.address()),
                "cosigners": bad,
                "body": { "wallet": h(&a.address()) },
            }),
        );
        assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    }
    // A passkey joins: its entry is keyType 6 with its proof counted.
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "IDENTITY_JOIN",
            "principal": h32(&pid(1)),
            "signer": h(&wallet(1)),
            "joinerKeyType": 6,
            "joinerProofBytes": 63,
            "body": { "wallet": h(&pk.address()) },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let rows = r.json()["data"]["signatures"].clone();
    assert_eq!(rows[1], json!({ "role": 4, "keyType": 6, "signer": h(&pk.address()), "proofBytes": 63 }));
}

#[test]
fn the_row_before_takes_no_passkey_wallet() {
    // The shared accounts row without the passkeys row lists keyTypes 1
    // and 2 alone, as the module's own rule sets, row 6's, do.
    let hub = hub("passkey-before");
    hub.set_views(views_with(&state(), false));
    let k = P256Wallet::from_seed(b"api mode recovery code");
    for kt in [KEY_TYPE_P256, KEY_TYPE_WEBAUTHN] {
        let r = post(&hub, "/v1/draft", &create(kt, &k.address(), json!({})));
        assert_eq!(r.status, 422, "{}", String::from_utf8_lossy(&r.body));
        let m = r.json()["error"]["message"].as_str().unwrap().to_string();
        assert!(m.starts_with("0x0204 KEY_TYPE_NOT_ALLOWED"), "{m}");
        assert!(m.ends_with(draft::NO_PASSKEY_WALLETS_WORDS), "{m}");
    }
    // Nor a signed one: admission refuses it before the pool.
    let pk_hub = passkey_hub("passkey-before-signed");
    let r = post(&pk_hub, "/v1/draft", &create(KEY_TYPE_P256, &k.address(), json!({})));
    let d = r.json()["data"].clone();
    let signed = submit_body(&d, &k.entry(&tx_id_of(&d)));
    let r = post(&hub, "/v1/submit", &signed);
    assert_eq!(r.status, 422);
    assert!(r.json()["error"]["message"].as_str().unwrap().starts_with("0x0204 KEY_TYPE_NOT_ALLOWED"), "{}", r.json());
}

/// The rule sets with the wallet rules row too (`wallet_rules::open`):
/// Policy version 2 on address accounts, WALLET_LOCK, NEW_SIGNER.
fn wallet_views(s: &State) -> Views {
    let mut v = views_of(s, None);
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| {
        let mut r = r.clone().into_multisig_preview();
        let mut d = Definition::of(&r);
        passkeys::open(&mut d);
        wr::open(&mut d);
        r.define(&d);
        r
    });
    v.schedule = Arc::new(sched);
    v
}

/// "Any one of `ids`" for every class: a policy the draft reads, of
/// wallet members.
fn any_of(ids: &[[u8; 20]]) -> WalletPolicy {
    let n = ids.len() as u8;
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(4, (0..n).collect(), vec![1]));
        nodes
    };
    let members = ids.iter().map(|a| PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }).collect();
    let classes = [class::MONEY, class::POLICY, class::RECOVERY, class::EVERYDAY];
    WalletPolicy::from_rules(members, classes.iter().map(|c| (*c, rule())).collect(), 100 * 10u128.pow(18), 7)
}

/// The JSON body of `op` as the draft takes it: its typed data's.
pub(super) fn body_json(op: &chain_tx::ops::Op) -> J {
    let tx = chain_tx::envelope::SignedTx {
        network_id: NID,
        header: chain_tx::header::TxHeader::default(),
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    crate::send::typed_data(&tx).expect("typed data")["message"]["body"].clone()
}

#[test]
fn a_wallet_with_a_policy_signs_through_its_members() {
    let hub = hub("wallet-policy");
    let phone = Passkey::new(b"api mode wallet phone", "6529.io");
    let code = P256Wallet::from_seed(b"api mode wallet recovery code");
    // W was born from the phone's passkey; its policy names the phone and
    // the recovery code.
    let w = phone.address();
    let mut s = state();
    wallet_state::put(&mut s, &w, &WalletRecord::first(any_of(&[phone.address(), code.address()])), false).unwrap();
    hub.set_views(wallet_views(&s));
    let pay = |member: Option<[u8; 20]>, kt: u8| {
        let mut req = json!({
            "opType": "BALANCE_TRANSFER",
            "keyType": kt,
            "signer": h(&w),
            "body": { "assetId": h32(&chain_tx::ids::asset_fake6529()), "amount": "1", "recipientKind": 2,
                      "recipient": h32(&address_word(&wallet(9))), "memo": null },
        });
        if let Some(m) = member {
            req["member"] = json!(h(&m));
        }
        post(&hub, "/v1/draft", &req)
    };
    // The recovery code signs for W: its row, and W's namespace.
    let r = pay(Some(code.address()), KEY_TYPE_P256);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    assert_eq!(d["walletPolicy"], json!(true));
    assert_eq!(d["envelope"]["header"]["keyId"], h32(&address_word(&w)));
    assert_eq!(d["signatures"][0]["signer"], json!(h(&code.address())));
    // Step 8 proves the code's key, a member: the submit passes here.
    let tx_id = tx_id_of(&d);
    let signed = submit_body(&d, &code.entry(&tx_id));
    assert_eq!(post(&hub, "/v1/submit", &signed).status, 503, "step 8 passes; no pool yet");
    // The same signature for a wallet with no policy is not W's own key.
    hub.set_views(wallet_views(&state()));
    let r = post(&hub, "/v1/submit", &signed);
    assert_eq!(r.status, 422);
    assert!(r.json()["error"]["message"].as_str().unwrap().starts_with("0x0201 BAD_SIGNATURE"), "{}", r.json());
    hub.set_views(wallet_views(&s));
    // The bound counts W's AccountPolicy at its most and the bucket's read:
    // the phone's own draft against the same draft with no policy.
    let with = pay(None, KEY_TYPE_WEBAUTHN).json()["data"].clone();
    assert_eq!(with["signatures"][0]["signer"], json!(h(&w)), "W's own key by default");
    hub.set_views(wallet_views(&state()));
    let without = pay(None, KEY_TYPE_WEBAUTHN).json()["data"].clone();
    assert_eq!(without["walletPolicy"], json!(false));
    let work = |d: &J| d["fee"]["maxWork"].as_str().unwrap().parse::<u64>().unwrap();
    let read = Rules::v1(NID).into_multisig_preview().prices().read();
    assert_eq!(work(&with) - work(&without), wr::WALLET_POLICY_READ_MAX + read);
    // A member a wallet with no policy can't have, and a key not in W's
    // policy: refused at the draft.
    assert_eq!(pay(Some(code.address()), KEY_TYPE_P256).status, 400);
    hub.set_views(wallet_views(&s));
    assert_eq!(pay(Some(wallet(7)), 1).status, 400);
    // The row 6 rule sets have no wallet rules: no walletPolicy to say.
    let old = super::hub("wallet-policy-row6");
    let r = post(
        &old,
        "/v1/draft",
        &json!({ "opType": "IDENTITY_CREATE", "signer": h(&wallet(5)), "body": { "handle": "x_one", "profileDocCid": "0x" } }),
    );
    assert_eq!(r.json()["data"]["walletPolicy"], J::Null);
}

#[test]
fn a_lock_and_a_recovery_are_drafted_for_a_wallet_with_a_policy() {
    let hub = hub("wallet-lock");
    let phone = Passkey::new(b"api mode wallet phone", "6529.io");
    let code = P256Wallet::from_seed(b"api mode wallet recovery code");
    let w = phone.address();
    let mut s = state();
    wallet_state::put(&mut s, &w, &WalletRecord::first(any_of(&[phone.address(), code.address()])), false).unwrap();
    hub.set_views(wallet_views(&s));
    // WALLET_LOCK by the recovery code.
    let r = post(
        &hub,
        "/v1/draft",
        &json!({ "opType": "WALLET_LOCK", "keyType": 5, "signer": h(&w), "member": h(&code.address()), "body": { "action": 1 } }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["data"]["opName"], "WALLET_LOCK");
    // RECOVERY_START at opVersion 2: the code starts it (starters bit 1)
    // with a new phone that has never signed, which needs a NEW_SIGNER
    // entry; the draft lists it, its key type left to the client.
    let new_phone = Passkey::new(b"api mode wallet new phone", "6529.io");
    let next = any_of(&[new_phone.address(), code.address()]);
    let op = chain_tx::ops::Op::RecoveryStart2(RecoveryStart2 { policy: next.clone(), starters: 1 << 1 });
    let draft = |extra: J| {
        let mut req = json!({
            "opType": "RECOVERY_START",
            "opVersion": 2,
            "keyType": 5,
            "signer": h(&w),
            "member": h(&code.address()),
            "body": body_json(&op),
        });
        for (k, v) in extra.as_object().unwrap() {
            req[k] = v.clone();
        }
        let r = post(&hub, "/v1/draft", &req);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"].clone()
    };
    let d = draft(json!({}));
    let rows = d["signatures"].as_array().unwrap().clone();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(
        rows[1],
        json!({ "role": wr::ROLE_NEW_SIGNER, "keyType": null, "signer": h(&new_phone.address()), "proofBytes": draft::WEBAUTHN_DRAFT_PROOF })
    );
    // Named by the caller, with its key type: the stand-in follows it.
    let named = draft(json!({ "newSigners": [{ "signer": h(&new_phone.address()), "keyType": 6, "proofBytes": 63 }] }));
    assert_eq!(named["signatures"][1]["keyType"], json!(6));
    let size = |d: &J| d["fee"]["sizeBytes"].as_u64().unwrap();
    assert_eq!(size(&d) - size(&named), (draft::WEBAUTHN_DRAFT_PROOF - 63) as u64);
    // A member that already signed on the chain (a Receivable) needs none.
    records::write(&mut s, &keys::receivable(&new_phone.address()), vec![]).unwrap();
    hub.set_views(wallet_views(&s));
    assert_eq!(draft(json!({}))["signatures"].as_array().unwrap().len(), 1);
    // newSigners on any other operation: refused.
    let r = post(
        &hub,
        "/v1/draft",
        &json!({ "opType": "WALLET_LOCK", "keyType": 5, "signer": h(&w), "member": h(&code.address()),
                 "newSigners": [h(&wallet(3))], "body": { "action": 1 } }),
    );
    assert_eq!(r.status, 400);
}

/// A sign-up's batch, drafted before anything lands, each with its nonce:
/// the first POLICY_SET, then IDENTITY_CREATE co-signed by the recovery
/// code (drafted for the policy the first brings). Under row 8's handle
/// limits a handle is claimed once the identity exists, so the screens'
/// batch is these two.
#[test]
fn a_sign_up_batch_drafts_before_anything_lands() {
    let hub = hub("sign-up-batch");
    let phone = Passkey::new(b"api mode sign-up phone", "6529.io");
    let code = P256Wallet::from_seed(b"api mode sign-up code");
    let w = phone.address();
    hub.set_views(wallet_views(&state()));
    let post_ok = |req: J| {
        let r = post(&hub, "/v1/draft", &req);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"].clone()
    };
    // 1. The first policy: the phone signs, the code proves itself.
    let first = chain_tx::ops::Op::PolicySet2(any_of(&[w, code.address()]));
    let set = post_ok(json!({
        "opType": "POLICY_SET", "opVersion": 2, "keyType": 6, "signer": h(&w), "nonce": 0,
        "newSigners": [{ "signer": h(&code.address()), "keyType": 5 }], "body": body_json(&first),
    }));
    assert_eq!(set["signatures"][1]["role"], json!(wr::ROLE_NEW_SIGNER));
    // 2. IDENTITY_CREATE with the code as a co-signer, nonce 1: priced with
    // W's policy read, as once the first lands.
    let create = |cos: J| {
        post_ok(json!({
            "opType": "IDENTITY_CREATE", "keyType": 6, "signer": h(&w), "nonce": 1, "cosigners": cos,
            "body": { "legacyId": null, "handle": "", "profileDocCid": "0x" },
        }))
    };
    let pending = create(json!([{ "signer": h(&code.address()), "keyType": 5 }]));
    assert_eq!(pending["walletPolicy"], json!(false));
    let mut landed = state();
    wallet_state::put(&mut landed, &w, &WalletRecord::first(any_of(&[w, code.address()])), false).unwrap();
    hub.set_views(wallet_views(&landed));
    let after = create(json!([{ "signer": h(&code.address()), "keyType": 5 }]));
    assert_eq!(after["walletPolicy"], json!(true));
    let work = |d: &J| d["fee"]["maxWork"].clone();
    assert_eq!(work(&pending), work(&after), "the same bound before and after the first policy lands");
}

// ---- POST /v1/describe with rule version 9's wallet keys (describe v2)

/// W's rules for describe's tests: members `ids`, EVERYDAY and RECOVERY by
/// any one of them, MONEY and POLICY by all of them, 5 units a day.
fn all_for_money(ids: &[[u8; 20]]) -> WalletPolicy {
    let n = ids.len() as u8;
    let k_of = |k: u8| {
        let mut nodes: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(4, (0..n).collect(), vec![k]));
        nodes
    };
    let members = ids.iter().map(|a| PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }).collect();
    let rules =
        vec![(class::EVERYDAY, k_of(1)), (class::MONEY, k_of(n)), (class::POLICY, k_of(n)), (class::RECOVERY, k_of(1))];
    WalletPolicy::from_rules(members, rules, 5 * 10u128.pow(18), 7)
}

/// `POST /v1/describe` of `unsigned` with `items` and `extra` fields.
fn describe_v2(hub: &Hub, unsigned: &J, items: Vec<J>, extra: J) -> J {
    let mut req = json!({ "unsigned": unsigned, "signatures": items });
    for (k, v) in extra.as_object().unwrap() {
        req[k] = v.clone();
    }
    let r = post(hub, "/v1/describe", &req);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    r.json()["data"].clone()
}

/// A signature entry as a request carries it: `{ sig }` for keyType 1,
/// with its key type and proof for 5 and 6.
fn item(e: &chain_tx::header::SigEntry) -> J {
    match e.key_type {
        1 => json!({ "sig": h(&e.sig) }),
        k => json!({ "sig": h(&e.sig), "keyType": k, "proof": h(&e.proof) }),
    }
}

/// A draft of a currency payment of `amount` from W, for `principal` (zero
/// when none), signed with `key_type` by `member` (W's own key when none),
/// with room for `cosigners` (the draft's list).
struct Pay<'a> {
    w: &'a [u8; 20],
    key_type: u8,
    member: Option<[u8; 20]>,
    principal: Option<B32>,
    amount: &'a str,
    cosigners: J,
}

fn pay_draft(hub: &Hub, p: Pay<'_>) -> J {
    let (w, key_type, member, principal, amount) = (p.w, p.key_type, p.member, p.principal, p.amount);
    let mut req = json!({
        "opType": "BALANCE_TRANSFER",
        "keyType": key_type,
        "signer": h(w),
        "body": { "assetId": h32(&chain_tx::ids::asset_fake6529()), "amount": amount, "recipientKind": 2,
                  "recipient": h32(&address_word(&wallet(9))), "memo": null },
    });
    if let Some(m) = member {
        req["member"] = json!(h(&m));
    }
    if let Some(p) = principal {
        req["principal"] = json!(h32(&p));
    }
    if !p.cosigners.is_null() {
        req["cosigners"] = p.cosigners;
    }
    let r = post(hub, "/v1/draft", &req);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    r.json()["data"].clone()
}

/// 100 units of the currency at W's address.
fn fund(s: &mut State, w: &[u8; 20]) {
    let cur = chain_tx::ids::asset_fake6529();
    chain_exec::money::credit(s, keys::HolderKind::Address, &address_word(w), &cur, 100 * 10u128.pow(18)).unwrap();
}

/// Step 9 on the state describe answered from: chain-exec's own admission
/// (`tx::admit_signed_at`) of `answer`'s submit list at the next slot's
/// start, as a block judges it. `Ok` when it admits, else its code.
fn step9(hub: &Hub, unsigned: &J, answer: &J) -> Result<(), String> {
    let v = hub.views().unwrap();
    let slot = v.head.at.slot + 1;
    let rules = v.schedule.rules_at(slot).unwrap();
    let block =
        chain_exec::params::Block { height: v.head.at.height + 1, time_ms: v.schedule.slot_start_ms(slot).unwrap() };
    let req = json!({ "unsigned": unsigned, "signatures": answer["submit"] });
    let bytes = draft::signed_bytes(req.as_object().unwrap()).unwrap();
    match chain_exec::tx::admit_signed_at(&v.head.state, &bytes, rules, &block, &chain_tx::sig::Native) {
        Ok(_) => Ok(()),
        Err(chain_exec::Fail::Rule(r)) => Err(format!("0x{:04x}", r.code)),
        Err(chain_exec::Fail::Stop(e)) => panic!("{e}"),
    }
}

/// A describe answer and admission agree on its submit list: admitted
/// when it is complete, or when only a NEW_SIGNER entry is missing
/// (`needed`, the handler's to refuse); else refused, with the code of its
/// refused verdict or of the principal's own check where it gives one.
/// It compares with the lenient admission (`step9`: `tx::admit_signed_at`,
/// whose wallet judgement counts a fee as W's in fee mode 3 alone, with no
/// fee step), so it reads neither `rule.feeStep` nor a refusal only the
/// block's fee step gives; `block_step9` is the block's own.
pub(super) fn agrees(hub: &Hub, unsigned: &J, answer: &J) {
    let got = step9(hub, unsigned, answer);
    let needed = answer["rule"]["needed"].as_array().is_some_and(|n| !n.is_empty());
    if answer["complete"] == true || needed {
        assert_eq!(got, Ok(()), "{answer}");
    } else if let Some(code) = answer["rule"]["verdict"]["code"].as_str() {
        assert_eq!(got, Err(code.to_string()), "{answer}");
    } else if let Some(code) = answer["rule"]["principalAlone"]["code"].as_str() {
        assert_eq!(got, Err(code.to_string()), "{answer}");
    } else {
        assert!(got.is_err(), "{answer}");
    }
}

/// A passkey wallet with no policy at entry 0, principal zero: entry 0 is
/// the item of the header's key type whose key address is W, kind `one`.
/// The submit list carries the proof, and /v1/submit takes it as it is.
/// A key description that doesn't decode, a passkey without UV, a key
/// that isn't W's and the same P-256 key again as keyType 5 are each
/// named.
#[test]
fn describe_reads_a_passkey_at_entry_0() {
    let hub = hub("describe-passkey-entry0");
    let pk = Passkey::new(b"describe entry 0 passkey", "example.com");
    let w = pk.address();
    hub.set_views(wallet_views(&state()));
    let d = pay_draft(
        &hub,
        Pay { w: &w, key_type: KEY_TYPE_WEBAUTHN, member: None, principal: None, amount: "1", cosigners: J::Null },
    );
    let tx_id = tx_id_of(&d);
    let none = describe_v2(&hub, &d["unsigned"], vec![], json!({}));
    assert_eq!(
        (none["entry0"].clone(), none["entry0KeyType"].clone(), none["walletPolicy"].clone()),
        (json!(h(&w)), json!(6), json!(false))
    );
    assert_eq!((none["rule"]["kind"].clone(), none["complete"].clone()), (json!("one"), json!(false)));
    let e = pk.entry(&tx_id);
    let one = describe_v2(&hub, &d["unsigned"], vec![item(&e)], json!({}));
    assert_eq!(
        one["signatures"][0],
        json!({ "address": h(&w), "keyType": 6, "role": 0, "ok": true, "problem": null, "wallet": h(&w) })
    );
    assert_eq!(one["complete"], true);
    assert_eq!(one["submit"], json!([{ "role": 0, "keyType": 6, "sig": h(&e.sig), "proof": h(&e.proof) }]));
    assert!(one["roomPasskey"].as_u64().unwrap() <= one["room"].as_u64().unwrap(), "{one}");
    agrees(&hub, &d["unsigned"], &one);
    let signed = json!({ "unsigned": d["unsigned"], "signatures": one["submit"] });
    assert_eq!(post(&hub, "/v1/submit", &signed).status, 503, "step 8 passes; no pool yet");
    // A record's signer rows derive the passkey's key address.
    let bytes = draft::signed_bytes(signed.as_object().unwrap()).unwrap();
    let tx = chain_tx::envelope::SignedTx::decode(&bytes).unwrap();
    assert_eq!(
        super::super::policy::tx_details(&tx)["signers"],
        json!([{ "role": 0, "keyType": 6, "address": h(&w) }])
    );
    // Refused proofs, a stranger's key and the passkey's own key as
    // keyType 5, each in its row.
    let mut bad = P256Wallet::from_seed(b"describe a bad key").entry(&tx_id);
    bad.proof[0] = 4;
    let no_uv = Passkey { flags: auth_flag::UP, ..pk.clone() };
    let stranger = P256Wallet::from_seed(b"describe someone else's key");
    let rows = |items: Vec<J>| describe_v2(&hub, &d["unsigned"], items, json!({}))["signatures"].clone();
    let r = rows(vec![item(&bad), item(&no_uv.entry(&tx_id)), item(&stranger.entry(&tx_id))]);
    assert_eq!((r[0]["problem"].clone(), r[0]["code"].clone()), (json!("key_desc"), json!("0x0215")));
    assert_eq!((r[1]["problem"].clone(), r[1]["code"].clone()), (json!("flags"), json!("0x0211")));
    assert_eq!((r[2]["role"].clone(), r[2]["problem"].clone()), (json!(2), json!("not_needed")));
    let r = rows(vec![item(&e), item(&pk.key.entry(&tx_id))]);
    assert_eq!(r[1]["problem"], "twice", "one P-256 key is one signer: {r}");
    // Entry 0's item after a co-signer carrying its P-256 key: entry 0
    // stands, and the co-signer is the one that is twice, as step 8 has it.
    let r = rows(vec![item(&pk.key.cosigner_entry(&tx_id)), item(&e)]);
    assert_eq!((r[1]["role"].clone(), r[1]["ok"].clone()), (json!(0), json!(true)), "{r}");
    assert_eq!(r[0]["problem"], "twice", "{r}");
}

/// Under the rows before the passkeys row, a keyType 6 item is refused by
/// its rule set: `key_type`, 0x0204, beside a keyType 1 entry 0 that reads
/// as before.
#[test]
fn describe_names_a_key_type_its_rule_set_does_not_open() {
    let hub = hub("describe-key-type");
    hub.set_views(views_with(&state(), false));
    let a = Wallet::from_seed(b"describe an ethereum wallet");
    let d = pay_draft(
        &hub,
        Pay { w: &a.address(), key_type: 1, member: None, principal: None, amount: "1", cosigners: J::Null },
    );
    let tx_id = tx_id_of(&d);
    let pk = Passkey::new(b"describe a passkey too soon", "example.com");
    let r = describe_v2(&hub, &d["unsigned"], vec![item(&a.entry(&tx_id)), item(&pk.entry(&tx_id))], json!({}));
    assert_eq!(
        r["signatures"][0],
        json!({ "address": h(&a.address()), "keyType": 1, "role": 0, "ok": true, "problem": null, "wallet": h(&a.address()) })
    );
    assert_eq!(
        (r["signatures"][1]["problem"].clone(), r["signatures"][1]["code"].clone()),
        (json!("key_type"), json!("0x0204"))
    );
    assert_eq!((r["entry0KeyType"].clone(), r["walletPolicy"].clone()), (json!(1), json!(false)));
    agrees(&hub, &d["unsigned"], &r);
}

/// W with a policy at principal zero (B5): kind `wallet`, judged by
/// chain-exec's own `wallet::judge`. A payment over W's daily limit by the
/// phone alone is OVER_DAILY_LIMIT; with the recovery code as a co-signer
/// it meets MONEY and completes, and the submit list passes step 8. Before
/// entry 0 signs the verdict is null and `entry0Alone` answers for the key
/// the page names; a key outside W's policy is `not_member`.
#[test]
fn describe_judges_a_wallet_with_a_policy_by_its_own_rules() {
    let hub = hub("describe-wallet-policy");
    let phone = Passkey::new(b"describe wallet phone", "example.com");
    let code = P256Wallet::from_seed(b"describe wallet recovery code");
    let w = phone.address();
    let mut s = state();
    wallet_state::put(&mut s, &w, &WalletRecord::first(all_for_money(&[w, code.address()])), false).unwrap();
    fund(&mut s, &w);
    hub.set_views(wallet_views(&s));
    // 7 units, over the 5 a day.
    let d = pay_draft(
        &hub,
        Pay {
            w: &w,
            key_type: KEY_TYPE_WEBAUTHN,
            member: None,
            principal: None,
            amount: "7000000000000000000",
            cosigners: json!([{ "signer": h(&code.address()), "keyType": 5 }]),
        },
    );
    let tx_id = tx_id_of(&d);
    let before = describe_v2(&hub, &d["unsigned"], vec![], json!({ "entry0Key": h(&w) }));
    assert_eq!((before["walletPolicy"].clone(), before["rule"]["kind"].clone()), (json!(true), json!("wallet")));
    assert_eq!((before["rule"]["class"].clone(), before["rule"]["verdict"].clone()), (json!("payment"), J::Null));
    let alone = &before["rule"]["entry0Alone"];
    assert_eq!(
        (alone["key"].clone(), alone["ok"].clone(), alone["code"].clone(), alone["name"].clone()),
        (json!(h(&w)), json!(false), json!("0x0217"), json!("OVER_DAILY_LIMIT"))
    );
    assert_eq!(before["rule"]["everyday"]["dailyLimit"], "5000000000000000000");
    let stranger = describe_v2(&hub, &d["unsigned"], vec![], json!({ "entry0Key": h(&wallet(7)) }));
    assert_eq!(stranger["rule"]["entry0Alone"], json!({ "key": h(&wallet(7)), "ok": false, "problem": "not_member" }));
    // The phone signs: judged, over the limit.
    let e = phone.entry(&tx_id);
    let one = describe_v2(&hub, &d["unsigned"], vec![item(&e)], json!({}));
    assert_eq!(one["rule"]["verdict"]["code"], "0x0217");
    assert_eq!((one["complete"].clone(), one["rule"]["path"].clone()), (json!(false), J::Null));
    agrees(&hub, &d["unsigned"], &one);
    // The recovery code co-signs: MONEY by both, complete.
    let c = code.cosigner_entry(&tx_id);
    let both = describe_v2(&hub, &d["unsigned"], vec![item(&e), item(&c)], json!({}));
    assert_eq!((both["rule"]["verdict"]["ok"].clone(), both["rule"]["path"].clone()), (json!(true), json!("money")));
    assert_eq!(both["complete"], true);
    agrees(&hub, &d["unsigned"], &both);
    assert_eq!(
        both["signatures"][1],
        json!({ "address": h(&code.address()), "keyType": 5, "role": 2, "ok": true, "problem": null, "wallet": null })
    );
    let members = both["rule"]["members"].as_array().unwrap().clone();
    assert!(members.iter().all(|m| m["signed"] == true && m["helper"] == false), "{members:?}");
    assert_eq!(
        both["submit"],
        json!([{ "role": 0, "keyType": 6, "sig": h(&e.sig), "proof": h(&e.proof) },
               { "role": 2, "keyType": 5, "sig": h(&c.sig), "proof": h(&c.proof) }])
    );
    let signed = json!({ "unsigned": d["unsigned"], "signatures": both["submit"] });
    assert_eq!(post(&hub, "/v1/submit", &signed).status, 503, "step 8 passes; no pool yet");
    // One unit, within the bucket: the phone alone completes it, and says so
    // before it signs.
    let small = pay_draft(
        &hub,
        Pay {
            w: &w,
            key_type: KEY_TYPE_WEBAUTHN,
            member: None,
            principal: None,
            amount: "1000000000000000000",
            cosigners: J::Null,
        },
    );
    let ask = describe_v2(&hub, &small["unsigned"], vec![], json!({ "entry0Key": h(&w) }));
    assert_eq!(
        (ask["rule"]["entry0Alone"]["ok"].clone(), ask["rule"]["entry0Alone"]["path"].clone()),
        (json!(true), json!("everyday"))
    );
    let signed_small = describe_v2(&hub, &small["unsigned"], vec![item(&phone.entry(&tx_id_of(&small)))], json!({}));
    assert_eq!(signed_small["complete"], true);
    agrees(&hub, &small["unsigned"], &signed_small);
}

/// An identity's request signed at entry 0 by its wallet W, which has a
/// policy (B5): W's own rules govern, through a member passkey whose key
/// address is not W, and the identity's own check sees W alone
/// (`principalAlone`). Under an identity rule W alone can't meet, it is
/// refused there and never complete, while `verdict` stays W's own rules,
/// met, and the fee step, which step 9 never reaches, is null.
#[test]
fn describe_judges_an_identitys_wallet_with_a_policy() {
    let hub = hub("describe-identity-wallet");
    let phone = Passkey::new(b"describe identity phone", "example.com");
    let laptop = Passkey::new(b"describe identity laptop", "example.com");
    let code = P256Wallet::from_seed(b"describe identity recovery code");
    let w = phone.address();
    assert_ne!(laptop.address(), w);
    let p = pid(8);
    let other = Wallet::from_seed(b"describe identity other wallet");
    let mut s = state();
    identity(&mut s, &p, &[w], "");
    wallet_state::put(&mut s, &w, &WalletRecord::first(all_for_money(&[w, laptop.address(), code.address()])), false)
        .unwrap();
    fund(&mut s, &w);
    hub.set_views(wallet_views(&s));
    let d = pay_draft(
        &hub,
        Pay {
            w: &w,
            key_type: KEY_TYPE_WEBAUTHN,
            member: Some(laptop.address()),
            principal: Some(p),
            amount: "1000000000000000000",
            cosigners: J::Null,
        },
    );
    let tx_id = tx_id_of(&d);
    let e = laptop.entry(&tx_id);
    let r = describe_v2(&hub, &d["unsigned"], vec![item(&e)], json!({}));
    assert_eq!((r["entry0"].clone(), r["rule"]["kind"].clone()), (json!(h(&w)), json!("wallet")));
    assert_eq!(
        r["signatures"][0],
        json!({ "address": h(&laptop.address()), "keyType": 6, "role": 0, "ok": true, "problem": null, "wallet": h(&w) })
    );
    assert_eq!(
        (r["rule"]["verdict"]["ok"].clone(), r["rule"]["path"].clone(), r["rule"]["principalAlone"]["ok"].clone()),
        (json!(true), json!("everyday"), json!(true))
    );
    assert_eq!((r["rule"]["feeStep"]["ok"].clone(), r["complete"].clone()), (json!(true), json!(true)));
    agrees(&hub, &d["unsigned"], &r);
    let signed = json!({ "unsigned": d["unsigned"], "signatures": r["submit"] });
    assert_eq!(post(&hub, "/v1/submit", &signed).status, 503, "step 8 passes; no pool yet");
    // An identity rule of two wallets for MONEY: W alone can't meet it.
    let mut two = state();
    identity(&mut two, &p, &[w, other.address()], "");
    let rules_of_w = all_for_money(&[w, laptop.address(), code.address()]);
    wallet_state::put(&mut two, &w, &WalletRecord::first(rules_of_w), false).unwrap();
    fund(&mut two, &w);
    let members =
        [w, other.address()].iter().map(|a| PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }).collect();
    let k2 = |n: u8| {
        let mut nodes: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(4, (0..n).collect(), vec![n]));
        nodes
    };
    let rule = chain_tx::shared::Policy::from_rules(members, vec![(class::MONEY, k2(2)), (class::POLICY, k2(2))]);
    chain_exec::policy::put(&mut two, &p, &chain_exec::typed::AccountPolicy { policy: rule, pending: None, seq: 0 })
        .unwrap();
    hub.set_views(wallet_views(&two));
    let r = describe_v2(&hub, &d["unsigned"], vec![item(&e)], json!({}));
    assert_eq!(
        (r["rule"]["principalAlone"]["ok"].clone(), r["rule"]["principalAlone"]["code"].clone()),
        (json!(false), json!("0x0212"))
    );
    assert_eq!(
        (r["rule"]["verdict"].clone(), r["rule"]["path"].clone(), r["rule"]["feeStep"].clone()),
        (json!({ "ok": true, "code": null, "name": null, "detail": null }), json!("everyday"), J::Null)
    );
    assert_eq!(r["complete"], false);
    agrees(&hub, &d["unsigned"], &r);
}

/// A passkey co-signer of a shared account under rule version 9: its key
/// address is no member, so `not_member`, and the request is not complete.
/// (From rule version 10 a member's own wallet policy can name it.)
#[test]
fn describe_names_a_passkey_co_signer_of_a_shared_account_no_member() {
    let hub = hub("describe-shared-passkey");
    let a = Wallet::from_seed(b"describe shared a");
    let b = Wallet::from_seed(b"describe shared b");
    let pk = Passkey::new(b"describe shared b's phone", "example.com");
    let shared_id: B32 = [0x5e; 32];
    let mut s = state();
    for w in [a.address(), b.address()] {
        records::write(&mut s, &keys::receivable(&w), vec![]).unwrap();
    }
    let pr = typed::Principal {
        kind: typed::Principal::SHARED,
        status: typed::Principal::ACTIVE,
        created_height: 5,
        ..Default::default()
    };
    typed::put(&mut s, &keys::principal(&shared_id), &pr).unwrap();
    let members =
        [a.address(), b.address()].iter().map(|x| PolicyMember { kind: MEMBER_WALLET, id: address_word(x) }).collect();
    let k2 = {
        let mut nodes: Vec<PolicyNode> = (0..2).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(4, vec![0, 1], vec![2]));
        nodes
    };
    let rule = chain_tx::shared::Policy::from_rules(members, vec![(class::MONEY, k2.clone()), (class::POLICY, k2)]);
    chain_exec::policy::put(
        &mut s,
        &shared_id,
        &chain_exec::typed::AccountPolicy { policy: rule, pending: None, seq: 0 },
    )
    .unwrap();
    hub.set_views(wallet_views(&s));
    let d = pay_draft(
        &hub,
        Pay { w: &a.address(), key_type: 1, member: None, principal: Some(shared_id), amount: "1", cosigners: J::Null },
    );
    let tx_id = tx_id_of(&d);
    let r =
        describe_v2(&hub, &d["unsigned"], vec![item(&a.entry(&tx_id)), item(&pk.cosigner_entry(&tx_id))], json!({}));
    assert_eq!(r["rule"]["kind"], "rule");
    assert_eq!(
        (r["signatures"][1]["keyType"].clone(), r["signatures"][1]["problem"].clone()),
        (json!(6), json!("not_member"))
    );
    assert_eq!(r["complete"], false);
    agrees(&hub, &d["unsigned"], &r);
}

/// A new policy for W naming a member who never signed needs that member's
/// NEW_SIGNER entry, which describe doesn't carry: never complete, the
/// member listed in `needed`, though step 9 alone admits it (its handler
/// would refuse it 0x2206 MEMBER_UNPROVEN, charged). W holds the fee, so
/// step 9's fee path, which describe's verdict runs, passes too.
#[test]
fn describe_lists_the_new_signers_a_new_policy_needs() {
    let hub = hub("describe-needed");
    let phone = Passkey::new(b"describe needed phone", "example.com");
    let code = P256Wallet::from_seed(b"describe needed recovery code");
    let new_phone = Passkey::new(b"describe needed new phone", "example.com");
    let w = phone.address();
    let mut s = state();
    wallet_state::put(&mut s, &w, &WalletRecord::first(all_for_money(&[w, code.address()])), false).unwrap();
    fund(&mut s, &w);
    hub.set_views(wallet_views(&s));
    let op = chain_tx::ops::Op::PolicySet2(all_for_money(&[w, code.address(), new_phone.address()]));
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "POLICY_SET", "opVersion": 2, "keyType": 6, "signer": h(&w),
            "cosigners": [{ "signer": h(&code.address()), "keyType": 5 }], "body": body_json(&op),
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let tx_id = tx_id_of(&d);
    let items = vec![item(&phone.entry(&tx_id)), item(&code.cosigner_entry(&tx_id))];
    let a = describe_v2(&hub, &d["unsigned"], items, json!({}));
    assert_eq!((a["rule"]["verdict"]["ok"].clone(), a["rule"]["path"].clone()), (json!(true), json!("policy")));
    assert_eq!(a["rule"]["needed"], json!([h(&new_phone.address())]));
    assert_eq!(a["complete"], false);
    agrees(&hub, &d["unsigned"], &a);
    // Asked before the phone signs, with the code's signature in: the
    // phone's approval wouldn't complete it either.
    let ask =
        describe_v2(&hub, &d["unsigned"], vec![item(&code.cosigner_entry(&tx_id))], json!({ "entry0Key": h(&w) }));
    let alone = &ask["rule"]["entry0Alone"];
    assert_eq!(
        (alone["ok"].clone(), alone["path"].clone(), alone["needed"].clone()),
        (json!(false), json!("policy"), json!([h(&new_phone.address())]))
    );
    // A wallet's first policy, as a sign-up makes it: no record yet, kind
    // `one`, and the recovery code, which never signed, still needed.
    let first_phone = Passkey::new(b"describe needed first phone", "example.com");
    let first_code = P256Wallet::from_seed(b"describe needed first code");
    let w2 = first_phone.address();
    let op = chain_tx::ops::Op::PolicySet2(all_for_money(&[w2, first_code.address()]));
    let r = post(
        &hub,
        "/v1/draft",
        &json!({ "opType": "POLICY_SET", "opVersion": 2, "keyType": 6, "signer": h(&w2), "body": body_json(&op) }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let first = describe_v2(&hub, &d["unsigned"], vec![item(&first_phone.entry(&tx_id_of(&d)))], json!({}));
    assert_eq!((first["walletPolicy"].clone(), first["rule"]["kind"].clone()), (json!(false), json!("one")));
    assert_eq!(first["rule"]["needed"], json!([h(&first_code.address())]));
    assert_eq!(first["complete"], false);
    agrees(&hub, &d["unsigned"], &first);
    // A stray co-signer beside it changes nothing: left out, the code still
    // needed.
    let stray = Wallet::from_seed(b"describe needed stray co-signer");
    let tx2 = tx_id_of(&d);
    let with_stray =
        describe_v2(&hub, &d["unsigned"], vec![item(&first_phone.entry(&tx2)), item(&stray.entry(&tx2))], json!({}));
    assert_eq!(with_stray["signatures"][1]["problem"], "not_needed");
    assert_eq!(with_stray["rule"]["needed"], json!([h(&first_code.address())]));
    assert_eq!(with_stray["complete"], false);
    agrees(&hub, &d["unsigned"], &with_stray);
}

/// The Wallet tab's own draft requests, each as its screen builds it with
/// wallet-api.js's draftRequest, over the wallet's rules in force then:
/// written by crates/node-ui/tools/walletrequests311.test.mjs, which checks
/// the page still makes exactly these. Each drafts here, as the page's own
/// validator drafts it (release 0.31.1: 0.31.0's page sent `newSigners` on
/// every change, which the draft refuses but on a POLICY_SET or
/// RECOVERY_START at opVersion 2). `WALLET_TAB_REQUESTS=<file>` reads
/// another page's requests: 0.31.0's are refused.
///
/// The drafts made are this page's own fixture too, wallet_tab_drafts.json,
/// which crates/node-ui/tools/walletdraftsreal311.test.mjs feeds to the
/// page's check (wallet-api.js rebuildDraft): each must pass, its txId the
/// page's own. Here they must still be what the draft makes;
/// `WALLET_TAB_DRAFTS_WRITE=<file>` writes them instead.
#[test]
fn the_wallet_tabs_own_requests_draft() {
    let other = std::env::var("WALLET_TAB_REQUESTS").ok();
    let text = match &other {
        Some(p) => std::fs::read_to_string(p).expect("WALLET_TAB_REQUESTS names a file"),
        None => include_str!("wallet_tab_requests.json").to_string(),
    };
    let fx: J = serde_json::from_str(&text).expect("the requests' JSON");
    assert_eq!(
        fx["asset"],
        json!(h32(&chain_tx::ids::asset_fake6529())),
        "the page's payments are in the chain's currency"
    );
    let now = fx["nowMs"].as_u64().expect("nowMs");
    let cases = fx["cases"].as_array().expect("cases");
    assert!(cases.len() >= 20, "{} cases", cases.len());
    let hub = hub("wallet-tab-requests");
    let mut refused = Vec::new();
    let mut later = Vec::new();
    let mut drafted = Vec::new();
    for case in cases {
        let name = case["name"].as_str().expect("a name");
        let views = wallet_tab_views(case, now);
        if let Some(why) = needs_a_later_row(case, &views) {
            later.push(why);
            continue;
        }
        hub.set_views(views);
        let r = post(&hub, "/v1/draft", &case["request"]);
        if r.status != 200 {
            refused.push(format!("{name}: {} {}", r.status, String::from_utf8_lossy(&r.body)));
        } else {
            drafted.push(json!({ "name": name, "request": case["request"], "draft": r.json()["data"] }));
        }
    }
    assert!(refused.is_empty(), "the Wallet tab's requests refused:\n{}", refused.join("\n"));
    if !later.is_empty() {
        eprintln!("not drafted, this line's rules don't run them: {}", later.join("; "));
    }
    if other.is_some() {
        return;
    }
    let got = wallet_tab_drafts(now, drafted);
    if let Ok(p) = std::env::var("WALLET_TAB_DRAFTS_WRITE") {
        std::fs::write(p, drafts_text(&got)).expect("WALLET_TAB_DRAFTS_WRITE names a file");
        return;
    }
    let want: J = serde_json::from_str(include_str!("wallet_tab_drafts.json")).expect("the drafts' JSON");
    let names = |d: &J| d["drafts"].as_array().map_or(0, Vec::len);
    let first_change = got["drafts"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|d| want["drafts"].as_array().is_none_or(|w| !w.contains(d)))
        .map(|d| d["name"].to_string());
    assert!(
        want == got,
        "wallet_tab_drafts.json isn't what the draft makes now ({} drafts there, {} here; first change: {:?}): \
         rewrite it with WALLET_TAB_DRAFTS_WRITE, then run crates/node-ui/tools/walletdraftsreal311.test.mjs",
        names(&want),
        names(&got),
        first_change
    );
}

/// A case that `needs` a later row (the claims need rule version 11's held
/// transfers) and whose operation the rule set at the head's next slot
/// doesn't run, as the draft itself asks (draft.rs build_draft_with): its
/// name and need, for the list of cases not drafted. None for any other
/// case, which drafts, and fails as before if the chain doesn't run it.
fn needs_a_later_row(case: &J, v: &Views) -> Option<String> {
    let need = case.get("needs").and_then(J::as_str)?;
    let op = case["request"]["opType"].as_u64().and_then(|x| u16::try_from(x).ok())?;
    let ver = case["request"]["opVersion"].as_u64().map_or(Some(1), |x| u16::try_from(x).ok())?;
    let runs = v.schedule.rules_at(v.head.at.slot.saturating_add(1)).is_some_and(|r| r.runs(op, ver));
    (!runs).then(|| format!("{} ({need})", case["name"].as_str().unwrap_or("a case")))
}

/// The skip can't hide a failure: a case marked as needing a later row
/// whose operation the rules do run is drafted, and a broken one is
/// refused; only an operation the rules don't run is left out, and here
/// that is exactly the claims' PENDING_CLAIM, where this line's rules
/// don't run it (on a line with held transfers they run it and draft).
#[test]
fn a_needs_case_the_rules_run_drafts_and_fails_when_broken() {
    let fx: J = serde_json::from_str(include_str!("wallet_tab_requests.json")).expect("the requests' JSON");
    let now = fx["nowMs"].as_u64().expect("nowMs");
    let cases = fx["cases"].as_array().expect("cases");
    let hub = hub("wallet-tab-requests-needs");
    // A Pay case, marked as needing a later row: the rules run it.
    let pay = cases.iter().find(|c| c["name"] == "Pay: the fee shown before approving").expect("the Pay case");
    let mut marked = pay.clone();
    marked["needs"] = json!("a later row");
    let v = wallet_tab_views(&marked, now);
    assert_eq!(needs_a_later_row(&marked, &v), None, "an operation the rules run is never left out");
    hub.set_views(v);
    let r = post(&hub, "/v1/draft", &marked["request"]);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    // The same, broken (0.31.0's empty newSigners): refused, so the main
    // test would fail on it.
    let mut broken = marked.clone();
    broken["request"]["newSigners"] = json!([]);
    hub.set_views(wallet_tab_views(&broken, now));
    assert_eq!(post(&hub, "/v1/draft", &broken["request"]).status, 400);
    // The cases left out are the claims alone, and only where the rules
    // don't run PENDING_CLAIM.
    for c in cases {
        let v = wallet_tab_views(c, now);
        let runs = v.schedule.rules_at(v.head.at.slot.saturating_add(1)).is_some_and(|r| r.runs(0x0903, 1));
        match needs_a_later_row(c, &v) {
            Some(_) => {
                assert_eq!(c["request"]["opType"], json!(0x0903), "{}", c["name"]);
                assert!(!runs, "{}", c["name"]);
            }
            None => assert!(c.get("needs").is_none() || runs, "{}", c["name"]),
        }
    }
}

/// The Wallet tab's drafts as the page reads them, with what the page
/// reads of the chain (GET /chain): its network, its rule version and its
/// fees at the next slot, here the floors.
fn wallet_tab_drafts(now: u64, drafted: Vec<J>) -> J {
    let v = wallet_views(&state());
    let rules = v.schedule.rules_at(v.head.at.slot.saturating_add(1)).expect("a rule set");
    let fee_rules = chain_node::read::fee_rules_of(rules).expect("fee rules");
    let floors = crate::fees::floors(&fee_rules);
    let fees = crate::fees::fees_view(
        &fee_rules,
        &floors,
        crate::fees::transfer_fees(rules, &fee_rules, &floors),
        crate::fees::sponsored_transfer_fees(rules, &fee_rules, &floors),
    );
    json!({
        "note": "The validator's drafts of wallet_tab_requests.json, made by chain-api's the_wallet_tabs_own_requests_draft; crates/node-ui/tools/walletdraftsreal311.test.mjs checks each with the page's own check.",
        "networkId": h32(&NID),
        "ruleVersion": rules.version,
        "fees": serde_json::to_value(&fees).expect("the fees"),
        "nowMs": now,
        "drafts": drafted,
    })
}

/// `wallet_tab_drafts`' file: one draft a line.
fn drafts_text(d: &J) -> String {
    let head: Vec<String> = ["note", "networkId", "ruleVersion", "fees", "nowMs"]
        .iter()
        .map(|k| format!("{}: {}", J::from(*k), d[*k]))
        .collect();
    let lines: Vec<String> = d["drafts"].as_array().expect("drafts").iter().map(|x| format!("  {x}")).collect();
    format!("{{{},\n \"drafts\": [\n{}\n ]}}\n", head.join(",\n "), lines.join(",\n"))
}

/// The same requests as 0.31.0's page made them, with `newSigners: []` on
/// every change: each that takes no new signers is refused.
#[test]
fn the_wallet_tabs_requests_with_new_signers_on_every_change_are_refused() {
    let fx: J = serde_json::from_str(include_str!("wallet_tab_requests.json")).expect("the requests' JSON");
    let now = fx["nowMs"].as_u64().expect("nowMs");
    let hub = hub("wallet-tab-requests-old");
    let mut checked = 0;
    for case in fx["cases"].as_array().expect("cases") {
        let mut req = case["request"].clone();
        if req.get("newSigners").is_some() {
            continue;
        }
        req["newSigners"] = json!([]);
        let views = wallet_tab_views(case, now);
        // the draft refuses an operation the rules don't run first (422)
        if needs_a_later_row(case, &views).is_some() {
            continue;
        }
        hub.set_views(views);
        let r = post(&hub, "/v1/draft", &req);
        assert_eq!(r.status, 400, "{}: {}", case["name"], String::from_utf8_lossy(&r.body));
        let m = r.json()["error"]["message"].as_str().unwrap_or_default().to_string();
        assert!(
            m.contains("newSigners: only on a POLICY_SET or RECOVERY_START at opVersion 2"),
            "{}: {m}",
            case["name"]
        );
        checked += 1;
    }
    assert!(checked >= 14, "{checked} changes that take no new signers");
}

/// The chain a Wallet tab case drafts over: the wallet rules row, the
/// wallet's rules in force (none before sign-up), the identity it acts
/// for with the wallet bound to it, at the requests' time.
fn wallet_tab_views(case: &J, now: u64) -> Views {
    let mut s = state();
    let w = crate::api_mode::json::address(case["wallet"].as_str().expect("a wallet")).expect("an address");
    if !case["rules"].is_null() {
        wallet_state::put(&mut s, &w, &WalletRecord::first(page_rules(&case["rules"])), false).unwrap();
    }
    if let Some(p) = case["request"]["principal"].as_str() {
        identity(&mut s, &crate::api_mode::json::word(p).expect("an identity"), &[w], "");
    }
    let mut v = wallet_views(&s);
    assert!(now >= v.head.at.time_ms, "the requests' time is after the head's");
    v.made_ms = now;
    v
}

/// A wallet's rules from a POLICY_SET body as the page writes it, read as
/// the draft reads one.
fn page_rules(body: &J) -> WalletPolicy {
    let reg = chain_tx::schema::registry();
    let name = reg.struct_names().find(|n| *n == "PolicySet2Body").expect("PolicySet2Body");
    let v = crate::api_mode::json::from_json(reg, &chain_tx::schema::Ty::Struct(name), body).expect("the page's rules");
    match chain_tx::ops::Op::from_value(0x0105, &v) {
        Some(chain_tx::ops::Op::PolicySet2(p)) => p,
        _ => panic!("the page's rules are a version 2 policy"),
    }
}

// ---- describe's wallet rule reads step 9 (P61 1.29, 1.33, 1.34)

const E18: u128 = 1_000_000_000_000_000_000;

/// The wallet views with fee sponsorship (both modes) and escrow open, at
/// rule version `version`.
fn wallet_views_at(s: &State, version: u32) -> Views {
    wallet_views_with(s, version, |r| r)
}

/// `wallet_views_at` with `more` over each rule set, such as rule version
/// 18's strict Escrow read (`escrow_record::opened`).
fn wallet_views_with(s: &State, version: u32, more: fn(Rules) -> Rules) -> Views {
    let mut v = views_of(s, None);
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| {
        let mut r = r.clone().into_multisig_preview();
        let mut d = Definition::of(&r);
        passkeys::open(&mut d);
        wr::open(&mut d);
        r.define(&d);
        let mut r = more(chain_tx::escrow::opened(chain_tx::sponsor::opened(r, true), false));
        r.version = version;
        r
    });
    v.schedule = Arc::new(sched);
    v
}

/// The bytes of a 0x hex string.
fn bytes_of(j: &J) -> Vec<u8> {
    let s = j.as_str().unwrap().trim_start_matches("0x");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// The transaction a payment draft of `amount` from W gives (its nonce,
/// window and maxWork), in fee mode `mode` with `sponsor`, maxFee
/// `max_fee` when given, and `op` in place of the payment when it gives
/// one. Its unsigned bytes and txId.
fn tx_of(
    hub: &Hub,
    w: &[u8; 20],
    amount: &str,
    op: impl Fn(&chain_tx::header::TxHeader) -> Option<chain_tx::ops::Op>,
    (mode, sponsor): (u8, B32),
    max_fee: Option<u128>,
) -> (J, B32) {
    let d = pay_draft(hub, Pay { w, key_type: 1, member: None, principal: None, amount, cosigners: J::Null });
    let mut bytes = bytes_of(&d["unsigned"]);
    chain_tx::header::encode_signatures(&[], &mut bytes);
    let mut tx = chain_tx::envelope::SignedTx::decode(&bytes).unwrap();
    (tx.header.fee_mode, tx.header.sponsor_ref) = (mode, sponsor);
    if let Some(m) = max_fee {
        tx.header.max_fee = m;
    }
    if let Some(o) = op(&tx.header) {
        (tx.op_type, tx.op_version, tx.body) = (o.code(), o.version(), o.to_value());
    }
    (json!(h(&tx.unsigned_bytes().unwrap())), tx.tx_id().unwrap())
}

/// A pass or a refusal as describe's `verdict` and `feeStep` give it: `ok`,
/// then a refusal's code and detail.
fn said(r: &Result<(), chain_tx::codes::Reject>) -> (J, J, J) {
    match r {
        Ok(()) => (json!(true), J::Null, J::Null),
        Err(r) => (json!(false), json!(format!("0x{:04x}", r.code)), json!(r.detail)),
    }
}

/// The same three fields of describe's `verdict` or `feeStep`.
fn reads(j: &J) -> (J, J, J) {
    (j["ok"].clone(), j["code"].clone(), j["detail"].clone())
}

/// What step 9's own functions say on the state describe reads, for W's
/// transaction signed by `signers`, role 0's key address then the
/// co-signers', each keyType 1.
struct Step9Reads {
    /// Whether the account may pay the fee (`fees::sponsor::account_may_pay`).
    may: bool,
    /// W's own judgement (`wallet::judge`).
    judged: Result<(), chain_tx::codes::Reject>,
    /// The fee step after it, once it passes (`fees::sponsor::draft_checks`),
    /// at the floors.
    fee: Option<Result<(), chain_tx::codes::Reject>>,
    /// The spendable `wallet::judge` reads.
    spendable: u128,
    /// The class (`wallet_op_in` with `wallet::escrow_facts_in`), `None`
    /// where the Escrow it reads refuses the transaction, unread.
    class: Option<Option<wr::WalletOp>>,
}

/// Step 9's own functions on the state describe reads, for W's
/// transaction `unsigned` signed by `signers`, with the stand-in entries
/// a submit of them sends (and a fee mode 2 sponsor's entry 1).
fn step9_reads(hub: &Hub, unsigned: &J, w: &[u8; 20], signers: &[[u8; 20]]) -> Step9Reads {
    use chain_tx::header::{SigEntry, ROLE_COSIGNER, ROLE_SIGNER, ROLE_SPONSOR};
    let v = hub.views().unwrap();
    let slot = v.head.at.slot + 1;
    let rules = v.schedule.rules_at(slot).unwrap();
    let now = v.schedule.slot_start_ms(slot).unwrap();
    let s = &v.head.state;
    let mut bytes = bytes_of(unsigned);
    chain_tx::header::encode_signatures(&[], &mut bytes);
    let mut tx = chain_tx::envelope::SignedTx::decode(&bytes).unwrap();
    let entry = |role| SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
    tx.signatures = vec![entry(ROLE_SIGNER)];
    if tx.header.fee_mode == 2 {
        tx.signatures.push(entry(ROLE_SPONSOR));
    }
    tx.signatures.extend(signers.iter().skip(1).map(|_| entry(ROLE_COSIGNER)));
    let a = chain_tx::envelope::admit(&tx.encode().unwrap(), rules).unwrap();
    let wallet = (*w, wallet_state::in_force(s, w, now).unwrap().unwrap());
    let fee_rules = chain_node::read::fee_rules_of(rules).unwrap();
    let block = chain_exec::fees::BlockFees {
        fee_rules: &fee_rules,
        base_fees: crate::fees::floors(&fee_rules),
        ru_so_far: 0,
        proposer: (ZERO32, ZERO32),
    };
    let step = chain_exec::fees::FeeStep::new(&block, false, rules);
    let may = chain_exec::fees::sponsor::account_may_pay(s, &a, &step, now).unwrap();
    let rule = |f: chain_exec::Fail| match f {
        chain_exec::Fail::Rule(r) => r,
        chain_exec::Fail::Stop(e) => panic!("{e}"),
    };
    let judged = wallet_state::judge(s, rules, &a, &wallet, signers, &[], now, may).map(|_| ()).map_err(rule);
    // The work bound decides fee coverage only for an IDENTITY_KEEP or
    // IDENTITY_LEAVE, which W's rules never pass: maxWork stands in.
    let max_work = a.tx.header.max_work;
    let fee = judged.is_ok().then(|| {
        chain_exec::fees::sponsor::draft_checks(s, &a, &block, rules, max_work, signers, &[], now)
            .map(|_| ())
            .map_err(rule)
    });
    let balance = chain_exec::money::balance(s, keys::HolderKind::Address, &address_word(w), &rules.currency_asset);
    let fee_off = if may { a.tx.header.max_fee } else { 0 };
    let spendable = balance.unwrap().saturating_sub(fee_off).saturating_sub(rules.everyday_reserve);
    let escrow = wallet_state::escrow_facts_in(s, rules, &a.op, w).map_err(rule).ok();
    let class = escrow.map(|e| wr::wallet_op_in(&a.op, now, rules, e));
    Step9Reads { may, judged, fee, spendable, class }
}

/// Describe's wallet rule against step 9's functions on the same state:
/// its verdict, W's own judgement alone; its fee step, null where step 9
/// stops before it; its spendable where it shows one; and its class.
fn reads_as_step_9(hub: &Hub, unsigned: &J, w: &[u8; 20], signers: &[[u8; 20]], d: &J) {
    let r = step9_reads(hub, unsigned, w, signers);
    assert_eq!(reads(&d["rule"]["verdict"]), said(&r.judged), "{d}");
    match &r.fee {
        Some(f) => assert_eq!(reads(&d["rule"]["feeStep"]), said(f), "{d}"),
        None => assert_eq!(d["rule"]["feeStep"], J::Null, "{d}"),
    }
    if !d["rule"]["everyday"].is_null() {
        assert_eq!(d["rule"]["everyday"]["spendable"], r.spendable.to_string(), "{d}");
    }
    let class = r.class.map_or(J::Null, |c| json!(c.map_or("none", policy_class_word)));
    assert_eq!(d["rule"]["class"], class, "{d}");
}

/// The block's own step 9 on `answer`'s submit list, at the next slot:
/// `tx::admit_signed_at`, then `tx::execute_charged` with its fee step at
/// the floors. A fee mode 2 transaction carries the sponsor's approval,
/// entry 1, signed by `sponsor`, which describe never sees. `Ok` when it
/// admits, else its refusal.
fn block_step9(hub: &Hub, unsigned: &J, answer: &J, sponsor: Option<&Wallet>) -> Result<(), chain_tx::codes::Reject> {
    let v = hub.views().unwrap();
    let slot = v.head.at.slot + 1;
    let rules = v.schedule.rules_at(slot).unwrap();
    let block =
        chain_exec::params::Block { height: v.head.at.height + 1, time_ms: v.schedule.slot_start_ms(slot).unwrap() };
    let req = json!({ "unsigned": unsigned, "signatures": answer["submit"] });
    let mut bytes = draft::signed_bytes(req.as_object().unwrap()).unwrap();
    if let Some(sp) = sponsor {
        let mut tx = chain_tx::envelope::SignedTx::decode(&bytes).unwrap();
        let digest = chain_tx::sponsor::approval_digest(&tx.network_id, &tx.tx_id().unwrap(), tx.header.max_fee);
        let approval = chain_tx::header::SigEntry {
            role: chain_tx::header::ROLE_SPONSOR,
            key_type: 1,
            sig: sp.sign(&digest).to_vec(),
            proof: vec![],
        };
        tx.signatures.insert(1, approval);
        bytes = tx.encode().unwrap();
    }
    let (a, signers) =
        match chain_exec::tx::admit_signed_at(&v.head.state, &bytes, rules, &block, &chain_tx::sig::Native) {
            Ok(x) => x,
            Err(chain_exec::Fail::Rule(r)) => return Err(r),
            Err(chain_exec::Fail::Stop(e)) => panic!("{e}"),
        };
    let fee_rules = chain_node::read::fee_rules_of(rules).unwrap();
    let fees = chain_exec::fees::BlockFees {
        fee_rules: &fee_rules,
        base_fees: crate::fees::floors(&fee_rules),
        ru_so_far: 0,
        proposer: ([0xb0; 32], [0xb1; 32]),
    };
    let step = chain_exec::fees::FeeStep::new(&fees, signers.fee_allowance, rules);
    let params = chain_exec::Params::new(rules.clone());
    let tdh = chain_exec::tdh::HeldLists::new();
    let env = chain_exec::Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match chain_exec::tx::execute_charged(&v.head.state, &env, &a, &signers.cosigners, &step).unwrap() {
        chain_exec::TxOutcome::Executed(_) => Ok(()),
        chain_exec::TxOutcome::Inadmissible(r) => Err(r),
    }
}

/// The class words describe gives (policy.rs `wallet_class_name`).
fn policy_class_word(c: wr::WalletOp) -> &'static str {
    use wr::WalletOp;
    match c {
        WalletOp::Everyday => "everyday",
        WalletOp::Payment { .. } => "payment",
        WalletOp::Money => "money",
        WalletOp::Policy => "policy",
        WalletOp::Recovery => "recovery",
        WalletOp::Stop => "stop",
        WalletOp::Lock => "lock",
        WalletOp::Unlock => "unlock",
        WalletOp::Revoke => "revoke",
        WalletOp::Approve { .. } => "approve",
    }
}

/// An allowance at `id` for W's transfers and escrow creates, paying the
/// failure when `pays`, its own 100 held.
fn allowance_for(s: &mut State, id: &B32, w: &[u8; 20], pays: bool) {
    use chain_tx::ops::code as op;
    let cur = chain_tx::ids::asset_fake6529();
    let mut ops = vec![op::BALANCE_TRANSFER, op::ESCROW_CREATE];
    ops.sort_unstable();
    let al = chain_exec::typed::SponsorAllowance {
        sponsor: [0x5b; 20],
        asset_id: cur,
        beneficiaries: vec![chain_tx::wave_ops::Member {
            kind: chain_tx::sponsor::member::ADDRESS,
            value: address_word(w),
        }],
        ops,
        per_action_cap: 10 * E18,
        per_beneficiary_cap: 0,
        total_cap: 100 * E18,
        per_beneficiary_day_cap: 0,
        per_beneficiary_day_fail_cap: if pays { 10 * E18 } else { 0 },
        flags: if pays { chain_tx::sponsor::flags::COVERS_FAILURES } else { 0 },
        expires_at: T0 + 30 * 86_400_000,
    };
    chain_exec::typed::put(s, &keys::sponsor_allowance(id), &al).unwrap();
    chain_exec::money::credit(s, keys::HolderKind::Escrow, id, &cur, 100 * E18).unwrap();
}

/// W's own state for these tests: its rules (EVERYDAY by W alone, 5 a
/// day), holding `holds`, with a mode 2 sponsor holding 10 and the
/// allowance `allowance` (paying the failure or not) when given.
fn fit_state(w: &[u8; 20], holds: u128, sponsor: &[u8; 20], allowance: Option<bool>) -> State {
    fit_state_with(w, holds, sponsor, 10 * E18, allowance)
}

/// `fit_state` with the mode 2 sponsor holding `sponsor_holds`.
fn fit_state_with(
    w: &[u8; 20],
    holds: u128,
    sponsor: &[u8; 20],
    sponsor_holds: u128,
    allowance: Option<bool>,
) -> State {
    let mut s = state();
    wallet_state::put(&mut s, w, &WalletRecord::first(all_for_money(&[*w, wallet(7)])), false).unwrap();
    let cur = chain_tx::ids::asset_fake6529();
    chain_exec::money::credit(&mut s, keys::HolderKind::Address, &address_word(w), &cur, holds).unwrap();
    if sponsor_holds > 0 {
        chain_exec::money::credit(&mut s, keys::HolderKind::Address, &address_word(sponsor), &cur, sponsor_holds)
            .unwrap();
    }
    if let Some(pays) = allowance {
        allowance_for(&mut s, &[0x77; 32], w, pays);
    }
    s
}

/// An ESCROW_CREATE of 0 of the currency: an EVERYDAY payment of 0 (P61
/// 1.29 and 1.33).
fn zero_escrow(hd: &chain_tx::header::TxHeader) -> Option<chain_tx::ops::Op> {
    use chain_tx::escrow::{controller, template, EscrowCreate, EscrowPayout};
    Some(chain_tx::ops::Op::EscrowCreate(Box::new(EscrowCreate {
        template: template::CONTROLLED,
        asset_id: chain_tx::ids::asset_fake6529(),
        target: 10 * E18,
        initial_amount: 0,
        controller_kind: controller::ADDRESS,
        controller: address_word(&[0xc0; 20]),
        deadline: hd.not_before + 86_400_000,
        payouts: vec![EscrowPayout { rank: 0, payee: [0x01; 20], amount: 10 * E18 }],
        ..EscrowCreate::default()
    })))
}

/// Under fee mode 2 the sponsor pays the fee whatever the outcome, so W's
/// EVERYDAY payment of 5, W holding 5 and the reserve and 0.5, with maxFee
/// 1, is admitted with a spendable of 5.5, its balance less
/// everydayReserve alone (P61 1.34). Describe reads it with a stand-in for
/// the sponsor's entry, and the block admits it with the sponsor's
/// approval. In fee mode 3 the same payment has maxFee off: admitted at 5,
/// the reserve and 1; one unit below, W's own rules refuse it, 0x0217
/// naming body field 2, and step 9 never reaches its fee step.
#[test]
fn describe_reads_a_sponsored_payments_spendable_as_step_9() {
    let wal = Wallet::from_seed(b"describe reads step 9: W");
    let spw = Wallet::from_seed(b"describe reads step 9: sponsor");
    let (w, sp) = (wal.address(), spw.address());
    let hub = hub("describe-fit-mode2");
    hub.set_views(wallet_views_at(&fit_state(&w, 100 * E18, &sp, None), 11));
    let reserve = hub.views().unwrap().schedule.rules_at(1).unwrap().everyday_reserve;
    let five = (5 * E18).to_string();
    let (u2, id2) = tx_of(&hub, &w, &five, |_| None, (2, address_word(&sp)), Some(E18));
    let (u3, id3) = tx_of(&hub, &w, &five, |_| None, (3, ZERO32), Some(E18));
    let at = |holds: u128, u: &J, id: &B32| {
        hub.set_views(wallet_views_at(&fit_state(&w, holds, &sp, None), 11));
        let d = describe_v2(&hub, u, vec![json!({ "sig": h(&wal.sign(id)) })], json!({}));
        reads_as_step_9(&hub, u, &w, &[w], &d);
        d
    };
    let m2 = at(5 * E18 + reserve + E18 / 2, &u2, &id2);
    assert_eq!((m2["rule"]["verdict"]["ok"].clone(), m2["rule"]["path"].clone()), (json!(true), json!("everyday")));
    assert_eq!(m2["rule"]["feeStep"]["ok"], true, "{m2}");
    assert_eq!(m2["rule"]["everyday"]["spendable"], (5 * E18 + E18 / 2).to_string());
    assert!(!step9_reads(&hub, &u2, &w, &[w]).may, "a sponsor pays whatever the outcome");
    assert_eq!(block_step9(&hub, &u2, &m2, Some(&spw)), Ok(()));
    let m3 = at(5 * E18 + reserve + E18, &u3, &id3);
    assert_eq!(
        (m3["rule"]["verdict"]["ok"].clone(), m3["rule"]["everyday"]["spendable"].clone()),
        (json!(true), json!(five))
    );
    assert_eq!(block_step9(&hub, &u3, &m3, None), Ok(()));
    let short = at(5 * E18 + reserve + E18 - 1, &u3, &id3);
    let field_2 = chain_tx::codes::Reject::field(wr::OVER_DAILY_LIMIT, 2, 0);
    assert_eq!(reads(&short["rule"]["verdict"]), said(&Err(field_2)));
    assert_eq!(short["rule"]["feeStep"], J::Null);
    assert_eq!(block_step9(&hub, &u3, &short, None), Err(field_2));
}

/// An ESCROW_CREATE of 0 (an EVERYDAY payment of 0, P61 1.29 and 1.33) in
/// fee mode 1 with an allowance that doesn't pay the failure, so W is its
/// second payer: W's own rules admit it, and step 9's fee step holds W's
/// charge, counted against W's allowance, to leaving everydayReserve after
/// `worst()`, else 0x0217 naming header field 13 (`wallet::check_reserve`).
/// That refusal is `rule.feeStep`'s alone: W holding the reserve alone is
/// refused there while `verdict` is ok and the signatures complete; holding
/// the reserve and maxFee, admitted; under an allowance that pays the
/// failure, W holding 0.5 is admitted, nothing of W's checked. The block
/// agrees each time.
#[test]
fn describe_holds_a_second_payer_to_its_reserve_after_worst() {
    let wal = Wallet::from_seed(b"describe reads step 9: second payer");
    let (w, sp) = (wal.address(), Wallet::from_seed(b"describe reads step 9: sponsor").address());
    let hub = hub("describe-fit-second-payer");
    hub.set_views(wallet_views_at(&fit_state(&w, 100 * E18, &sp, Some(false)), 11));
    let reserve = hub.views().unwrap().schedule.rules_at(1).unwrap().everyday_reserve;
    let (u, id) = tx_of(&hub, &w, "1", zero_escrow, (1, [0x77; 32]), None);
    let max_fee: u128 = {
        let mut b = bytes_of(&u);
        chain_tx::header::encode_signatures(&[], &mut b);
        chain_tx::envelope::SignedTx::decode(&b).unwrap().header.max_fee
    };
    let at = |holds: u128, pays: bool| {
        hub.set_views(wallet_views_at(&fit_state(&w, holds, &sp, Some(pays)), 11));
        let d = describe_v2(&hub, &u, vec![json!({ "sig": h(&wal.sign(&id)) })], json!({}));
        reads_as_step_9(&hub, &u, &w, &[w], &d);
        assert_eq!(d["rule"]["class"], "payment", "{d}");
        d
    };
    let field_13 = chain_tx::codes::Reject::header(wr::OVER_DAILY_LIMIT, 13);
    let short = at(reserve, false);
    assert_eq!(reads(&short["rule"]["verdict"]), said(&Ok(())));
    assert_eq!(reads(&short["rule"]["feeStep"]), said(&Err(field_13)));
    assert_eq!(short["complete"], true, "the signatures meet W's rules: {short}");
    assert_eq!(block_step9(&hub, &u, &short, None), Err(field_13));
    let enough = at(reserve + max_fee, false);
    assert_eq!(
        (enough["rule"]["verdict"]["ok"].clone(), enough["rule"]["feeStep"]["ok"].clone()),
        (json!(true), json!(true))
    );
    assert_eq!(block_step9(&hub, &u, &enough, None), Ok(()));
    let paid = at(E18 / 2, true);
    assert_eq!(
        (paid["rule"]["verdict"]["ok"].clone(), paid["rule"]["feeStep"]["ok"].clone()),
        (json!(true), json!(true))
    );
    assert_eq!(paid["rule"]["everyday"]["spendable"], "0");
    assert_eq!(block_step9(&hub, &u, &paid, None), Ok(()));
}

/// Step 9 checks W's own rules, then the identity's, then its fee step,
/// and describe gives each its own field. The fee step's refusals are
/// `rule.feeStep`'s, with `verdict` W's rules met, as is `entry0Alone`, and the
/// signatures complete: 0x0305 naming header field 12, a fee mode 2
/// sponsor whose address can't hold the reservation; 0x0214, W's daily fee
/// allowance spent; 0x0217 naming header field 13, W left short of
/// everydayReserve after `worst()` in fee mode 3. Where W's own rules
/// refuse, `verdict` has their code and `feeStep` is null: step 9 stops there.
/// The block refuses each with the same code.
#[test]
fn describe_gives_the_fee_steps_refusals_apart_from_ws_own_rules() {
    let wal = Wallet::from_seed(b"describe apart: W");
    let spw = Wallet::from_seed(b"describe apart: a sponsor with nothing");
    let (w, sp) = (wal.address(), spw.address());
    let hub = hub("describe-fit-apart");
    let ok = said(&Ok(()));
    let apart = |d: &J, want: chain_tx::codes::Reject| {
        assert_eq!(reads(&d["rule"]["verdict"]), ok, "{d}");
        assert_eq!(reads(&d["rule"]["feeStep"]), said(&Err(want)), "{d}");
        assert_eq!(d["complete"], true, "{d}");
    };
    // 0x0305 naming header field 12: the sponsor holds nothing.
    hub.set_views(wallet_views_at(&fit_state_with(&w, 100 * E18, &sp, 0, None), 11));
    let (u, id) = tx_of(&hub, &w, &E18.to_string(), |_| None, (2, address_word(&sp)), Some(E18));
    let d = describe_v2(&hub, &u, vec![json!({ "sig": h(&wal.sign(&id)) })], json!({ "entry0Key": h(&w) }));
    reads_as_step_9(&hub, &u, &w, &[w], &d);
    let uncovered = chain_tx::codes::Reject::header(0x0305, 12);
    apart(&d, uncovered);
    assert_eq!(reads(&d["rule"]["entry0Alone"]), ok, "{d}");
    assert_eq!(block_step9(&hub, &u, &d, Some(&spw)), Err(uncovered));
    // W's own rules refuse 7, over its 5 a day: their code, no fee step.
    let seven = |_: &chain_tx::header::TxHeader| {
        Some(chain_tx::ops::Op::BalanceTransfer(chain_tx::ops::BalanceTransfer {
            asset_id: chain_tx::ids::asset_fake6529(),
            amount: 7 * E18,
            recipient_kind: 2,
            recipient: address_word(&wallet(9)),
            memo: ZERO32,
        }))
    };
    let (u7, id7) = tx_of(&hub, &w, &E18.to_string(), seven, (2, address_word(&sp)), Some(E18));
    let d7 = describe_v2(&hub, &u7, vec![json!({ "sig": h(&wal.sign(&id7)) })], json!({}));
    reads_as_step_9(&hub, &u7, &w, &[w], &d7);
    let over = chain_tx::codes::Reject::field(wr::OVER_DAILY_LIMIT, 2, 0);
    assert_eq!((reads(&d7["rule"]["verdict"]), d7["rule"]["feeStep"].clone()), (said(&Err(over)), J::Null));
    assert_eq!(block_step9(&hub, &u7, &d7, Some(&spw)), Err(over));
    // 0x0214: W's allowance for today spent, fee mode 3.
    let v = hub.views().unwrap();
    let slot = v.head.at.slot + 1;
    let (rules, now) = (v.schedule.rules_at(slot).unwrap().clone(), v.schedule.slot_start_ms(slot).unwrap());
    let mut s = fit_state(&w, 100 * E18, &sp, None);
    let spent = chain_exec::typed::FeeSpend { day: (now / 86_400_000) as u32, spent: rules.policy_fee_per_day };
    chain_exec::typed::put(&mut s, &keys::fee_spend(&address_word(&w)), &spent).unwrap();
    hub.set_views(wallet_views_at(&s, 11));
    let (u3, id3) = tx_of(&hub, &w, &E18.to_string(), |_| None, (3, ZERO32), None);
    let d = describe_v2(&hub, &u3, vec![json!({ "sig": h(&wal.sign(&id3)) })], json!({}));
    reads_as_step_9(&hub, &u3, &w, &[w], &d);
    let allowance = chain_tx::codes::Reject::new(0x0214);
    apart(&d, allowance);
    assert_eq!(block_step9(&hub, &u3, &d, None), Err(allowance));
    // 0x0217 naming header field 13: a payment of 0 in fee mode 3, W
    // holding the reserve alone.
    hub.set_views(wallet_views_at(&fit_state(&w, rules.everyday_reserve, &sp, None), 11));
    let (u0, id0) = tx_of(&hub, &w, "1", zero_escrow, (3, ZERO32), None);
    let d = describe_v2(&hub, &u0, vec![json!({ "sig": h(&wal.sign(&id0)) })], json!({}));
    reads_as_step_9(&hub, &u0, &w, &[w], &d);
    let short = chain_tx::codes::Reject::header(wr::OVER_DAILY_LIMIT, 13);
    apart(&d, short);
    assert_eq!(block_step9(&hub, &u0, &d, None), Err(short));
}

/// Step 9's fee coverage prices the transaction at the length a submit of
/// its signatures sends, the co-signers' entries in (6.3's `len`). W's
/// payment signed by W and its other member, MONEY's two, with maxFee 1:
/// W holding one unit less than `worst()` at that length is refused 0x0305
/// by the fee step, though it holds more than `worst()` at the length
/// without the co-signer's entry; holding `worst()` is admitted. The block
/// agrees.
#[test]
fn describe_prices_the_fee_step_at_the_length_a_submit_sends() {
    let wal = Wallet::from_seed(b"describe prices the length: W");
    let other = Wallet::from_seed(b"describe prices the length: W's other member");
    let (w, c) = (wal.address(), other.address());
    let state_at = |holds: u128| {
        let mut s = state();
        wallet_state::put(&mut s, &w, &WalletRecord::first(all_for_money(&[w, c])), false).unwrap();
        let cur = chain_tx::ids::asset_fake6529();
        chain_exec::money::credit(&mut s, keys::HolderKind::Address, &address_word(&w), &cur, holds).unwrap();
        s
    };
    let hub = hub("describe-fit-length");
    hub.set_views(wallet_views_at(&state_at(100 * E18), 11));
    let (u, id) = tx_of(&hub, &w, "1", |_| None, (3, ZERO32), Some(E18));
    let items = vec![json!({ "sig": h(&wal.sign(&id)) }), json!({ "sig": h(&other.sign(&id)) })];
    let d = describe_v2(&hub, &u, items.clone(), json!({}));
    assert_eq!(
        (d["rule"]["path"].clone(), d["workOk"].clone(), d["submit"].as_array().map(Vec::len)),
        (json!("money"), json!(true), Some(2))
    );
    // `worst()` of the transaction as sent, and without the co-signer's
    // entry, at the floors.
    let v = hub.views().unwrap();
    let fee_rules = chain_node::read::fee_rules_of(v.schedule.rules_at(1).unwrap()).unwrap();
    let floors = crate::fees::floors(&fee_rules);
    let worst = |tx: &chain_tx::envelope::SignedTx| {
        let (len, hd) = (tx.encode().unwrap().len() as u64, &tx.header);
        let terms = chain_exec::fees::TxTerms::new(len, hd.max_work, hd.max_fee, hd.tip_per_ru);
        fee_rules.fee(&floors, terms, chain_exec::fees::Payer::Address, 0, None).unwrap().worst()
    };
    let req = json!({ "unsigned": u, "signatures": d["submit"] });
    let mut sent_tx =
        chain_tx::envelope::SignedTx::decode(&draft::signed_bytes(req.as_object().unwrap()).unwrap()).unwrap();
    let sent = worst(&sent_tx);
    sent_tx.signatures.truncate(1);
    let without = worst(&sent_tx);
    assert!(without < sent - 1 && sent < E18, "{without} {sent}");
    let at = |holds: u128| {
        hub.set_views(wallet_views_at(&state_at(holds), 11));
        let d = describe_v2(&hub, &u, items.clone(), json!({}));
        reads_as_step_9(&hub, &u, &w, &[w, c], &d);
        d
    };
    let uncovered = chain_tx::codes::Reject::new(0x0305);
    let short = at(sent - 1);
    assert_eq!(reads(&short["rule"]["verdict"]), said(&Ok(())));
    assert_eq!(reads(&short["rule"]["feeStep"]), said(&Err(uncovered)));
    assert_eq!(block_step9(&hub, &u, &short, None), Err(uncovered));
    let enough = at(sent);
    assert_eq!(reads(&enough["rule"]["feeStep"]), said(&Ok(())));
    assert_eq!(block_step9(&hub, &u, &enough, None), Ok(()));
}

/// A fee mode 2 sponsor whose own wallet has rules, under rule version 11:
/// nothing of step 9 reads the sponsor's rules, so W's payment is
/// admitted, `feeStep` ok, and the block admits it with the sponsor's
/// approval. Describe never sees that approval: its submit list carries
/// entry 0 alone. Where a rule version's `fees::sponsor::resolve` refuses
/// such a sponsor, `feeStep` carries that refusal, since it runs resolve.
#[test]
fn describe_answers_for_a_mode_2_sponsor_whose_wallet_has_rules() {
    let wal = Wallet::from_seed(b"describe a sponsor with rules: W");
    let spw = Wallet::from_seed(b"describe a sponsor with rules: the sponsor");
    let (w, sp) = (wal.address(), spw.address());
    let mut s = fit_state(&w, 100 * E18, &sp, None);
    wallet_state::put(&mut s, &sp, &WalletRecord::first(all_for_money(&[sp, wallet(6)])), false).unwrap();
    let hub = hub("describe-fit-sponsor-rules");
    hub.set_views(wallet_views_at(&s, 11));
    let (u, id) = tx_of(&hub, &w, &E18.to_string(), |_| None, (2, address_word(&sp)), Some(E18));
    let d = describe_v2(&hub, &u, vec![json!({ "sig": h(&wal.sign(&id)) })], json!({}));
    reads_as_step_9(&hub, &u, &w, &[w], &d);
    assert_eq!((reads(&d["rule"]["verdict"]), reads(&d["rule"]["feeStep"])), (said(&Ok(())), said(&Ok(()))));
    assert_eq!((d["complete"].clone(), d["submit"].as_array().map(Vec::len)), (json!(true), Some(1)));
    assert_eq!(block_step9(&hub, &u, &d, Some(&spw)), Ok(()));
}

/// Describe's class is step 9's
/// (`wallet_op_in`, with the Escrow it reads), not the table before escrow and rule
/// version 11. An ESCROW_CREATE of the currency is a payment; an
/// ESCROW_REFUND whose Escrow is absent is MONEY (the class reads it); a
/// DELEGATION_SET of use case 3 is MONEY from rule version 11 and POLICY
/// before it, as rule versions 9 and 10 shipped.
#[test]
fn describe_takes_its_class_from_step_9s_classifier() {
    use chain_tx::escrow::{controller, template, EscrowCreate, EscrowPayout, EscrowRefund};
    let wal = Wallet::from_seed(b"describe reads step 9: classes");
    let (w, sp) = (wal.address(), Wallet::from_seed(b"describe reads step 9: sponsor").address());
    let s = fit_state(&w, 100 * E18, &sp, None);
    let create = |hd: &chain_tx::header::TxHeader| {
        Some(chain_tx::ops::Op::EscrowCreate(Box::new(EscrowCreate {
            template: template::CONTROLLED,
            asset_id: chain_tx::ids::asset_fake6529(),
            target: 10 * E18,
            initial_amount: E18,
            controller_kind: controller::ADDRESS,
            controller: address_word(&[0xc0; 20]),
            deadline: hd.not_before + 86_400_000,
            payouts: vec![EscrowPayout { rank: 0, payee: [0x01; 20], amount: 10 * E18 }],
            ..EscrowCreate::default()
        })))
    };
    let refund =
        |_: &chain_tx::header::TxHeader| Some(chain_tx::ops::Op::EscrowRefund(EscrowRefund { escrow_id: [0xe5; 32] }));
    let airdrops = |_: &chain_tx::header::TxHeader| {
        Some(chain_tx::ops::Op::DelegationSet(chain_tx::ops::DelegationSet {
            collection: [0xc1; 20],
            delegate: [0xd1; 20],
            use_case: chain_tx::ops::use_case::AIRDROPS,
            all_tokens: 1,
            token_id: ZERO32,
            expiry: 0,
        }))
    };
    let class = |hub: &Hub, op: &dyn Fn(&chain_tx::header::TxHeader) -> Option<chain_tx::ops::Op>| {
        let (u, _) = tx_of(hub, &w, "1", op, (3, ZERO32), None);
        let d = describe_v2(hub, &u, vec![], json!({}));
        assert_eq!(d["rule"]["class"], step9_class(hub, &u, &w).map_or("none", policy_class_word), "{d}");
        d["rule"]["class"].clone()
    };
    let hub11 = hub("describe-fit-classes-11");
    hub11.set_views(wallet_views_at(&s, 11));
    assert_eq!(class(&hub11, &create), "payment");
    assert_eq!(class(&hub11, &refund), "money");
    assert_eq!(class(&hub11, &airdrops), "money");
    // Before rule version 11, as rule versions 9 and 10 shipped.
    let hub10 = hub("describe-fit-classes-10");
    hub10.set_views(wallet_views_at(&s, 10));
    assert_eq!(class(&hub10, &airdrops), "policy");
}

/// From rule version 18 (`escrow_record::opened`) describe reads the
/// Escrow that W's ESCROW_FUND names as step 9 reads it
/// (`wallet::escrow_facts_in`). With it cut short the class is null,
/// unread, the verdict is step 9's refusal, 0x0219 with no detail, and
/// there is no fee step; with it readable the same fund is a payment.
/// Before rule version 18 the cut Escrow stops step 9, and describe
/// answers an error, 500.
#[test]
fn describe_reads_an_escrow_that_does_not_decode_as_step_9_does() {
    use chain_exec::typed::{Escrow, Record};
    use chain_tx::escrow::EscrowFund;
    let wal = Wallet::from_seed(b"describe reads step 9: a cut Escrow");
    let (w, sp) = (wal.address(), Wallet::from_seed(b"describe reads step 9: its sponsor").address());
    let id: B32 = [0xe5; 32];
    let escrow = Escrow {
        template: 1,
        funder: w,
        controller_kind: 2,
        controller: address_word(&w),
        asset_id: chain_tx::ids::asset_fake6529(),
        target: 10 * E18,
        status: 1,
        deadline: T0 + 30 * 86_400_000,
        refund_to: w,
        ..Escrow::default()
    };
    let whole = records::encode_value(keys::family::ESCROW, escrow.to_fields()).unwrap();
    let cut = whole[..whole.len() - 5].to_vec();
    let with = |value: &[u8]| {
        let mut s = fit_state(&w, 100 * E18, &sp, None);
        chain_state::state::StateWrite::set(&mut s, &keys::escrow(&id), value.to_vec()).unwrap();
        s
    };
    let op = chain_tx::ops::Op::EscrowFund(EscrowFund { escrow_id: id, amount: E18 });
    let fund = |_: &chain_tx::header::TxHeader| Some(op.clone());
    let hub = hub("describe-escrow-cut-18");
    hub.set_views(wallet_views_with(&with(&cut), 18, chain_tx::escrow_record::opened));
    let (u, tx_id) = tx_of(&hub, &w, "1", fund, (3, ZERO32), None);
    let signed = vec![json!({ "sig": h(&wal.sign(&tx_id)) })];
    let d = describe_v2(&hub, &u, signed.clone(), json!({}));
    assert_eq!(d["rule"]["class"], J::Null, "{d}");
    assert_eq!(reads(&d["rule"]["verdict"]), said(&Err(chain_tx::wallet_record::unreadable())), "{d}");
    assert_eq!(d["rule"]["feeStep"], J::Null, "{d}");
    reads_as_step_9(&hub, &u, &w, &[w], &d);
    hub.set_views(wallet_views_with(&with(&whole), 18, chain_tx::escrow_record::opened));
    let d = describe_v2(&hub, &u, signed, json!({}));
    assert_eq!(d["rule"]["class"], "payment", "{d}");
    reads_as_step_9(&hub, &u, &w, &[w], &d);
    // Before rule version 18, a transaction signed for rule version 17.
    hub.set_views(wallet_views_at(&with(&cut), 17));
    let (u, tx_id) = tx_of(&hub, &w, "1", fund, (3, ZERO32), None);
    let signed = vec![json!({ "sig": h(&wal.sign(&tx_id)) })];
    let r = post(&hub, "/v1/describe", &json!({ "unsigned": u, "signatures": signed }));
    assert_eq!(r.status, 500, "{}", String::from_utf8_lossy(&r.body));
}

/// Step 9's class of W's transaction `unsigned` (`wallet_op_in` with
/// `wallet::escrow_facts_in`), read without admitting it: an
/// operation the rule set doesn't run still has the class the table gives
/// it.
fn step9_class(hub: &Hub, unsigned: &J, w: &[u8; 20]) -> Option<wr::WalletOp> {
    let v = hub.views().unwrap();
    let slot = v.head.at.slot + 1;
    let rules = v.schedule.rules_at(slot).unwrap();
    let now = v.schedule.slot_start_ms(slot).unwrap();
    let mut bytes = bytes_of(unsigned);
    chain_tx::header::encode_signatures(&[], &mut bytes);
    let tx = chain_tx::envelope::SignedTx::decode(&bytes).unwrap();
    let op = chain_tx::ops::Op::from_value(tx.op_type, &tx.body).unwrap();
    let escrow = wallet_state::escrow_facts_in(&v.head.state, rules, &op, w).unwrap();
    wr::wallet_op_in(&op, now, rules, escrow)
}
