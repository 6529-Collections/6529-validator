//! `GET /v1/approvals` and `/v1/wallets/{W}/approvals[/{changeId}]`:
//! contract wallets' approvals on record, all of a wallet's or one, and
//! the gate, the bound and the lifetime they are read under, from this
//! node's state; `POST /v1/describe` of a contract wallet's entry 0; and
//! from rule version 19 a contract wallet's delegate signing for it
//! (keyType 24) through the draft, describe and the submit.

use chain_exec::typed::{AccountPolicy, EthApprovalProven};
use chain_exec::wallet::{self as wallet_state, WalletRecord};
use chain_exec::wallet_delegates::write_record;
use chain_tx::approvals::{self as ap, APPROVALS_CONTRACT};
use chain_tx::envelope::SignedTx;
use chain_tx::header::{TxHeader, ROLE_COSIGNER, ROLE_JOINER};
use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::wallet_delegates::{self as wd, KEY_TYPE_DELEGATE};
use chain_tx::wallet_rules::WalletPolicy;

use super::policy::k_of;
use super::*;

mod appointment;

/// A Safe's approval as the contract stores it: proven at H, made in B,
/// the wallet's code proven at G, four bytes of code beginning 0x608060.
fn record(expires_ms: u64) -> EthApprovalProven {
    EthApprovalProven {
        expires_ms,
        number: 12_310_560,
        eth_block: 12_310_550,
        code_at: 12_310_549,
        facts: (4 << 24) | 0x0060_8060,
    }
}

/// The schedule's rule sets at rule version 18 with the approvals opened
/// and approvalsContract `contract`, `frozen` the Ethereum input's flag.
fn opened(contract: [u8; 20], frozen: u8) -> Schedule {
    schedule().map_rule_sets(|r| {
        let r = ap::opened(Rules { version: ap::RULE_VERSION, ..r.clone() }, contract);
        Rules { eth_input_frozen: frozen, ..r }
    })
}

#[test]
fn a_wallets_approvals_on_record() {
    let mut s = state();
    let w = wallet(3);
    let head_ms = views_of(&s, None).head.at.time_ms;
    typed::put(&mut s, &keys::eth_approval_proven(&w, &[0x02; 32]), &record(head_ms)).unwrap();
    typed::put(&mut s, &keys::eth_approval_proven(&w, &[0x01; 32]), &record(head_ms + 1)).unwrap();
    // Another wallet's stays out of w's list.
    typed::put(&mut s, &keys::eth_approval_proven(&wallet(4), &[0x01; 32]), &record(head_ms + 1)).unwrap();
    let hub = hub("approvals-read");
    hub.set_views(views_with(&s, None, opened(APPROVALS_CONTRACT, 0)));

    let j = ok(&hub, &format!("/v1/wallets/{}/approvals?at=head", h(&w)));
    let d = &j["data"];
    assert_eq!((d["wallet"].as_str(), d["timeMs"].as_u64()), (Some(h(&w).as_str()), Some(head_ms)));
    assert_eq!(d["more"], false);
    let list = d["approvals"].as_array().unwrap();
    assert_eq!(list.len(), 2, "{d}");
    assert_eq!(
        list[0],
        json!({ "changeId": h32(&[0x01; 32]), "expiresMs": head_ms + 1, "live": true, "counts": true,
                "provenAtBlock": "12310560", "approvedInBlock": "12310550", "codeAtBlock": "12310549",
                "codeLength": 4, "codePrefix": "0x608060" })
    );
    // At its end a record is no longer live, though it stays until its
    // end runs or a transaction uses it.
    assert_eq!((list[1]["changeId"].clone(), list[1]["live"].clone()), (json!(h32(&[0x02; 32])), json!(false)));
    assert_eq!(list[1]["counts"], false);

    // One by its changeId: the same record; none on record, 404; a
    // changeId that is no word, 400.
    let one = ok(&hub, &format!("/v1/wallets/{}/approvals/{}?at=head", h(&w), h32(&[0x01; 32])));
    assert_eq!(one["data"]["approval"], list[0]);
    assert_eq!(get(&hub, &format!("/v1/wallets/{}/approvals/{}", h(&w), h32(&[0x03; 32]))).status, 404);
    assert_eq!(get(&hub, &format!("/v1/wallets/{}/approvals/0x12", h(&w))).status, 400);
    // A wallet with none lists none.
    let none = ok(&hub, &format!("/v1/wallets/{}/approvals?at=head", h(&wallet(9))));
    assert_eq!(none["data"]["approvals"], json!([]));

    // With the Ethereum input frozen, nothing counts.
    hub.set_views(views_with(&s, None, opened(APPROVALS_CONTRACT, 1)));
    let frozen = ok(&hub, &format!("/v1/wallets/{}/approvals?at=head", h(&w)));
    assert_eq!(frozen["data"]["approvals"][0]["live"], true);
    assert_eq!(frozen["data"]["approvals"][0]["counts"], false);
}

#[test]
fn the_gate_the_bound_and_the_lifetime() {
    let s = state();
    let hub = hub("approvals-gate");
    // Before rule version 18: closed, no contract.
    let before = ok(&hub, "/v1/approvals");
    assert_eq!((before["data"]["open"].clone(), before["data"]["approvalsContract"].clone()), (json!(false), J::Null));
    // Rule version 18 with the gate zero: still closed.
    hub.set_views(views_with(&s, None, opened([0; 20], 0)));
    let zero = ok(&hub, "/v1/approvals");
    assert_eq!(zero["data"]["open"], json!(false));
    assert_eq!(zero["data"]["ruleVersion"].as_u64(), Some(u64::from(ap::RULE_VERSION)));
    // The contract's address: open.
    hub.set_views(views_with(&s, None, opened(APPROVALS_CONTRACT, 0)));
    let open = ok(&hub, "/v1/approvals");
    assert_eq!(
        open["data"],
        json!({ "ruleVersion": ap::RULE_VERSION, "open": true, "approvalsContract": h(&APPROVALS_CONTRACT),
                "approvalFactsUntilS": 1_799_971_200u64, "ethApprovalLifetimeMs": 604_800_000u64,
                "ethInputFrozen": false })
    );
    assert_eq!(get(&hub, "/v1/approvals/x").status, 404);
}

/// Rule version 18 as chain-exec's delegate vectors compose it (their
/// `rules18`). Over the champions' preview (`Rules::champions_preview`)
/// come co-signing from rule version 17 and the approvals at 18. The gate
/// is the contract's address. The preview reads row 16's keys at any rule
/// version, so the wallet rules, the passkeys' key types and identity
/// policies are in force. A delegate's keyType 24 is not.
fn rule_version_18() -> Rules {
    let at = chain_tx::cosign::FROM_RULE_VERSION;
    let r = chain_tx::cosign::opened(Rules { version: at, ..Rules::champions_preview(NID) }, at);
    let r = ap::opened(Rules { version: ap::RULE_VERSION, ..r }, APPROVALS_CONTRACT);
    assert!(
        r.identity_policies() && r.wallet_policies() && r.wallet_cosign_open() && r.eth_approvals() && !wd::signs(&r),
        "rule version 18's rule set"
    );
    r
}

/// [`rule_version_18`] at every slot.
fn approvals_opened() -> Schedule {
    let r = rule_version_18();
    Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|_| r.clone())
}

/// Contract wallet `w`'s own transfer at rule version 18: entry 0 of
/// keyType 3 at principal zero, keyId `w`'s address. Its unsigned bytes.
fn contract_transfer(w: &[u8; 20]) -> J {
    transfer_by(ap::RULE_VERSION, ZERO32, ap::KEY_TYPE_CONTRACT, w)
}

/// A transfer of 1 to wallet 9 at `rule_version` for `principal`, entry 0
/// of `key_type` with keyId `w`'s address. Its unsigned bytes.
fn transfer_by(rule_version: u32, principal: B32, key_type: u8, w: &[u8; 20]) -> J {
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: chain_tx::ids::asset_fake6529(),
        amount: 1,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&wallet(9)),
        memo: ZERO32,
    });
    let header = TxHeader {
        rule_version,
        principal,
        key_type,
        key_id: address_word(w),
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_fee: 10u128.pow(18),
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let tx = SignedTx {
        network_id: NID,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    json!(h(&tx.unsigned_bytes().unwrap()))
}

/// Describe of a contract wallet's entry 0 (rule version 18): W is keyId's
/// address, as `tx_ops::signing_wallet` names it, and steps 1 to 6 take
/// its stand-in entry 0 in step 5's shape, no signature and no proof, so
/// they admit it. W's own rules are read where it has them. A keyType-3
/// item among the request's signatures is still refused.
#[test]
fn describe_reads_a_contract_wallets_entry_0() {
    let hub = hub("describe-contract-entry0");
    let w = wallet(0xc0);
    let mut s = state();
    hub.set_views(views_with(&s, None, approvals_opened()));
    let unsigned = contract_transfer(&w);
    let ask = |items: J| post(&hub, "/v1/describe", &json!({ "unsigned": unsigned, "signatures": items }));
    let r = ask(json!([]));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    assert_eq!(
        (d["entry0"].clone(), d["entry0KeyType"].clone(), d["walletPolicy"].clone(), d["admission"].clone()),
        (json!(h(&w)), json!(3), json!(false), J::Null),
        "{d}"
    );
    assert_eq!(d["complete"], false, "no item of the request is entry 0's");
    // W with its own rules (rule version 9): MONEY and POLICY by W's own
    // address.
    let own = vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let members = vec![PolicyMember { kind: MEMBER_WALLET, id: address_word(&w) }];
    let pol = WalletPolicy::from_rules(members, vec![(class::MONEY, own.clone()), (class::POLICY, own)], 0, 7);
    wallet_state::put(&mut s, &w, &WalletRecord::first(pol), false).unwrap();
    hub.set_views(views_with(&s, None, approvals_opened()));
    let r = ask(json!([]));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["data"]["walletPolicy"], true);
    // A keyType-3 item among the signatures: 400, as before.
    let r = ask(json!([{ "sig": "0x", "keyType": 3, "proof": "0x" }]));
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"]["message"].as_str(), Some("signatures[0]: keyType 1, 5 or 6"));
}

/// Rule version 19 as chain-exec's delegate vectors compose it, `frozen`
/// the Ethereum input's flag: a contract wallet's delegate at 19 over
/// [`rule_version_18`], the gate the contract's address. The champions'
/// preview under it reads row 16's keys at any rule version, so native
/// membership, identity policies and the merges are in force, as at rule
/// version 19 itself.
///
/// Another registry's rule set moved to rule version 19 won't do. That
/// registry knows no rule version 19, so it reads rule version 1's keys,
/// which hold none of those.
pub(super) fn rule_version_19(frozen: u8) -> Rules {
    let r = wd::opened(Rules { version: wd::RULE_VERSION, ..rule_version_18() }, APPROVALS_CONTRACT);
    assert!(r.identity_policies() && wd::signs(&r) && r.max_merged_aliases > 0, "rule version 19's identity rules");
    Rules { eth_input_frozen: frozen, ..r }
}

/// [`rule_version_19`] at every slot.
fn delegates_opened(frozen: u8) -> Schedule {
    let r = rule_version_19(frozen);
    Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|_| r.clone())
}

/// A transfer of 1 to wallet 9, as the draft takes its body.
fn transfer_body() -> J {
    json!({ "assetId": h32(&chain_tx::ids::asset_fake6529()), "amount": "1", "recipientKind": 2,
            "recipient": h32(&address_word(&wallet(9))), "memo": null })
}

/// A contract wallet's delegate signs W's own transfer (rule version 19).
/// The draft by keyType 24 names W at keyId and stands in a 65-byte
/// signature. Describe takes the delegate's signature over the txId as
/// entry 0's while `WalletDelegate[W]` names its key. The list a submit
/// takes passes steps 1 to 8 here, and the submit then waits on the pool.
/// At the submit step 8 refuses a signature not in keyType 1's encoding,
/// 0x0202, and one that recovers no key, 0x0201, each naming entry 0.
/// Another key's signature is 0x0205 KEY_NOT_BOUND, and so is the
/// delegate's while the Ethereum input is frozen. Rule version 18's draft
/// refuses keyType 24, 0x0204 on header field 3.
#[test]
fn a_delegate_signs_its_wallets_own_transfer() {
    let hub = hub("delegate-entry0");
    let w = wallet(0xc1);
    let d = Wallet::from_seed(b"api mode contract wallet delegate");
    let mut s = state();
    write_record(&mut s, &w, d.address(), T0).unwrap();
    hub.set_views(views_with(&s, None, delegates_opened(0)));
    let req = json!({
        "opType": "BALANCE_TRANSFER",
        "keyType": KEY_TYPE_DELEGATE,
        "signer": h(&w),
        "body": transfer_body(),
    });
    let r = post(&hub, "/v1/draft", &req);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let dr = r.json()["data"].clone();
    assert_eq!(dr["envelope"]["header"]["keyId"], h32(&address_word(&w)));
    let row0 = &dr["signatures"][0];
    assert_eq!((row0["keyType"].clone(), row0["signer"].clone()), (json!(24), json!(h(&w))), "{dr}");
    let tx_id = chain_tx::hash::unhex32(dr["txId"].as_str().unwrap()).unwrap();
    let ask = |sig: [u8; 65]| {
        let item = json!({ "sig": h(&sig), "keyType": KEY_TYPE_DELEGATE });
        let r = post(&hub, "/v1/describe", &json!({ "unsigned": dr["unsigned"], "signatures": [item] }));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"].clone()
    };
    let by_d = d.sign(&tx_id);
    let one = ask(by_d);
    assert_eq!(
        one["signatures"][0],
        json!({ "address": h(&w), "keyType": 24, "role": 0, "ok": true, "problem": null, "wallet": h(&w),
                "delegate": h(&d.address()) })
    );
    assert_eq!(one["complete"], true, "{one}");
    assert_eq!(one["submit"], json!([{ "role": 0, "keyType": 24, "sig": h(&by_d) }]));
    let signed = json!({ "unsigned": dr["unsigned"], "signatures": one["submit"] });
    let bytes = draft::signed_bytes(signed.as_object().unwrap()).unwrap();
    let views = views_with(&s, None, delegates_opened(0));
    let checked = draft::precheck(&views, &bytes).map(|_| ()).map_err(|e| e.message);
    assert_eq!(checked, Ok(()));
    assert_eq!(post(&hub, "/v1/submit", &signed).status, 503, "steps 1 to 8 pass; no pool");
    // Step 8 at the submit, before the pool, over entry 0's signature `sig`.
    let refused = |sig: [u8; 65]| {
        let item = json!([{ "role": 0, "keyType": 24, "sig": h(&sig) }]);
        let bad = json!({ "unsigned": dr["unsigned"], "signatures": item });
        let bytes = draft::signed_bytes(bad.as_object().unwrap()).unwrap();
        draft::precheck(&views, &bytes).map(|_| ()).map_err(|e| e.message).unwrap_err()
    };
    // A signature not in keyType 1's encoding (v 0): 0x0202, item 1.
    let m = refused([0u8; 65]);
    assert!(m.starts_with("0x0202 NONCANONICAL_SIGNATURE, detail 33554433"), "{m}");
    // In the encoding, v 27, but r 0: it recovers no key, 0x0201, item 1.
    let mut no_key = [0u8; 65];
    no_key[64] = 27;
    let m = refused(no_key);
    assert!(m.starts_with("0x0201 BAD_SIGNATURE, detail 33554433"), "{m}");
    // Another key's signature: not W's delegate.
    let other = ask(Wallet::from_seed(b"api mode not the delegate").sign(&tx_id));
    let row = &other["signatures"][0];
    assert_eq!((row["problem"].clone(), row["code"].clone()), (json!("not_delegate"), json!("0x0205")), "{other}");
    assert_eq!(other["complete"], false);
    // The delegate's own while the Ethereum input is frozen: the same.
    hub.set_views(views_with(&s, None, delegates_opened(1)));
    assert_eq!(ask(by_d)["signatures"][0]["problem"], "not_delegate");
    // Rule version 18 takes no keyType 24: no draft.
    hub.set_views(views_with(&s, None, approvals_opened()));
    let r = post(&hub, "/v1/draft", &req);
    assert_eq!(r.status, 422, "{}", String::from_utf8_lossy(&r.body));
    let message = r.json()["error"]["message"].as_str().unwrap_or("").to_string();
    assert!(message.starts_with("0x0204 KEY_TYPE_NOT_ALLOWED, detail 16973824"), "{message}");
    assert!(message.ends_with(draft::NO_DELEGATES_WORDS), "{message}");
}

/// Step 5's exceptions for entry 0 from rule version 19, which the draft
/// holds, so no draft the submit refuses is signed. Each is 0x0204 on
/// header field 3: WALLET_DELEGATE_RENOUNCE by keyType 24 (exception 2),
/// WALLET_DELEGATE_SET by a key wallet's keyType 1 (exception 1), and at
/// principal zero POLICY_CANCEL by keyType 24 (exception 6). A delegate's
/// entry 0 at principal zero in lane 15, the wallet's own, is 0x010E on
/// header field 6; lane 14 is drafted. APPROVAL_PROVE takes no keyType-24
/// co-signer (exception 3), so the draft refuses one (400).
#[test]
fn a_delegates_draft_holds_step_5s_exceptions() {
    let hub = hub("delegate-exceptions");
    let w = wallet(0xc3);
    let d = Wallet::from_seed(b"api mode delegate exceptions");
    let mut s = state();
    write_record(&mut s, &w, d.address(), T0).unwrap();
    hub.set_views(views_with(&s, None, delegates_opened(0)));
    let refused = |req: J| {
        let r = post(&hub, "/v1/draft", &req);
        assert_eq!(r.status, 422, "{req}: {}", String::from_utf8_lossy(&r.body));
        r.json()["error"]["message"].as_str().unwrap_or("").to_string()
    };
    let by_delegate =
        |op: &str, body: J| json!({ "opType": op, "keyType": KEY_TYPE_DELEGATE, "signer": h(&w), "body": body });
    let key_type = "0x0204 KEY_TYPE_NOT_ALLOWED, detail 16973824";
    // Exception 2: the delegate renounces as itself, never for the wallet.
    let m = refused(by_delegate("WALLET_DELEGATE_RENOUNCE", json!({ "wallet": h(&wallet(0xc4)) })));
    assert!(m.starts_with(key_type) && m.ends_with(draft::DELEGATE_EXCEPTION_WORDS), "{m}");
    // Exception 1: the appointment is the contract wallet's own (keyType 3).
    let set = json!({ "opType": "WALLET_DELEGATE_SET", "signer": h(&wallet(0xc5)),
                      "body": { "delegate": h(&d.address()) } });
    let m = refused(set);
    assert!(m.starts_with(key_type), "{m}");
    // Exception 6: at principal zero no delegate gives the wallet rules.
    let m = refused(by_delegate("POLICY_CANCEL", json!({ "kind": 1, "proposalId": h32(&ZERO32) })));
    assert!(m.starts_with(key_type), "{m}");
    // Row 6: lane 15 is the wallet's own; lane 14 is the delegate's last.
    let in_lane = |lane: u32| {
        let mut req = by_delegate("BALANCE_TRANSFER", transfer_body());
        req["nonceLane"] = json!(lane);
        req
    };
    let m = refused(in_lane(15));
    assert!(m.starts_with("0x010E HEADER_RULE, detail 17170432"), "{m}");
    assert!(m.ends_with(draft::DELEGATE_LANE_WORDS), "{m}");
    let r = post(&hub, "/v1/draft", &in_lane(14));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    // Exception 3 for a later entry: a key wallet's APPROVAL_PROVE with W
    // as a co-signer by its delegate.
    let prove = json!({
        "opType": "APPROVAL_PROVE",
        "signer": h(&wallet(0xc6)),
        "cosigners": [{ "signer": h(&w), "keyType": KEY_TYPE_DELEGATE }],
        "body": { "wallet": h(&wallet(0xc6)), "kind": 1, "id": h32(&[0x07; 32]), "number": 12_310_560,
                  "codeAt": 12_310_549 },
    });
    let r = post(&hub, "/v1/draft", &prove);
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    let m = r.json()["error"]["message"].as_str().unwrap_or("").to_string();
    assert!(m.starts_with("cosigners: keyType 24: a wallet's key type this rule version takes (1, 5 or 6)"), "{m}");
}

/// A contract wallet W, a member of shared account S beside key wallet A,
/// co-signs S's payment by its delegate (rule version 19). The draft takes
/// the co-signer `{ signer: W, keyType: 24 }`. Describe takes the
/// delegate's signature over WalletDelegateSign for a co-signer's role as
/// W's, and the list a submit takes carries W as that entry's proof and
/// passes steps 1 to 8 here. The draft's size is that list's. The same
/// key's signature for a joiner's role is not a co-signer's (`other_role`),
/// and a key W has not named is 0x0205. One key signs once in a list (step
/// 8's third pass), so its second entry is "twice". That holds for the
/// delegate of W and of W2, for entry 0's delegate signing again as a key
/// wallet, and for W's delegate after it signed entry 0. A keyType-24 item
/// with no proof under a keyType-1 entry 0, or with a proof that is no
/// wallet's address, is refused (400), and under rule version 18 the item
/// is 0x0204.
#[test]
fn a_delegate_co_signs_for_its_wallet() {
    const S: B32 = [0x5d; 32];
    let a = Wallet::from_seed(b"api mode delegate co-sign a");
    let d = Wallet::from_seed(b"api mode delegate co-sign d");
    let w = wallet(0xc2);
    let mut s = state();
    let member = |x: &[u8; 20]| PolicyMember { kind: MEMBER_WALLET, id: address_word(x) };
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let both = || vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])];
    let by_class = vec![(class::MONEY, both()), (class::POLICY, both())];
    let policy = Policy::from_rules(vec![member(&a.address()), member(&w)], by_class);
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
    chain_exec::policy::put(&mut s, &S, &AccountPolicy { policy, pending: None, seq: 0 }).unwrap();
    write_record(&mut s, &w, d.address(), T0).unwrap();
    let hub = hub("delegate-cosign");
    hub.set_views(views_with(&s, None, delegates_opened(0)));
    let req = json!({
        "opType": "BALANCE_TRANSFER",
        "principal": h32(&S),
        "signer": h(&a.address()),
        "cosigners": [{ "signer": h(&w), "keyType": KEY_TYPE_DELEGATE }],
        "body": transfer_body(),
    });
    let r = post(&hub, "/v1/draft", &req);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let dr = r.json()["data"].clone();
    let row1 = &dr["signatures"][1];
    let got = (row1["role"].clone(), row1["keyType"].clone(), row1["signer"].clone());
    assert_eq!(got, (json!(2), json!(24), json!(h(&w))), "{dr}");
    let tx_id = chain_tx::hash::unhex32(dr["txId"].as_str().unwrap()).unwrap();
    // A later entry's item: key `k`'s signature over WalletDelegateSign for
    // `role`, with W as its proof.
    let later = |k: &Wallet, role: u8| {
        let sig = k.sign(&wd::later_message(&tx_id, role, &w, &NID));
        json!({ "sig": h(&sig), "keyType": KEY_TYPE_DELEGATE, "proof": h(&w) })
    };
    // Describe of A's signature and `second`.
    let ask = |second: J| {
        let items = json!([{ "sig": h(&a.sign(&tx_id)) }, second]);
        let r = post(&hub, "/v1/describe", &json!({ "unsigned": dr["unsigned"], "signatures": items }));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"].clone()
    };
    let by_d = later(&d, ROLE_COSIGNER);
    let two = ask(by_d.clone());
    let row = &two["signatures"][1];
    let got = (row["address"].clone(), row["role"].clone(), row["ok"].clone(), row["delegate"].clone());
    assert_eq!(got, (json!(h(&w)), json!(2), json!(true), json!(h(&d.address()))), "{two}");
    assert_eq!(two["complete"], true, "{two}");
    assert_eq!(two["submit"][1], json!({ "role": 2, "keyType": 24, "sig": by_d["sig"], "proof": h(&w) }));
    let signed = json!({ "unsigned": dr["unsigned"], "signatures": two["submit"] });
    let bytes = draft::signed_bytes(signed.as_object().unwrap()).unwrap();
    // The draft's size is the list's as sent, W's entry with its proof.
    assert_eq!(dr["fee"]["sizeBytes"].as_u64(), Some(bytes.len() as u64), "{dr}");
    let views = views_with(&s, None, delegates_opened(0));
    let checked = draft::precheck(&views, &bytes).map(|_| ()).map_err(|e| e.message);
    assert_eq!(checked, Ok(()));
    // The delegate's signature for a joiner's role: not a co-signer's.
    let joiner_role = ask(later(&d, ROLE_JOINER));
    assert_eq!(joiner_role["signatures"][1]["problem"], "other_role", "{joiner_role}");
    assert_eq!(joiner_role["complete"], false);
    // A key W has not named.
    let not_d = ask(later(&Wallet::from_seed(b"api mode delegate co-sign stranger"), ROLE_COSIGNER));
    let row = &not_d["signatures"][1];
    assert_eq!((row["problem"].clone(), row["code"].clone()), (json!("not_delegate"), json!("0x0205")), "{not_d}");
    // Describe of `unsigned` with `items`.
    let describe = |unsigned: &J, items: J| {
        let r = post(&hub, "/v1/describe", &json!({ "unsigned": unsigned, "signatures": items }));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"].clone()
    };
    // d as the delegate of W and of W2: its entry for W2 after its entry
    // for W is one key twice (`keys.contains(&d)`).
    let w2 = wallet(0xca);
    write_record(&mut s, &w2, d.address(), T0).unwrap();
    hub.set_views(views_with(&s, None, delegates_opened(0)));
    let for_w2 = d.sign(&wd::later_message(&tx_id, ROLE_COSIGNER, &w2, &NID));
    let item_w2 = json!({ "sig": h(&for_w2), "keyType": KEY_TYPE_DELEGATE, "proof": h(&w2) });
    let three = describe(&dr["unsigned"], json!([{ "sig": h(&a.sign(&tx_id)) }, by_d.clone(), item_w2]));
    assert_eq!(three["signatures"][1]["ok"], true, "{three}");
    assert_eq!(three["signatures"][2]["problem"], "twice", "{three}");
    // S's payment with W's entry 0 by d, then d's own keyType-1 item: the
    // item's address is the delegate's key of entry 0 (`keys.contains(a)`).
    let by_w = transfer_by(wd::RULE_VERSION, S, KEY_TYPE_DELEGATE, &w);
    let id_w = chain_tx::hash::unhex32(describe(&by_w, json!([]))["txId"].as_str().unwrap()).unwrap();
    let e0 = h(&d.sign(&id_w));
    let both = describe(&by_w, json!([{ "sig": e0, "keyType": KEY_TYPE_DELEGATE }, { "sig": e0 }]));
    let row0 = &both["signatures"][0];
    assert_eq!((row0["role"].clone(), row0["ok"].clone()), (json!(0), json!(true)), "{both}");
    assert_eq!(both["signatures"][1]["problem"], "twice", "{both}");
    // A keyType-24 item in entry 0's form, no proof, under a keyType-1
    // entry 0, and one whose proof is no wallet's address: 400.
    let refused = |second: J| {
        let items = json!([{ "sig": h(&a.sign(&tx_id)) }, second]);
        let r = post(&hub, "/v1/describe", &json!({ "unsigned": dr["unsigned"], "signatures": items }));
        assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
        r.json()["error"]["message"].as_str().unwrap_or("").to_string()
    };
    let no_proof = json!({ "sig": by_d["sig"], "keyType": KEY_TYPE_DELEGATE });
    assert_eq!(refused(no_proof), "signatures[1]: a later keyType-24 item's proof is its wallet's address");
    for proof in [h(&[0u8; 20]), h(&[0x0cu8; 19])] {
        let item = json!({ "sig": by_d["sig"], "keyType": KEY_TYPE_DELEGATE, "proof": proof });
        assert_eq!(refused(item), "signatures[1]: a keyType-24 proof is a wallet's address, 20 bytes");
    }
    // A's key named W's delegate: it has signed entry 0, so its signature
    // for W is a second entry by one key (step 8's third pass).
    write_record(&mut s, &w, a.address(), T0).unwrap();
    hub.set_views(views_with(&s, None, delegates_opened(0)));
    let twice = ask(later(&a, ROLE_COSIGNER));
    assert_eq!(twice["signatures"][1]["problem"], "twice", "{twice}");
    // Rule version 18 takes no keyType 24: describe refuses the item
    // 0x0204 (its own gate, `wallet_delegates::signs`).
    hub.set_views(views_with(&s, None, approvals_opened()));
    let at_18 = ask(by_d);
    let row = &at_18["signatures"][1];
    assert_eq!((row["problem"].clone(), row["code"].clone()), (json!("key_type"), json!("0x0204")), "{at_18}");
}

/// A contract wallet W joins identity P by its delegate (rule version 19).
/// The draft takes `joinerKeyType` 24 and sizes the joiner's entry as it is
/// sent: a 65-byte signature with W as its proof. Describe takes the
/// delegate's signature over WalletDelegateSign for the joiner's role as
/// W's, and its steps 1 to 6 admit the joiner's stand-in, which carries W.
/// The same key's signature for a co-signer's role is not the joiner's
/// (`other_role`), and describe sizes that list as if no joiner had signed.
#[test]
fn a_delegate_joins_its_wallet_to_an_identity() {
    let a = Wallet::from_seed(b"api mode delegate join a");
    let d = Wallet::from_seed(b"api mode delegate join d");
    let w = wallet(0xc7);
    let mut s = state();
    identity(&mut s, &pid(8), &[a.address()], "");
    write_record(&mut s, &w, d.address(), T0).unwrap();
    let hub = hub("delegate-join");
    hub.set_views(views_with(&s, None, delegates_opened(0)));
    let req = json!({
        "opType": "IDENTITY_JOIN",
        "principal": h32(&pid(8)),
        "signer": h(&a.address()),
        "joinerKeyType": KEY_TYPE_DELEGATE,
        "body": { "wallet": h(&w) },
    });
    let r = post(&hub, "/v1/draft", &req);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let dr = r.json()["data"].clone();
    assert_eq!(dr["signatures"][1], json!({ "role": 4, "keyType": 24, "signer": h(&w) }), "{dr}");
    let tx_id = chain_tx::hash::unhex32(dr["txId"].as_str().unwrap()).unwrap();
    // d's item for `role`, signed for W.
    let joiner = |role: u8| {
        let sig = d.sign(&wd::later_message(&tx_id, role, &w, &NID));
        json!({ "sig": h(&sig), "keyType": KEY_TYPE_DELEGATE, "proof": h(&w) })
    };
    let by_a = json!({ "sig": h(&a.sign(&tx_id)) });
    let by_d = joiner(ROLE_JOINER);
    // The draft's size is the signed transaction's.
    let sent = json!([{ "role": 0, "keyType": 1, "sig": by_a["sig"] },
                      { "role": 4, "keyType": 24, "sig": by_d["sig"], "proof": h(&w) }]);
    let signed = json!({ "unsigned": dr["unsigned"], "signatures": sent });
    let bytes = draft::signed_bytes(signed.as_object().unwrap()).unwrap();
    assert_eq!(dr["fee"]["sizeBytes"].as_u64(), Some(bytes.len() as u64), "{dr}");
    // Describe of A's signature and then `items`.
    let ask = |items: Vec<J>| {
        let mut list = vec![by_a.clone()];
        list.extend(items);
        let r = post(&hub, "/v1/describe", &json!({ "unsigned": dr["unsigned"], "signatures": list }));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"].clone()
    };
    let size = |x: &J| x["fee"]["sizeBytes"].as_u64().unwrap();
    let alone = ask(vec![]);
    let joined = ask(vec![by_d.clone()]);
    let row = &joined["signatures"][1];
    let got = (row["address"].clone(), row["role"].clone(), row["ok"].clone(), row["delegate"].clone());
    assert_eq!(got, (json!(h(&w)), json!(4), json!(true), json!(h(&d.address()))), "{joined}");
    assert_eq!(joined["admission"], J::Null, "steps 1 to 6 take the joiner's entry with W: {joined}");
    assert_eq!(joined["submit"][1], json!({ "role": 4, "keyType": 24, "sig": by_d["sig"], "proof": h(&w) }));
    // The delegate's signature for a co-signer's role: not the joiner's.
    let other = ask(vec![joiner(ROLE_COSIGNER)]);
    assert_eq!(other["signatures"][1]["problem"], "other_role", "{other}");
    assert_eq!(size(&other), size(&alone), "{other}");
}

/// A contract wallet W, the wallet of identity Q that Q's POLICY rule
/// names, signs Q's side of a merge into P by its delegate (rule version
/// 19). The draft takes the merge entry `{ signer: W, keyType: 24 }` and
/// sizes it as it is sent: a 65-byte signature with W as its proof. Each
/// side signs by its POLICY rule only where identity policies are in force
/// ([`rule_version_19`]).
#[test]
fn a_delegate_signs_a_merges_side_for_its_wallet() {
    let a = Wallet::from_seed(b"api mode delegate merge a");
    let d = Wallet::from_seed(b"api mode delegate merge d");
    let w = wallet(0xc8);
    let mut s = state();
    identity(&mut s, &pid(7), &[a.address()], "");
    identity(&mut s, &pid(8), &[w, wallet(0xc9)], "");
    // Each side's identity policy: one member for MONEY and POLICY, A for
    // P and W for Q.
    let one = |x: &[u8; 20]| {
        let rule = vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
        let member = PolicyMember { kind: MEMBER_WALLET, id: address_word(x) };
        let policy = Policy::from_rules(vec![member], vec![(class::MONEY, rule.clone()), (class::POLICY, rule)]);
        AccountPolicy { policy, pending: None, seq: 0 }
    };
    chain_exec::policy::put(&mut s, &pid(7), &one(&a.address())).unwrap();
    chain_exec::policy::put(&mut s, &pid(8), &one(&w)).unwrap();
    write_record(&mut s, &w, d.address(), T0).unwrap();
    let hub = hub("delegate-merge");
    hub.set_driver(driver(ZERO32));
    hub.set_views(views_with(&s, None, delegates_opened(0)));
    let req = json!({
        "opType": "IDENTITY_MERGE",
        "principal": h32(&pid(7)),
        "signer": h(&a.address()),
        "cosigners": [],
        "mergeSources": [{ "signer": h(&w), "keyType": KEY_TYPE_DELEGATE }],
        "body": { "from": h32(&pid(8)), "keepHandle": 0, "maxUnits": 2 },
    });
    let r = post(&hub, "/v1/draft", &req);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let dr = r.json()["data"].clone();
    assert_eq!(dr["signatures"].as_array().map(Vec::len), Some(2), "{dr}");
    assert_eq!(dr["signatures"][1], json!({ "role": 5, "keyType": 24, "signer": h(&w) }), "{dr}");
    // The draft's size is the signed transaction's.
    let sent = json!([{ "role": 0, "keyType": 1, "sig": h(&[0x11u8; 65]) },
                      { "role": 5, "keyType": 24, "sig": h(&[0x11u8; 65]), "proof": h(&w) }]);
    let signed = json!({ "unsigned": dr["unsigned"], "signatures": sent });
    let bytes = draft::signed_bytes(signed.as_object().unwrap()).unwrap();
    assert_eq!(dr["fee"]["sizeBytes"].as_u64(), Some(bytes.len() as u64), "{dr}");
}

/// A contract wallet W that identity P's rules name removes itself by its
/// delegate only as a POLICY operation (rule version 19; chain-tx's
/// `self_removal_governed`). The delegate signs as W, so its signature is
/// W's half of POLICY's 2 of 2, and with key wallet B's the rule is met.
/// A listed contract wallet leaves alone only by its own approval of an
/// IDENTITY_EXIT, never by its delegate. The removal leaves P's rules ALL
/// over B, the member still bound.
#[test]
fn a_delegate_removes_its_listed_wallet_by_the_policy_rule() {
    let b = Wallet::from_seed(b"api mode delegate leave b");
    let d = Wallet::from_seed(b"api mode delegate leave d");
    let w = wallet(0xcb);
    let mut s = state();
    identity(&mut s, &pid(9), &[b.address(), w], "");
    // P's rules name W and B: one of the two for MONEY, both for POLICY.
    let members = [w, b.address()].iter().map(|x| PolicyMember { kind: MEMBER_WALLET, id: address_word(x) }).collect();
    let policy = Policy::from_rules(members, vec![(class::MONEY, k_of(1, 2)), (class::POLICY, k_of(2, 2))]);
    chain_exec::policy::put(&mut s, &pid(9), &AccountPolicy { policy, pending: None, seq: 0 }).unwrap();
    write_record(&mut s, &w, d.address(), T0).unwrap();
    let hub = hub("delegate-leave");
    hub.set_views(views_with(&s, None, delegates_opened(0)));
    let req = json!({
        "opType": "IDENTITY_REMOVE",
        "principal": h32(&pid(9)),
        "keyType": KEY_TYPE_DELEGATE,
        "signer": h(&w),
        "cosigners": [h(&b.address())],
        "body": { "wallet": h(&w) },
    });
    let r = post(&hub, "/v1/draft", &req);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let dr = r.json()["data"].clone();
    let tx_id = chain_tx::hash::unhex32(dr["txId"].as_str().unwrap()).unwrap();
    let by_d = json!({ "sig": h(&d.sign(&tx_id)), "keyType": KEY_TYPE_DELEGATE });
    let ask = |items: Vec<J>| {
        let r = post(&hub, "/v1/describe", &json!({ "unsigned": dr["unsigned"], "signatures": items }));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"].clone()
    };
    // The delegate alone: W's signature, which is half of the POLICY rule.
    let alone = ask(vec![by_d.clone()]);
    assert_eq!((alone["class"].clone(), alone["rule"]["kind"].clone()), (json!("policy"), json!("rule")), "{alone}");
    assert_eq!(alone["rule"]["entry0Member"], true, "{alone}");
    assert_eq!(alone["complete"], false, "the delegate alone is one of 2 of 2: {alone}");
    // With B's the rule is met, and P's rules become ALL over B.
    let with_b = ask(vec![by_d, json!({ "sig": h(&b.sign(&tx_id)) })]);
    assert_eq!(with_b["complete"], true, "{with_b}");
    assert_eq!(
        with_b["effect"]["rulesAfter"]["members"],
        json!([{ "index": 0, "address": h(&b.address()), "bound": true }]),
        "{with_b}"
    );
}
