//! A contract wallet can review its own appointment before it proves an approval.
use super::*;

const NETWORK: B32 = [0x7c; 32];
const SAFE: [u8; 20] = [0xc0; 20];
const DELEGATE: [u8; 20] = [0x5e; 20];

fn rules_at(version: u32) -> Rules {
    let mut r = Rules::v1(NETWORK);
    for v in 1..=version {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(delta) = chain_tx::versions::entry_params(v) {
            r.apply_params(&delta).unwrap();
        }
    }
    assert_eq!(r.approvals_contract, [0; 20]);
    r
}

fn enabled() -> Rules {
    let mut r = Rules::rule19_preview(NETWORK);
    assert!(r.private_base_19() && !r.joint_19());
    r.approvals_contract = APPROVALS_CONTRACT;
    assert!(ap::prove_open(&r) && wd::signs(&r));
    r
}

fn view(s: &State, r: &Rules) -> Views {
    let schedule = Schedule::new(vec![Entry::new(1, Rules::v1(NETWORK).params(), 0, T0 - 360_000)], NETWORK)
        .map_rule_sets(|_| r.clone());
    let mut v = views_with(s, None, schedule);
    v.network_id = NETWORK;
    assert_eq!(v.made_ms, T0);
    v
}

fn request() -> J {
    json!({"opType":"WALLET_DELEGATE_SET","opVersion":1,"keyType":3,"signer":h(&SAFE),
      "nonceLane":15,"feeMode":3,"maxFee":"20000000000000000000","maxWork":"3000000",
      "notBefore":T0,"expiresAt":T0+60_000,"body":{"delegate":h(&DELEGATE)}})
}

fn refused(v: &Views, req: &J) {
    let e = draft::build_draft(v, req.as_object().unwrap(), None).unwrap_err();
    assert!(matches!(e.status, 400 | 422), "{req}: {}", e.message);
}

#[test]
fn the_draft_reproduces_the_reviewed_appointment() {
    let hub = Hub::local();
    hub.set_views(view(&State::new(), &enabled()));
    let response = post(&hub, "/v1/draft", &request());
    assert_eq!(response.status, 200, "{}", String::from_utf8_lossy(&response.body));
    let d = &response.json()["data"];
    assert_eq!(d["signatures"], json!([{"role":0,"keyType":3,"signer":h(&SAFE)}]));
    assert_eq!(d["fee"]["sizeBytes"], 215);
    assert_eq!(d["feePayer"], json!({"kind":"wallet","account":h(&SAFE)}));
    assert!(d["sponsorApproval"].is_null());
    let typed = &d["typedData"];
    assert_eq!(typed["domain"]["salt"], h32(&NETWORK));
    assert_eq!(typed["primaryType"], "WalletDelegateSet");
    assert_eq!(typed["message"]["body"], request()["body"]);
    // The typed schema calls the tip tipPerRU. The API calls it tipPerRu.
    // Require both spellings and their exact amounts before comparing every other field.
    let mut typed_header = typed["message"]["header"].as_object().unwrap().clone();
    let mut api_header = d["envelope"]["header"].as_object().unwrap().clone();
    assert!(!typed_header.contains_key("tipPerRu") && !api_header.contains_key("tipPerRU"));
    assert_eq!(typed_header.remove("tipPerRU"), Some(json!("0")));
    assert_eq!(api_header.remove("tipPerRu"), Some(json!("0")));
    assert_eq!(typed_header, api_header);
    // No signature or proof bytes. This only serializes the role-zero entry.
    let unsigned = json!({"unsigned":d["unsigned"],"signatures":[{"role":0,"keyType":3,"sig":"0x","proof":"0x"}]});
    // An archived private wire image cannot use the generic submit decoder.
    assert!(draft::signed_bytes(unsigned.as_object().unwrap()).is_err());
    let mut bytes = chain_tx::hash::unhex(d["unsigned"].as_str().unwrap()).unwrap();
    chain_tx::header::encode_signatures(
        &[chain_tx::header::SigEntry { role: 0, key_type: 3, sig: vec![], proof: vec![] }],
        &mut bytes,
    );
    assert_eq!(bytes.len(), 215);
    assert_eq!(
        h32(&chain_tx::hash::keccak256(&bytes)),
        "0x5d072200e7645120cd8a51868c9937c7c6e952d1c04f47fabf6aa2ebadf92dc5"
    );
    assert!(SignedTx::decode(&bytes).is_err());
    let decoded = SignedTx::decode_admitted(&bytes, &enabled()).unwrap();
    let id = decoded.tx_id().unwrap();
    assert_eq!(h32(&id), "0x0eba27ee1eb1be0bb06a5757d6373c857bed97dbbdb13ebf3bb79b15c818de59");
    assert_eq!(d["txId"], h32(&id));
    assert_eq!(decoded.header.nonce, 0);
    let list = [ap::ListEntry::new(0, ap::KEY_TYPE_CONTRACT, SAFE)];
    let approval = ap::approval_id(&id, &ap::signers_hash(&list));
    assert_eq!(h32(&ap::change_id(1, &approval)), "0xff1a808411abef8eb0f13b85dede340d3685e4f2766d25cdbb663477d4566591");
    println!("APPOINTMENT_DRAFT_V1 {d}");
}

#[test]
fn prior_rules_closed_contract_and_frozen_input_refuse() {
    let state = State::new();
    for version in [17, 18, 19] {
        let mut r = rules_at(version);
        refused(&view(&state, &r), &request());
        if version < 19 {
            r.approvals_contract = APPROVALS_CONTRACT;
            refused(&view(&state, &r), &request());
        }
    }
    let mut frozen = enabled();
    frozen.eth_input_frozen = 1;
    refused(&view(&state, &frozen), &request());
}

#[test]
fn the_wallet_alone_uses_the_reserved_lane() {
    let s = State::new();
    let v = view(&s, &enabled());
    for kt in [1, 2, 4, 5, 6, 24] {
        let mut q = request();
        q["keyType"] = json!(kt);
        refused(&v, &q);
    }
    for lane in [0, 14, 16] {
        let mut q = request();
        q["nonceLane"] = json!(lane);
        refused(&v, &q);
    }
    for name in ["keyType", "nonceLane", "signer"] {
        let mut q = request();
        q.as_object_mut().unwrap().remove(name);
        refused(&v, &q);
    }
    for overlay in [
        json!({"opVersion":2}),
        json!({"signer":h(&[0;20])}),
        json!({"signer":h(&DELEGATE)}),
        json!({"principal":h32(&[1;32])}),
        json!({"member":h(&SAFE)}),
        json!({"cosigners":[h(&DELEGATE)]}),
        json!({"proofBytes":1}),
        json!({"authRef":h32(&[7;32])}),
        json!({"signatures":[]}),
        json!({"keyId":h32(&address_word(&DELEGATE))}),
        json!({"feeMode":1,"sponsorRef":h32(&[1;32])}),
        json!({"feeMode":2,"sponsorRef":h(&DELEGATE)}),
        json!({"opType":"WALLET_DELEGATE_RENOUNCE","body":{"wallet":h(&DELEGATE)}}),
        json!({"opType":"BALANCE_TRANSFER","body":transfer_body()}),
    ] {
        let mut q = request();
        q.as_object_mut().unwrap().extend(overlay.as_object().unwrap().clone());
        refused(&v, &q);
    }
    let mut s = State::new();
    let own = vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let members = vec![PolicyMember { kind: MEMBER_WALLET, id: address_word(&SAFE) }];
    let pol = WalletPolicy::from_rules(members, vec![(class::MONEY, own.clone()), (class::POLICY, own)], 0, 7);
    wallet_state::put(&mut s, &SAFE, &WalletRecord::first(pol), false).unwrap();
    refused(&view(&s, &enabled()), &request());
}

#[test]
fn joint_delegates_draft_only_with_exact_authority() {
    use chain_tx::ids::NETWORK_ID_CHAIN_1 as DOMAIN;
    let mut r = Rules::v1(DOMAIN);
    for v in 1..=19 {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(delta) = chain_tx::versions::entry_params(v) {
            r.apply_params(&delta).unwrap();
        }
    }
    let joint_view = |r: &Rules| {
        let schedule = Schedule::new(vec![Entry::new(1, Rules::v1(DOMAIN).params(), 0, T0 - 360_000)], DOMAIN)
            .map_rule_sets(|_| r.clone());
        let mut v = views_with(&State::new(), None, schedule);
        v.network_id = DOMAIN;
        v
    };
    assert!(r.joint_19());
    assert_eq!(r.approvals_contract, [0; 20]);
    refused(&joint_view(&r), &request());
    r.approvals_contract = [1; 20];
    refused(&joint_view(&r), &request());
    r.approvals_contract = APPROVALS_CONTRACT;
    let hub = Hub::local();
    hub.set_views(joint_view(&r));
    let response = post(&hub, "/v1/draft", &request());
    assert_eq!(response.status, 200, "{}", String::from_utf8_lossy(&response.body));
    let d = &response.json()["data"];
    assert_eq!(d["typedData"]["domain"]["salt"], h32(&DOMAIN));
    assert_eq!(d["typedData"]["primaryType"], "WalletDelegateSet");
    assert_eq!(d["typedData"]["message"]["body"], request()["body"]);
    assert_eq!(d["feePayer"], json!({"kind":"wallet","account":h(&SAFE)}));
    assert_eq!(d["signatures"], json!([{"role":0,"keyType":3,"signer":h(&SAFE)}]));
    let mut raw = chain_tx::hash::unhex(d["unsigned"].as_str().unwrap()).unwrap();
    chain_tx::header::encode_signatures(
        &[chain_tx::header::SigEntry { role: 0, key_type: 3, sig: vec![], proof: vec![] }],
        &mut raw,
    );
    assert_eq!(raw.len(), 215);
    assert!(SignedTx::decode(&raw).is_err());
    let tx = SignedTx::decode_admitted(&raw, &r).unwrap();
    assert_eq!(tx.header.nonce_lane, 15);
    assert_eq!(tx.header.key_id, address_word(&SAFE));
    assert_eq!(d["txId"], h32(&tx.tx_id().unwrap()));
    assert_ne!(d["txId"], "0x0eba27ee1eb1be0bb06a5757d6373c857bed97dbbdb13ebf3bb79b15c818de59");
    println!("JOINT_DELEGATE_V1 draft {}", h32(&tx.tx_id().unwrap()));
}
