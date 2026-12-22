//! The model list through the API (6529 AI's part A): MODEL_REGISTER at
//! its worst and MODEL_WITHDRAW drafted, signed, admitted and executed under
//! the list's rule set (`Worst`); the entry as the listing screens read it
//! (`GET /v1/models/{modelId}`); the transaction route's own fields of each;
//! and `GET /v1/ops`'s rows, from which a client builds the vectors' CE
//! bodies.

use super::*;
use chain_tx::ai_models::{self, ModelRegister};

/// `schedule()`'s clock under the model list's rule set
/// (`Rules::ai_models_preview`: the AI row's over row 9 with the list's
/// `open` over its definition; it registers no key).
fn models_schedule() -> Schedule {
    Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|r| r.clone().into_ai_models_preview())
}

/// `views_of(s, None)` under the model list's rule set.
fn models_views(s: &State) -> Views {
    let mut v = views_of(s, None);
    v.schedule = Arc::new(models_schedule());
    v
}

/// A Cid of `codec` (one byte, or two for a varint above 0x7f) over the
/// digest `d`: CIDv1, sha2-256.
fn cid(codec: &[u8], d: u8) -> Vec<u8> {
    [&[0x01][..], codec, &[0x12, 0x20], &[d; 32]].concat()
}

/// A text model's body as the draft takes it: its files' Cid of a two-byte
/// codec, the longest an entry holds (37 bytes), so a first registration
/// writes the most new state; a raw manifest; `base` and `relation` as
/// given.
fn text_model(files_root: u8, base: &B32, relation: u8) -> J {
    json!({
        "kind": 1,
        "inputs": 1,
        "outputs": 1,
        "filesCid": h(&cid(&[0x81, 0x01], 5)),
        "cidProfile": 2,
        "filesRoot": h32(&[files_root; 32]),
        "totalBytes": 2_497_281_344u64,
        "licenseId": 1,
        "licenseClass": 1,
        "conditions": 1,
        "engines": 1,
        "manifestCid": h(&cid(&[0x55], 6)),
        "manifestSha256": h32(&[6; 32]),
        "baseModelId": h32(base),
        "relation": relation,
        "auditRef": [],
    })
}

/// The entry ID of a body as the draft takes it: the body decoded under
/// chain-tx's schema, then `ai_models::model_id`.
fn id_of(body: &J) -> B32 {
    let ty = chain_tx::schema::Ty::Struct("ModelRegisterBody");
    let v = super::super::json::from_json(chain_tx::schema::registry(), &ty, body).unwrap();
    let o = ModelRegister::from_fields(v.as_struct().unwrap()).unwrap();
    ai_models::model_id(&o).unwrap()
}

#[test]
fn the_feed_carries_the_model_list() {
    assert!(super::super::feed::in_feed(0x1201));
}

/// Each operation through `/v1/draft` with the default maxWork, signed,
/// admitted and executed: the chain's first entry at its most, 768 bytes of
/// new state (an entry of 355 bytes and the MODEL number's three records),
/// which step 9's plain bound leaves out and the draft's margin covers; an
/// entry that comes from it; and the first entry's withdrawal. The entries
/// as the screens read them after each, and each transaction's own fields
/// on the transaction route.
#[test]
fn the_lists_operations_draft_and_read_back() {
    let rules = models_schedule().rules_at(12).unwrap().clone();
    assert!(ai_models::OPS.iter().all(|c| rules.runs(*c, 1)));
    let mut x = Worst {
        hub: Hub::open(&dir("ai-models")).unwrap(),
        held: held_lists(),
        rules,
        views: models_views,
        rows: Vec::new(),
    };
    let mut s = state();
    let lister = Wallet::from_seed(b"ai models lister");
    let other = Wallet::from_seed(b"ai models other");
    let first = text_model(2, &ZERO32, 0);
    let first_id = id_of(&first);
    let req = json!({ "opType": "MODEL_REGISTER", "signer": h(&lister.address()), "body": first.clone() });
    let a = x.run(&mut s, "MODEL_REGISTER, the chain's first entry at its most", req, &[&lister]);
    // The transaction route's fields (tx_ops): the entry's ID, and the body's.
    let read = |a: &chain_tx::envelope::Admitted| {
        crate::tx_ops::read(&a.tx.encode().unwrap(), &a.tx.tx_id().unwrap()).and_then(|(op, _)| op)
    };
    let op = read(&a).expect("a listing's fields");
    assert_eq!(
        (op.kind.as_str(), &op.fields["model"], &op.fields["files_root"], &op.fields["audit_refs"]),
        ("model_register", &json!(h32(&first_id)), &first["filesRoot"], &json!(0))
    );
    // A later entry that comes from it, another wallet's.
    let child = text_model(3, &first_id, ai_models::relation::QUANTIZED);
    let req = json!({ "opType": "MODEL_REGISTER", "signer": h(&other.address()), "body": child.clone() });
    x.run(&mut s, "MODEL_REGISTER, a quantized entry of the first", req, &[&other]);
    x.hub.set_views(models_views(&s));
    let e = ok(&x.hub, &format!("/v1/models/{}", h32(&first_id)))["data"].clone();
    assert_eq!(
        (e["modelId"].as_str(), e["number"].as_u64(), e["status"].as_str()),
        (Some(h32(&first_id).as_str()), Some(1), Some("listed"))
    );
    assert_eq!(
        (e["registrant"].as_str(), e["license"].as_str()),
        (Some(h(&lister.address()).as_str()), Some("Apache-2.0"))
    );
    assert_eq!((e["filesCid"].as_str(), e["totalBytes"].as_str()), (first["filesCid"].as_str(), Some("2497281344")));
    assert_eq!((e["withdrawnAt"].as_u64(), e["auditRef"].clone()), (Some(0), json!([])));
    let c = ok(&x.hub, &format!("/v1/models/{}", h32(&id_of(&child))))["data"].clone();
    assert_eq!(
        (c["number"].as_u64(), c["relation"].as_u64(), c["baseModelId"].as_str()),
        (Some(2), Some(1), Some(h32(&first_id).as_str()))
    );
    // The first entry withdrawn by its registrant.
    let req =
        json!({ "opType": "MODEL_WITHDRAW", "signer": h(&lister.address()), "body": { "modelId": h32(&first_id) } });
    let a = x.run(&mut s, "MODEL_WITHDRAW, the first entry", req, &[&lister]);
    let op = read(&a).expect("a withdrawal's fields");
    assert_eq!((op.kind.as_str(), op.fields["model"].as_str()), ("model_withdraw", Some(h32(&first_id).as_str())));
    x.hub.set_views(models_views(&s));
    let e = ok(&x.hub, &format!("/v1/models/{}", h32(&first_id)))["data"].clone();
    assert_eq!((e["status"].as_str(), e["number"].as_u64()), (Some("withdrawn"), Some(1)));
    assert!(e["withdrawnAt"].as_u64().unwrap() > 0);
    // An ID with no entry is 404; a malformed one 400.
    assert_eq!(get(&x.hub, &format!("/v1/models/{}", h32(&[9; 32]))).status, 404);
    assert_eq!(get(&x.hub, "/v1/models/0x12").status, 400);
    // The handler's new state: 768 bytes for the first entry, the bound's
    // worst; the second's counter rewritten at its size; none for the
    // withdrawal. Step 9's plain bound, 135,400 and 124,300, counts the
    // envelope's 236 bytes and none of the handler's. ruUsed is the spec's
    // sum: opWork (33,600 and 22,500), one keyType-1 signature's 90,000,
    // and 50 a byte for the envelope's new state, 236 bytes on each
    // wallet's first transaction, and the handler's.
    let bytes: Vec<u64> = x.rows.iter().map(|r| r.3).collect();
    assert_eq!(bytes, [768, 355 + 151 + 151, 0]);
    assert_eq!(x.rows.iter().map(|r| r.2).collect::<Vec<_>>(), [135_400, 135_400, 124_300]);
    let ru: Vec<u64> = x.rows.iter().map(|r| r.1).collect();
    assert_eq!(ru, [173_800, 33_600 + 90_000 + (236 + 657) * 50, 112_500]);
}

/// `GET /v1/ops` lists both operations with their body fields in order,
/// principal zero. A client that builds the CE body from that description,
/// for the first accepted vector of each in 6529 AI's part A file, gets the
/// vector's `ceBody` byte for byte.
#[test]
fn ops_lists_the_lists_two_operations() {
    let hub = Hub::open(&dir("ai-models-ops")).unwrap();
    hub.set_views(models_views(&state()));
    let ops = ok(&hub, "/v1/ops")["data"]["ops"].as_array().unwrap().clone();
    let path = format!("{}/../chain-tx/vectors/ai/chain-transactions-a-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let f: J = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for (name, op_type, primary) in
        [("MODEL_REGISTER", "0x1001", "ModelRegister"), ("MODEL_WITHDRAW", "0x1002", "ModelWithdraw")]
    {
        let row = ops.iter().find(|o| o["name"] == name).unwrap_or_else(|| panic!("{name}"));
        assert_eq!((row["primaryType"].as_str(), row["principalZero"].as_bool()), (Some(primary), Some(true)));
        assert!(row["variant"].is_null());
        let accepted = |v: &&J| v["opType"] == op_type && v["expected"]["code"] == "0x0000";
        let v = f["vectors"].as_array().unwrap().iter().find(accepted).unwrap();
        let mut ce = Vec::new();
        for field in row["body"].as_array().unwrap() {
            ce.extend(ce_of(field["type"].as_str().unwrap(), &v["body"][field["name"].as_str().unwrap()]));
        }
        assert_eq!(h(&ce), v["tx"]["ceBody"].as_str().unwrap(), "{name}, {}", v["name"]);
    }
}

/// A body field's CE from its type as `/v1/ops` names it and its value as
/// the vectors give it: the types the list's bodies use, an AuditRef list
/// empty, as rule version 12 takes no AuditRef.
fn ce_of(ty: &str, v: &J) -> Vec<u8> {
    let bytes = |j: &J| chain_tx::hash::unhex(j.as_str().unwrap()).unwrap();
    let n = || v.as_u64().unwrap();
    match ty {
        "bytes32" => bytes(v),
        "bytes" => {
            let b = bytes(v);
            [&u32::try_from(b.len()).unwrap().to_be_bytes()[..], &b].concat()
        }
        "uint8" => vec![u8::try_from(n()).unwrap()],
        "uint16" => u16::try_from(n()).unwrap().to_be_bytes().to_vec(),
        "uint32" => u32::try_from(n()).unwrap().to_be_bytes().to_vec(),
        "uint64" => n().to_be_bytes().to_vec(),
        "AuditRef[]" => {
            assert!(v.as_array().unwrap().is_empty(), "an AuditRef, which rule version 12 refuses");
            0u32.to_be_bytes().to_vec()
        }
        t => panic!("no CE here for {t}"),
    }
}
