//! The AI row's operations through the API (P61 1.17):
//! PROVIDER_REGISTER and PROVIDER_UPDATE each drafted at its worst, signed,
//! admitted and executed under the AI row's rule set (`Worst`);
//! SERVING_GRANT drafted in either case of its body (`variantCase`); and
//! the feed's group 0x12.

use super::*;

/// `schedule()`'s clock under the AI row's operations (`Rules::ai_preview`:
/// row 9's rule set with `ai::open` over its definition).
fn ai_schedule() -> Schedule {
    Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|r| r.clone().into_ai_preview())
}

/// `views_of(s, None)` under the AI row's rule set.
fn ai_views(s: &State) -> Views {
    let mut v = views_of(s, None);
    v.schedule = Arc::new(ai_schedule());
    v
}

/// An onion contact, 39 bytes, the longest of the five forms (1.17).
fn onion(k: u8) -> Vec<u8> {
    let mut c = vec![0xbd, 0x03];
    c.extend([k; 32]);
    c.extend([0, 0, 3, 0x11, 0xb1]);
    c
}

#[test]
fn the_feed_carries_the_ai_rows_families() {
    for f in [0x1202, 0x1203, 0x1211] {
        assert!(super::super::feed::in_feed(f), "0x{f:04x}");
    }
    // Kind 11's numbers stay out, as every number counter's does.
    assert!(!super::super::feed::in_feed(0x0003));
}

/// Each operation at its worst: the most new state a transaction of it
/// writes (P61 1.17's handler state, 750 and 154 bytes): the chain's first
/// provider with a 37-byte Cid and three 39-byte contacts, which writes kind
/// 11's first NumberCounter; and a record at its least, no document and one
/// 8-byte contact, grown to that. Each drafted with the default maxWork,
/// signed, admitted and executed, so no draft fails 0x1009 in its handler.
#[test]
fn the_default_max_work_covers_each_ai_operation_at_its_worst() {
    let rules = ai_schedule().rules_at(12).unwrap().clone();
    assert!(chain_tx::ai::OPS.iter().all(|c| rules.runs(*c, 1)));
    let mut x = Worst {
        hub: Hub::open(&dir("ai-worst-case")).unwrap(),
        held: held_lists(),
        rules,
        views: ai_views,
        rows: Vec::new(),
    };
    let mut s = state();
    // A CID at its longest: CIDv1, a two-byte codec, sha2-256.
    let mut cid = vec![0x01, 0x81, 0x01, 0x12, 0x20];
    cid.extend([7u8; 32]);
    let most = json!({
        "offers": 31,
        "classes": 15,
        "docCid": h(&cid),
        "docHash": h32(&[7; 32]),
        "contact": [h(&onion(1)), h(&onion(2)), h(&onion(3))],
    });
    let first = Wallet::from_seed(b"ai worst first provider");
    x.run(
        &mut s,
        "PROVIDER_REGISTER, the first provider at its most",
        json!({ "opType": "PROVIDER_REGISTER", "signer": h(&first.address()), "body": most }),
        &[&first],
    );
    let least = json!({
        "offers": 2,
        "classes": 0,
        "docCid": "0x",
        "docHash": h32(&ZERO32),
        "contact": [h(&[0x04, 192, 0, 2, 10, 0x06, 0x11, 0xb1])],
    });
    let second = Wallet::from_seed(b"ai worst second provider");
    x.run(
        &mut s,
        "PROVIDER_REGISTER, a later provider at its least",
        json!({ "opType": "PROVIDER_REGISTER", "signer": h(&second.address()), "body": least }),
        &[&second],
    );
    let mut grown = most.clone();
    grown["expectedVersion"] = json!(1);
    grown["pause"] = json!(1);
    x.run(
        &mut s,
        "PROVIDER_UPDATE, the least record grown to its most",
        json!({ "opType": "PROVIDER_UPDATE", "signer": h(&second.address()), "body": grown }),
        &[&second],
    );
    // The handler's new state: 750 bytes, the bound's; a later provider's
    // record and number, the counter rewritten at its size; the 154 bytes a
    // record grows at most.
    let bytes: Vec<u64> = x.rows.iter().map(|r| r.3).collect();
    assert_eq!(bytes, [750, 183 + 151 + 151, 154]);
    // ruUsed within the bound each time, and the bound the least maxWork
    // 1.17 gives: 174,500 and 132,000 RU.
    for (what, ru, bound, _, _) in &x.rows {
        assert!(ru <= bound, "{what}: {ru} over {bound}");
    }
    assert_eq!(x.rows.iter().map(|r| r.2).collect::<Vec<_>>(), [174_500, 174_500, 132_000]);
    let k = keys::provider(&address_word(&second.address()));
    let p = typed::get::<chain_exec::typed::Provider, _>(&s, &k).unwrap();
    assert_eq!((p.version, p.status, p.contact.len(), p.doc_cid), (2, 2, 3, cid));
}

/// SERVING_GRANT through `/v1/draft` in either case of its body: the own
/// form, `variantCase` 2, seats two new keys, each with its proof; then
/// the signed form, `variantCase` 1, the default, posted by another
/// account, seats a third and keeps the two. Each drafted with the default
/// maxWork, signed, admitted and executed, and an undefined case refused
/// at the draft.
#[test]
fn a_grant_drafts_in_either_case() {
    use chain_tx::ai_ops::{self, ServingGrantPost};
    use chain_tx::testing::SessionKey;
    let rules = ai_schedule().rules_at(12).unwrap().clone();
    let mut x = Worst {
        hub: Hub::open(&dir("ai-grant-cases")).unwrap(),
        held: held_lists(),
        rules,
        views: ai_views,
        rows: Vec::new(),
    };
    let mut s = state();
    let provider = Wallet::from_seed(b"ai grant provider");
    let poster = Wallet::from_seed(b"ai grant poster");
    let body = json!({
        "offers": 2,
        "classes": 0,
        "docCid": "0x",
        "docHash": h32(&ZERO32),
        "contact": [h(&onion(1))],
    });
    let register = json!({ "opType": "PROVIDER_REGISTER", "signer": h(&provider.address()), "body": body.clone() });
    let a = x.run(&mut s, "PROVIDER_REGISTER, the provider", register, &[&provider]);
    // The explorer's transaction route reads a change's fields from its
    // block's item (tx_ops::read) when the item is that transaction.
    let op_of = |a: &chain_tx::envelope::Admitted| {
        crate::tx_ops::read(&a.tx.encode().unwrap(), &a.tx.tx_id().unwrap()).and_then(|(op, _)| op)
    };
    let op = op_of(&a).expect("a registration's fields");
    assert_eq!(op.kind, "provider_register");
    assert_eq!((&op.fields["offers"], &op.fields["offer_names"]), (&json!(2), &json!(["vm"])));
    assert_eq!((&op.fields["doc_cid"], &op.fields["doc_hash"]), (&json!(null), &json!(null)));
    assert_eq!(op.fields["contact"], json!([h(&onion(1))]));
    // The block `Worst` runs at, and a window of a day.
    let post_before = schedule().slot_start_ms(12).unwrap() + 1_000 + 24 * ai_ops::HOUR_MS;
    let key = |k: u8| SessionKey::from_seed(&[0x5e, k]);
    let proof = |k: u8| key(k).sign(&ai_ops::pop_digest(&NID, &key(k).public_key(), &provider.address())).to_vec();
    let own = json!({
        "account": h(&provider.address()),
        "authVersion": 1,
        "keys": [h(&key(1).public_key()), h(&key(2).public_key())],
        "keyProofs": [h(&proof(1)), h(&proof(2))],
        "keyCount": 2,
        "postBefore": post_before,
        "postBeforeSeconds": ai_ops::secs(post_before),
    });
    let req = json!({ "opType": "SERVING_GRANT", "variantCase": 2, "signer": h(&provider.address()), "body": own });
    let a = x.run(&mut s, "SERVING_GRANT, the own form", req, &[&provider]);
    assert_eq!(a.tx.primary_type(), Some("ServingGrantOwn"));
    // The list's number as a decimal string, its times as ms numbers.
    let op = op_of(&a).expect("a grant's fields");
    assert_eq!((op.kind.as_str(), &op.fields["form"]), ("serving_grant", &json!("own")));
    assert_eq!((&op.fields["key_count"], &op.fields["number"]), (&json!(2), &json!("1")));
    assert_eq!(op.fields["post_before"], json!(post_before));
    assert_eq!(op.fields["provider"], json!(h(&provider.address())));
    assert_eq!(op.fields["key_proofs"], json!([h(&proof(1)), h(&proof(2))]));
    let keys = [key(1), key(2), key(3)].map(|k| k.public_key());
    // Its anchor: the epoch before the block's on the schedule's clock, as
    // the harness runs it (epochs of 8 slots, so slot 12's block is in
    // epoch 1 and epoch 0 has ended), whose mix the state holds.
    let block_ms = schedule().slot_start_ms(12).unwrap() + 1_000;
    let anchor_epoch = chain_exec::EpochClock::of(&ai_schedule()).unwrap().epoch_at(block_ms) - 1;
    assert_eq!(anchor_epoch, 0);
    let anchor_mix = [0x3c; 32];
    typed::put(&mut s, &keys::randao_mix(anchor_epoch), &chain_exec::typed::RandaoMix { mix: anchor_mix }).unwrap();
    let mut signed = ServingGrantPost {
        account: provider.address(),
        auth_version: 2,
        keys: keys.to_vec(),
        key_proofs: vec![proof(3)],
        key_count: 3,
        post_before,
        anchor_epoch,
        anchor_mix,
        signature: vec![],
    };
    let digest = ai_ops::grant_digest(&NID, &signed).unwrap();
    signed.signature = provider.sign(&digest).to_vec();
    let signed_body = json!({
        "account": h(&provider.address()),
        "authVersion": 2,
        "keys": keys.iter().map(|k| h(k)).collect::<Vec<_>>(),
        "keyProofs": [h(&proof(3))],
        "keyCount": 3,
        "postBefore": post_before,
        "anchorEpoch": anchor_epoch,
        "anchorMix": h32(&anchor_mix),
        "signature": h(&signed.signature),
    });
    let req = json!({ "opType": "SERVING_GRANT", "signer": h(&poster.address()), "body": signed_body.clone() });
    let a = x.run(&mut s, "SERVING_GRANT, the signed form, posted by another account", req, &[&poster]);
    assert_eq!(a.tx.primary_type(), Some("ServingGrantPost"));
    let op = op_of(&a).expect("a grant's fields");
    assert_eq!((&op.fields["form"], &op.fields["signature"]), (&json!("signed"), &signed_body["signature"]));
    // Bytes that don't decode give nothing.
    assert!(crate::tx_ops::read(&[1, 2, 3], &a.tx.tx_id().unwrap()).is_none());
    // Another transaction's ID: the item at that position isn't it, so
    // neither its fields nor its signers are read as that transaction's.
    assert!(crate::tx_ops::read(&a.tx.encode().unwrap(), &ZERO32).is_none());
    let k = keys::provider(&address_word(&provider.address()));
    let p = typed::get::<chain_exec::typed::Provider, _>(&s, &k).unwrap();
    assert_eq!((p.grant_version, p.next_key_index, p.keys), (2, 3, vec![0, 1, 2]));
    for (what, ru, bound, _, _) in &x.rows {
        assert!(ru <= bound, "{what}: {ru} over {bound}");
    }
    // No case 3.
    x.hub.set_views(ai_views(&s));
    let signer = h(&poster.address());
    let bad = json!({ "opType": "SERVING_GRANT", "variantCase": 3, "signer": signer, "body": signed_body });
    assert_eq!(post(&x.hub, "/v1/draft", &bad).status, 400);
    // A third grant, in the own form, keeps the last two keys and leaves the
    // first out: no proof, since neither is new.
    let kept = json!({
        "account": h(&provider.address()),
        "authVersion": 3,
        "keys": [h(&keys[1]), h(&keys[2])],
        "keyProofs": [],
        "keyCount": 2,
        "postBefore": post_before,
        "postBeforeSeconds": ai_ops::secs(post_before),
    });
    let req = json!({ "opType": "SERVING_GRANT", "variantCase": 2, "signer": h(&provider.address()), "body": kept });
    x.run(&mut s, "SERVING_GRANT, the own form, one key left out", req, &[&provider]);
    x.hub.set_views(ai_views(&s));
    // The record as the provider screens read it (`/v1/providers`): its
    // version, status and grant number, the keys the last grant lists with
    // their indexes and times, and the key it left out under `retired`.
    let p = ok(&x.hub, &format!("/v1/providers/{}", h(&provider.address())))["data"].clone();
    assert_eq!(p["provider"], h(&provider.address()));
    assert_eq!(p["providerId"], h32(&address_word(&provider.address())));
    assert_eq!((p["version"].as_u64(), p["status"].as_str()), (Some(1), Some("active")));
    assert_eq!((p["grantVersion"].as_str(), p["nextKeyIndex"].as_u64()), (Some("3"), Some(3)));
    assert_eq!((p["offers"].as_u64(), p["classes"].as_u64(), p["docCid"].as_str()), (Some(2), Some(0), Some("0x")));
    assert_eq!(p["contact"], json!([h(&onion(1))]));
    let row = |k: &J| (k["index"].as_u64(), k["publicKey"].as_str().map(str::to_string), k["retiredAt"].as_u64());
    let listed: Vec<_> = p["keys"].as_array().unwrap().iter().map(row).collect();
    assert_eq!(listed, [(Some(1), Some(h32(&keys[1])), Some(0)), (Some(2), Some(h32(&keys[2])), Some(0))]);
    let gone = p["retired"].as_array().unwrap();
    assert_eq!(gone.len(), 1);
    assert_eq!((gone[0]["index"].as_u64(), gone[0]["publicKey"].as_str()), (Some(0), Some(h32(&keys[0]).as_str())));
    let (from, to) = (gone[0]["activeFrom"].as_u64().unwrap(), gone[0]["retiredAt"].as_u64().unwrap());
    assert!(to > 0 && to % ai_ops::HOUR_MS == 0 && from % ai_ops::HOUR_MS == 0, "{from} {to}");
    // A key's owner, listed or not; a wallet with no record, and a key no
    // provider listed, are 404.
    let owner = |k: &chain_tx::hash::B32| ok(&x.hub, &format!("/v1/providers/keys/{}", h32(k)))["data"].clone();
    let o = owner(&keys[2]);
    assert_eq!(o["provider"], h(&provider.address()));
    assert_eq!((o["keyIndex"].as_u64(), o["listed"].as_bool()), (Some(2), Some(true)));
    let o = owner(&keys[0]);
    assert_eq!((o["keyIndex"].as_u64(), o["listed"].as_bool()), (Some(0), Some(false)));
    assert_eq!(get(&x.hub, &format!("/v1/providers/{}", h(&poster.address()))).status, 404);
    assert_eq!(get(&x.hub, &format!("/v1/providers/keys/{}", h32(&[9; 32]))).status, 404);
    assert_eq!(get(&x.hub, "/v1/providers/0x12").status, 400);
}

/// `GET /v1/anchor`: the epoch a signed key list names, the one before the
/// last a block reached (RandaoState's `lastEpoch`), its mix, when it ended
/// on the schedule's clock, and until when a grant naming it lands: at a
/// 7-day randaoKeepMs, 7 days after the epoch began, when the chain deletes
/// its mix, an epoch before the second test's bound; at 8 days, that bound,
/// 7 days after it ended. 404 before any block's RANDAO state, and once the
/// state no longer holds that epoch's mix.
#[test]
fn the_anchor_a_signed_grant_names() {
    use chain_exec::typed::{RandaoMix, RandaoState};
    let hub = Hub::open(&dir("ai-anchor")).unwrap();
    let mut s = state();
    hub.set_views(ai_views(&s));
    assert_eq!(get(&hub, "/v1/anchor").status, 404);
    let r = RandaoState { mix: [1; 32], last_epoch: 5, oldest_epoch: 0, genesis_mix: [2; 32] };
    typed::put(&mut s, &keys::randao_state(), &r).unwrap();
    typed::put(&mut s, &keys::randao_mix(4), &RandaoMix { mix: [0x44; 32] }).unwrap();
    hub.set_views(ai_views(&s));
    let a = ok(&hub, "/v1/anchor")["data"].clone();
    let sched = ai_schedule();
    let start = |e: u64| sched.slot_start_ms(sched.epoch_first_slot(e).unwrap()).unwrap();
    let (began, ended, week) = (start(4), start(5), 7 * 86_400_000);
    assert_eq!(sched.rules_at(0).unwrap().randao_keep_ms, week);
    assert_eq!(a, json!({ "epoch": 4, "mix": h32(&[0x44; 32]), "endedAt": ended, "until": began + week }));
    assert!(began + week < ended + week);
    // An 8-day keep: the mix outlives the second test's bound, which decides.
    let mut eight = views_of(&s, None);
    eight.schedule = Arc::new(ai_schedule().map_rule_sets(|r| Rules { randao_keep_ms: 8 * 86_400_000, ..r.clone() }));
    hub.set_views(eight);
    assert_eq!(ok(&hub, "/v1/anchor")["data"]["until"], json!(ended + week));
    hub.set_views(ai_views(&s));
    // By its epoch: the same; one not ended, or not held, is 404.
    assert_eq!(ok(&hub, "/v1/anchor/4")["data"], a);
    for e in ["5", "6", "3"] {
        assert_eq!(get(&hub, &format!("/v1/anchor/{e}")).status, 404, "epoch {e}");
    }
    assert_eq!(get(&hub, "/v1/anchor/x").status, 400);
    typed::put(&mut s, &keys::randao_state(), &RandaoState { last_epoch: 0, ..r.clone() }).unwrap();
    hub.set_views(ai_views(&s));
    assert_eq!(get(&hub, "/v1/anchor").status, 404, "no epoch ended");
    let mut gone = state();
    typed::put(&mut gone, &keys::randao_state(), &r).unwrap();
    hub.set_views(ai_views(&gone));
    assert_eq!(get(&hub, "/v1/anchor").status, 404, "its mix no longer held");
}

/// A keep the schedule lowers ahead of the read: entry 0 keeps a mix 8
/// days, entry 1 from a later slot 7. Where entry 1 activates before the
/// second test's bound, 7 days after the epoch ended, `until` is 7 days
/// after the epoch began, the earliest the chain may delete the mix; read
/// under entry 1, the same. Where it activates at that bound or later, the
/// 8-day keep is in force until the bound, which decides.
#[test]
fn the_anchor_ends_sooner_when_the_schedule_lowers_the_keep() {
    use chain_exec::typed::{RandaoMix, RandaoState};
    let mut s = state();
    let r = RandaoState { mix: [1; 32], last_epoch: 5, oldest_epoch: 0, genesis_mix: [2; 32] };
    typed::put(&mut s, &keys::randao_state(), &r).unwrap();
    typed::put(&mut s, &keys::randao_mix(4), &RandaoMix { mix: [0x44; 32] }).unwrap();
    let (day, week) = (86_400_000u64, 7 * 86_400_000u64);
    let slot_ms = u64::from(Rules::v1(NID).slot_ms);
    let keep = |ms: u64| (0x0A02u16, ms.to_be_bytes().to_vec());
    let two = |slot: u64| {
        let e0: Vec<_> = Rules::v1(NID)
            .params()
            .into_iter()
            .map(|(k, v)| if k == 0x0A02 { keep(8 * day) } else { (k, v) })
            .collect();
        let e1 = Entry::new(1, vec![keep(week)], slot, T0 + slot * slot_ms);
        Schedule::new(vec![Entry::new(1, e0, 0, T0), e1], NID)
            .map_rule_sets(|r| Rules { randao_keep_ms: r.randao_keep_ms, ..r.clone().into_ai_preview() })
    };
    let until = |sched: &Schedule, read_slot: u64| {
        let a = super::super::providers::anchor(&s, sched, read_slot, None).unwrap().unwrap();
        a["until"].as_u64().unwrap()
    };
    // Epoch 4 is slots 32 to 39, read at slot 41.
    let ahead = two(100);
    let keeps = (ahead.rules_at(41).unwrap().randao_keep_ms, ahead.rules_at(100).unwrap().randao_keep_ms);
    assert_eq!(keeps, (8 * day, week));
    let start = |e: u64| ahead.slot_start_ms(ahead.epoch_first_slot(e).unwrap()).unwrap();
    let (began, ended) = (start(4), start(5));
    assert_eq!(until(&ahead, 41), began + week);
    assert_eq!(until(&ahead, 120), began + week, "read under entry 1");
    // Entry 1 at the bound or after it: the bound. A slot before: 7 days.
    let at_bound = (ended + week - T0) / slot_ms;
    assert_eq!(T0 + at_bound * slot_ms, ended + week);
    for slot in [at_bound, at_bound + 1] {
        assert_eq!(until(&two(slot), 41), ended + week, "entry 1 at slot {slot}");
    }
    assert_eq!(until(&two(at_bound - 1), 41), began + week);
    // With one entry of 8 days, the same bound.
    let eight = ai_schedule().map_rule_sets(|r| Rules { randao_keep_ms: 8 * day, ..r.clone() });
    assert_eq!(until(&eight, 41), ended + week);
}

/// `GET /v1/ops` lists SERVING_GRANT as the variant it is: no primary
/// type or body of its own, the case first as a uint16, then each case's
/// fields. A client that builds the CE body from that description, for the
/// first accepted vector of each case in 6529 AI's file, gets the vector's
/// `ceBody` byte for byte. Every other row names its primary type and no
/// variant.
#[test]
fn ops_lists_the_grants_two_cases() {
    let hub = Hub::open(&dir("ai-ops")).unwrap();
    hub.set_views(ai_views(&state()));
    let ops = ok(&hub, "/v1/ops")["data"]["ops"].as_array().unwrap().clone();
    let row = ops.iter().find(|o| o["name"] == "SERVING_GRANT").unwrap();
    assert!(row["primaryType"].is_null() && row["body"].is_null());
    assert_eq!(row["variant"]["caseType"], "uint16");
    let cases = row["variant"]["cases"].as_array().unwrap();
    let named: Vec<(u64, &str)> =
        cases.iter().map(|c| (c["variantCase"].as_u64().unwrap(), c["primaryType"].as_str().unwrap())).collect();
    assert_eq!(named, [(1, "ServingGrantPost"), (2, "ServingGrantOwn")]);
    for o in ops.iter().filter(|o| o["name"] != "SERVING_GRANT") {
        assert!(o["variant"].is_null() && o["primaryType"].is_string() && o["body"].is_array(), "{}", o["name"]);
    }
    let path = format!("{}/../chain-tx/vectors/ai/chain-transactions-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let f: J = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for case in cases {
        let c = case["variantCase"].as_u64().unwrap();
        let accepted = |v: &&J| v["variantCase"].as_u64() == Some(c) && v["expected"]["code"] == "0x0000";
        let v = f["vectors"].as_array().unwrap().iter().find(accepted).unwrap();
        let mut ce = u16::try_from(c).unwrap().to_be_bytes().to_vec();
        for field in case["body"].as_array().unwrap() {
            ce.extend(ce_of(field["type"].as_str().unwrap(), &v["body"][field["name"].as_str().unwrap()]));
        }
        assert_eq!(h(&ce), v["tx"]["ceBody"].as_str().unwrap(), "case {c}, {}", v["name"]);
    }
}

/// A body field's CE from its type as `/v1/ops` names it and its value as
/// the vectors give it: the types SERVING_GRANT's cases use.
fn ce_of(ty: &str, v: &J) -> Vec<u8> {
    let bytes = |j: &J| chain_tx::hash::unhex(j.as_str().unwrap()).unwrap();
    match ty {
        "address" | "bytes32" => bytes(v),
        "bytes" => {
            let b = bytes(v);
            [&u32::try_from(b.len()).unwrap().to_be_bytes()[..], &b].concat()
        }
        "uint8" => vec![u8::try_from(v.as_u64().unwrap()).unwrap()],
        "uint64" => v.as_u64().unwrap().to_be_bytes().to_vec(),
        t if t.ends_with("[]") => {
            let items = v.as_array().unwrap();
            let mut out = u32::try_from(items.len()).unwrap().to_be_bytes().to_vec();
            for i in items {
                out.extend(ce_of(&t[..t.len() - 2], i));
            }
            out
        }
        t => panic!("no CE here for {t}"),
    }
}
