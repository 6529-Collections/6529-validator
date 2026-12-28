//! Drafts and submits for a private group's epoch key (keyType 4, P61
//! "Private groups"): the draft's keyId, nonce, lane, tip and maxWork from the
//! group as the head holds it, its fee payer as step 9 would choose it, the
//! refusals a key-epoch entry gets here, and the submit's step 8 against
//! the group's key. The rule sets are the rule set with private groups
//! (`chain_tx::private_groups::preview`).

use chain_exec::typed::{KeyEpoch, PrivateGroup};
use chain_tx::private_groups as pg;
use chain_tx::testing::SessionKey as EpochKey;

use super::*;

const G: B32 = [0x47; 32];

fn epoch_key() -> EpochKey {
    EpochKey::from_seed(b"api mode a group's epoch key")
}

/// `views_of(s)` over the rule set with private groups.
fn groups_views(s: &State) -> Views {
    let sched =
        Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|_| pg::preview(NID));
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

/// The module's state with group G at epoch 2, its key `epoch_key()`, its
/// payer p1 and payerWallet p1's second wallet, p1's balance `held`.
fn groups_hub(name: &str, held: u128) -> Arc<Hub> {
    let mut s = state();
    let group = PrivateGroup {
        epoch: 2,
        top_epoch: 2,
        commit_key: epoch_key().public_key(),
        payer: pid(1),
        payer_wallet: wallet(2),
        status: pg::ACTIVE,
        day_cap: u128::MAX,
        pay_until_ms: u64::MAX,
        ..PrivateGroup::default()
    };
    typed::put(&mut s, &keys::private_group(&G), &group).unwrap();
    typed::put(&mut s, &keys::key_epoch(&G, 2), &KeyEpoch::default()).unwrap();
    if held > 0 {
        let cur = pg::preview(NID).currency_asset;
        chain_exec::money::credit(&mut s, keys::HolderKind::Principal, &pid(1), &cur, held).unwrap();
    }
    let hub = hub(name);
    hub.set_views(groups_views(&s));
    hub
}

fn proposal(extra: J) -> J {
    let mut req = json!({
        "opType": "KEY_EPOCH_PROPOSAL",
        "keyType": 4,
        "principal": h32(&G),
        "body": { "g": h32(&G), "n": 2, "index": 0, "entryHash": h32(&[3; 32]) },
    });
    for (k, v) in extra.as_object().unwrap() {
        req[k] = v.clone();
    }
    req
}

/// Both transactions the group's epoch key signs have the same fee and
/// signing requirements at draft and review, including when the fee
/// falls back to the group's payer wallet. A read supplies no signature.
#[test]
fn a_group_can_review_both_unsigned_epoch_transactions() {
    let commit = proposal(json!({
        "opType": "KEY_EPOCH_COMMIT",
        "body": {
            "g": h32(&G), "n": 2, "refSlot": "1", "entryHash": h32(&[3; 32]),
            "epochCommitment": h32(&[4; 32]), "nextKey": h32(&epoch_key().public_key()),
            "nextInbox": h32(&[5; 32]), "nextRelay": h32(&[6; 32]),
        },
    }));
    for held in [0, u128::MAX / 4] {
        let hub = groups_hub("group-review", held);
        for op in [&proposal(json!({})), &commit] {
            let draft = post(&hub, "/v1/draft", op);
            assert_eq!(draft.status, 200, "{}", String::from_utf8_lossy(&draft.body));
            let d = &draft.json()["data"];
            let request = json!({ "unsigned": d["unsigned"], "signatures": [] });
            let reply = post(&hub, "/v1/describe", &request);
            assert_eq!(reply.status, 200);
            let r = &reply.json()["data"];
            assert_eq!(r["txId"], d["txId"]);
            assert_eq!(r["typedData"], d["typedData"]);
            assert_eq!(r["header"]["keyType"], pg::KEY_TYPE_EPOCH);
            assert_eq!(r["complete"], false);
            assert_eq!(r["ready"], false);
            assert_eq!(r["submit"], json!([]));
            assert_eq!(r["admission"], J::Null);
            assert_eq!(r["room"], 0);
            assert_eq!(r["roomPasskey"], 0);
            assert_eq!(r["fee"]["sizeBytes"], d["fee"]["sizeBytes"]);
            assert_eq!(r["fee"]["payer"], d["feePayer"]);
            assert_eq!(r["nonce"]["next"], d["envelope"]["header"]["nonce"]);
            assert_eq!(r["nonce"]["state"], "ready");
            assert_eq!(r["workOk"], true);
            assert_eq!(r["fee"]["payer"]["kind"], if held == 0 { "wallet" } else { "identity" });
        }
    }
}

/// A submit of `unsigned` with one keyType-4 signature.
fn submitted(unsigned: &J, sig: [u8; 64]) -> J {
    json!({ "unsigned": unsigned, "signatures": [{ "role": 0, "keyType": 4, "sig": h(&sig) }] })
}

/// A group's epoch key's draft: principal the handle, keyId the group's
/// key's, nonce the epoch, lane 0, no tip, fee mode 3 and maxWork the
/// key-epoch bound B (115,240 for a proposal at 50 RU a byte), one 64-byte
/// signature of key type 4. Its submit verifies against the group's
/// `commitKey` and is relayed; another key's signature is refused here.
#[test]
fn a_groups_epoch_key_drafts_and_submits() {
    let hub = groups_hub("groups-draft", u128::MAX / 4);
    let r = post(&hub, "/v1/draft", &proposal(json!({})));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let hd = &d["envelope"]["header"];
    assert_eq!(hd["keyType"], 4);
    assert_eq!(hd["principal"], h32(&G));
    assert_eq!(hd["keyId"], h32(&pg::epoch_key_id(&epoch_key().public_key())));
    assert_eq!((hd["nonce"].clone(), hd["nonceLane"].clone()), (json!("2"), json!(0)));
    assert_eq!(hd["feeMode"], 3);
    assert_eq!(d["fee"]["maxWork"], "115240");
    let sigs = d["signatures"].as_array().unwrap();
    assert_eq!((sigs.len(), sigs[0]["keyType"].clone()), (1, json!(4)));
    // The payer's leftover holds the reservation: the payer pays.
    assert_eq!(d["feePayer"], json!({ "kind": "identity", "account": h32(&pid(1)) }));
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    hub.set_driver(driver(tx_id));
    let signed = |sig: [u8; 64]| submitted(&d["unsigned"], sig);
    let r = post(&hub, "/v1/submit", &signed(epoch_key().sign(&tx_id)));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["data"]["accepted"], json!(true));
    let other = EpochKey::from_seed(b"api mode not the group's key");
    assert_eq!(post(&hub, "/v1/submit", &signed(other.sign(&tx_id))).status, 422);
}

/// What a key-epoch draft refuses before anything is signed: a lane but 0,
/// a tip, co-signers, a maxWork outside B to its ceiling, and a handle no
/// group has. With no leftover, the group's payerWallet pays.
#[test]
fn a_groups_epoch_key_draft_refuses_what_step_5_would() {
    let hub = groups_hub("groups-draft-refusals", 0);
    let r = post(&hub, "/v1/draft", &proposal(json!({})));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["data"]["feePayer"], json!({ "kind": "wallet", "account": h(&wallet(2)) }));
    for (extra, why) in [
        (json!({ "nonceLane": 1 }), "a lane"),
        (json!({ "tipPerRu": "1" }), "a tip"),
        (json!({ "cosigners": [h(&wallet(3))] }), "a co-signer"),
        (json!({ "maxWork": "115239" }), "below B"),
        (json!({ "maxWork": "126765" }), "above the ceiling"),
        (json!({ "principal": h32(&[0x48; 32]) }), "no group"),
    ] {
        assert_eq!(post(&hub, "/v1/draft", &proposal(extra)).status, 400, "{why}");
    }
    assert_eq!(post(&hub, "/v1/draft", &proposal(json!({ "maxWork": "126764" }))).status, 200, "the ceiling");
}
