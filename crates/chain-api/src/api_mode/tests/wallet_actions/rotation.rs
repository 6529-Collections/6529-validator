//! Local price projections only. The relay signs its outer request, but
//! this test has no endorsing committee and the Hub must refuse both routes.
use super::*;
use chain_tx::{
    hash::{keccak256, Abi},
    testing::SessionKey,
};

const RELAY: B32 = [45; 32];
const MAX_FEE: u128 = 20_000_000_000_000_000_000;

fn fixture(r: &Rules) -> (Views, Wallet) {
    let relay = Wallet::from_seed(b"local key rotation relay");
    let mut v = view(r, true);
    identity(&mut v.head.state, &RELAY, &[relay.address()], "");
    (v, relay)
}

// Independently encode a first appointment. The source binds every
// statement byte, including the absolute expiry and the size ceiling.
fn request(v: &Views, relay: &Wallet, r: &Rules, max_bytes: u32) -> J {
    let group = SessionKey::from_seed(b"local proposed group");
    let starts = v.schedule.slot_start_ms(v.head.at.slot + 1).unwrap();
    let ends = starts + 120_000;
    let term = 0u32;
    let day = 2u32;
    let mut bytes = vec![3u8];
    macro_rules! append {
        ($($x:expr),+ $(,)?) => { $(bytes.extend($x);)+ };
    }
    append!(r.network_id, r.version.to_be_bytes(), OWNER, 0u64.to_be_bytes(), T0.to_be_bytes());
    append!(7u64.to_be_bytes(), [1; 32], [2; 32]); // anchor and policy
    append!(0u64.to_be_bytes(), 0u64.to_be_bytes(), 2u64.to_be_bytes(), day.to_be_bytes());
    append!([3; 32], [4; 32], [5; 32], [6; 32], 32u16.to_be_bytes(), 22u16.to_be_bytes(), [0; 4]);
    append!([7; 32], [8; 32], [9; 32], [10; 32]); // two finalized list references
    append!(group.public_key(), [11; 32], 23u16.to_be_bytes(), [12; 32]);
    append!(group.key_id(), [13; 32], v.head.at.time_ms.to_be_bytes());
    append!([0; 184], term.to_be_bytes(), 1u32.to_be_bytes()); // no previous appointment
    append!(r.currency_asset, MAX_FEE.to_be_bytes(), r.max_tx_work.to_be_bytes(), ends.to_be_bytes());
    append!([0; 16], max_bytes.to_be_bytes(), starts.to_be_bytes(), ends.to_be_bytes());
    assert_eq!(bytes.len(), 911);
    let source = Abi::tagged("6529.ChampionFlexTermEvidence.v1")
        .bytes32(&r.network_id)
        .uint(0x1112)
        .uint(3)
        .bytes32(&keccak256(&bytes))
        .hash();
    append!([255; 4], [1; 96]); // shaped evidence, no committee approval
    json!({
        "opType": "KEY_COMMITTEE_RESHARE", "opVersion":3, "principal":h32(&RELAY), "signer":h(&relay.address()),
        "body": { "championId": h32(&OWNER), "term":term, "revision":1, "rosterDay":day,
            "keyId":h32(&group.key_id()), "commitmentsRoot":h32(&[12; 32]), "source":h32(&source), "approval":h(&bytes) }
    })
}

fn describe(v: &Views, packet: &J) -> Result<J, ApiError> {
    crate::api_mode::policy::describe(v, packet.as_object().unwrap(), None)
}

fn check_display(review: &J, proof: &J, description: bool) {
    use crate::api_mode::wallet_committee::matches_rotation;
    assert!(matches_rotation(review, proof, description));
    for field in ["candidate", "champion", "source"] {
        let mut wrong = proof.clone();
        wrong[field] = json!(h32(&RELAY));
        assert!(!matches_rotation(review, &wrong, description), "{field}");
        wrong[field] = J::Null;
        assert!(!matches_rotation(review, &wrong, description), "{field}");
    }
    let mut wrong = review.clone();
    let payer = if description { &mut wrong["fee"]["payer"] } else { &mut wrong["feePayer"] };
    payer["account"] = json!(h32(&RELAY));
    assert!(!matches_rotation(&wrong, proof, description));
}

#[test]
fn rotation_charges_the_champion_and_preserves_the_relay() {
    for version in [20, 21, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let r = joint_fixture(version);
        let (v, relay) = fixture(&r);
        let input = request(&v, &relay, &r, 4096);
        let draft = build(&v, &input).unwrap();
        let tx = review(&v, &draft);
        let payer = json!({"kind":"identity", "account":h32(&OWNER)});
        assert_eq!(draft["feePayer"], payer);
        assert_eq!(tx.header.principal, RELAY);
        assert_eq!(tx.header.key_id, relay.key_id());
        assert_eq!(tx.header.max_work, r.max_tx_work);
        assert_eq!(tx.header.max_fee, MAX_FEE);
        assert_eq!(tx.header.tip_per_ru, 0);
        assert_eq!(tx.header.not_before, v.schedule.slot_start_ms(v.head.at.slot + 1).unwrap());
        assert_eq!(tx.header.expires_at, tx.header.not_before + 120_000);
        let mut explicit = input.clone();
        explicit["maxWork"] = json!(r.max_tx_work);
        explicit["maxFee"] = json!(MAX_FEE.to_string());
        explicit["expiresAt"] = json!(tx.header.expires_at);
        assert_eq!(build(&v, &explicit).unwrap()["txId"], draft["txId"]);

        // Only exercise the display comparison. This object never goes
        // to the Hub and cannot authorize anything.
        let proof = json!({
            "parent": h32(&v.head.at.root), "slot": (v.head.at.slot + 1).to_string(),
            "candidate": h32(&tx.tx_id().unwrap()), "champion": h32(&OWNER), "source": input["body"]["source"],
            "roles": [{
                "role":1, "table":h32(&[5;32]), "authority":h32(&[6;32]), "digest":h32(&[14;32]),
                "seats":32,"holders":32,"mask":"0xffffffff","weight":32,"signers":32,"term":0,"attempt":0,"day":2,
            }]
        });
        check_display(&draft, &proof, false);
        let hub = Hub::local();
        hub.set_views(v);
        let v = hub.views().unwrap();
        assert_eq!(post(&hub, "/v1/draft", &input).status, 503);
        let signature = relay.sign(&tx.tx_id().unwrap());
        for (complete, signatures) in [(false, json!([])), (true, json!([{"sig":h(&signature)}]))] {
            let packet = json!({"unsigned": draft["unsigned"], "signatures": signatures});
            let info = describe(&v, &packet).unwrap();
            check_display(&info, &proof, true);
            assert_eq!(info["complete"], complete);
            assert_eq!(info["fee"]["payer"], payer);
            assert_eq!(info["fee"]["sizeBytes"], draft["fee"]["sizeBytes"]);
            assert_eq!(info["header"], draft["envelope"]["header"]);
            assert_eq!(info["typedData"]["message"]["body"]["source"], input["body"]["source"]);
            assert_eq!(post(&hub, "/v1/describe", &packet).status, 503);
        }
    }
}

#[test]
fn rotation_drafts_and_external_headers_must_fit_the_same_statement() {
    let r = joint_fixture(20);
    let (v, relay) = fixture(&r);
    let input = request(&v, &relay, &r, 4096);
    let d = build(&v, &input).unwrap();
    let tx = review(&v, &d);
    let size = u32::try_from(d["fee"]["sizeBytes"].as_u64().unwrap()).unwrap();
    let tight = build(&v, &request(&v, &relay, &r, size)).unwrap();
    review(&v, &tight);
    assert!(build(&v, &request(&v, &relay, &r, size - 1)).is_err());
    for (key, value) in [
        ("maxWork", r.max_tx_work as u128 - 1),
        ("maxFee", MAX_FEE - 1),
        ("tipPerRu", 1),
        ("expiresAt", tx.header.expires_at as u128 - 1),
        ("validForMs", 1),
    ] {
        let mut bad = input.clone();
        bad[key] = json!(value.to_string());
        assert!(build(&v, &bad).is_err(), "{key}");
    }
    for field in ["championId", "commitmentsRoot", "source", "keyId"] {
        let mut bad = input.clone();
        bad["body"][field] = json!(h32(&RELAY));
        assert!(build(&v, &bad).is_err(), "{field}");
    }
    for field in 0..4 {
        let mut changed = tx.clone();
        match field {
            0 => changed.header.max_fee -= 1,
            1 => changed.header.max_work -= 1,
            2 => changed.header.expires_at -= 1,
            _ => changed.header.tip_per_ru = 1,
        }
        let packet = json!({"unsigned":h(&changed.unsigned_bytes().unwrap()), "signatures":[]});
        assert!(describe(&v, &packet).is_err(), "{field}");
    }
    let other = joint_fixture(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION);
    assert!(build(&v, &request(&v, &relay, &other, 4096)).is_err());
    let mut wrong = r.clone();
    wrong.currency_asset = other.currency_asset;
    assert!(build(&v, &request(&v, &relay, &wrong, 4096)).is_err());
}
