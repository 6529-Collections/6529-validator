//! `GET /v1/identities/{p}/keys` and `/v1/wallets/{W}/keys`: an identity's
//! session keys and their grants from this node's state; 404 for an
//! identity that doesn't exist and (`no_identity`) a wallet in none.

use chain_exec::typed::{Capability, GrantBudget, SessionKey};

use super::*;

fn with_key(s: &mut State, p: &B32, key_id: B32, grant_id: B32, status: u8, grant: Option<Capability>) {
    let sk = SessionKey {
        key_type: 2,
        public_key: vec![0x5a; 32],
        grant_id,
        status,
        added_height: 3,
        revoked_height: if status == SessionKey::REVOKED { 9 } else { 0 },
        lanes_used: 0b10,
    };
    typed::put(s, &keys::session_key(p, &key_id), &sk).unwrap();
    if let Some(c) = grant {
        typed::put(s, &keys::capability(&grant_id), &c).unwrap();
    }
}

fn grant(p: &B32, status: u8, expires_at: u64) -> Capability {
    Capability {
        version: 1,
        grantor: *p,
        grantee_kind: 1,
        grantee: [0x77; 32],
        ops: vec![0x0102, 0x0701],
        budgets: vec![GrantBudget { kind: 4, asset_id: [0x33; 32], limit: 10_000, spent: 2_500 }],
        expires_at,
        status,
        created_height: 3,
        ..Capability::default()
    }
}

#[test]
fn an_identitys_keys_and_grants_by_id_and_by_wallet() {
    let mut s = state();
    let p = pid(1);
    let head_ms = views_of(&s, None).head.at.time_ms;
    let (live, revoked) = (grant(&p, Capability::ACTIVE, head_ms + 1), grant(&p, Capability::REVOKED, head_ms + 1));
    with_key(&mut s, &p, [0x01; 32], [0x11; 32], SessionKey::ACTIVE, Some(live));
    with_key(&mut s, &p, [0x02; 32], [0x12; 32], SessionKey::REVOKED, Some(revoked));
    with_key(&mut s, &p, [0x03; 32], [0x13; 32], SessionKey::ACTIVE, None);
    // Another identity's key stays out of p's list.
    with_key(&mut s, &pid(2), [0x04; 32], [0x14; 32], SessionKey::ACTIVE, None);
    let hub = hub("keys-read");
    hub.set_views(views_of(&s, None));

    let j = ok(&hub, &format!("/v1/identities/{}/keys?at=head", h32(&p)));
    let d = &j["data"];
    assert_eq!(d["principalId"], h32(&p));
    let keys = d["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 3, "{d}");
    assert_eq!(keys[0]["keyId"], h32(&[0x01; 32]));
    assert_eq!((keys[0]["status"].as_str(), keys[0]["keyType"].as_u64()), (Some("active"), Some(2)));
    assert_eq!(keys[0]["grant"]["ops"], json!([0x0102, 0x0701]));
    assert_eq!(keys[0]["grant"]["budgets"][0]["left"], "7500");
    assert_eq!(keys[0]["grant"]["live"], true);
    assert_eq!(keys[0]["grant"]["grantSignerRecorded"], false);
    assert_eq!((keys[1]["status"].as_str(), keys[1]["revokedHeight"].as_u64()), (Some("revoked"), Some(9)));
    assert_eq!(keys[1]["grant"]["status"], "revoked");
    assert!(keys[2]["grant"].is_null(), "a grant record that is gone reads null");
    assert_eq!(d["more"], false);

    // By one of p's wallets: the same list.
    let w = ok(&hub, &format!("/v1/wallets/{}/keys?at=head", h(&wallet(2))));
    assert_eq!(w["data"], j["data"]);
    // A wallet in no identity, and an identity that doesn't exist: 404.
    let r = get(&hub, &format!("/v1/wallets/{}/keys", h(&wallet(9))));
    assert_eq!(r.status, 404);
    assert_eq!(r.json()["error"]["code"], "no_identity");
    assert_eq!(get(&hub, &format!("/v1/identities/{}/keys", h32(&[0xEE; 32]))).status, 404);
    assert_eq!(get(&hub, "/v1/identities/0x12/keys").status, 400);
}
