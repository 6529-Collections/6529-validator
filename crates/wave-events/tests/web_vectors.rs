//! Byte compatibility with the 6529.io web client and backend: the DN1
//! shared contract vectors and the app-grant vectors, copied verbatim from
//! the frontend tests (see tests/vectors/PROVENANCE.md). The backend pins
//! the same values. One change: the DN1 grant message names the app's own
//! host, as a wallet signs it there, and its two ids are that message's
//! EIP-191 hashes as ethers 6.16.0 and viem 2.52.2 compute them.

use ed25519_dalek::{Signer, SigningKey};
use wave_events::cjson::{self, Mode};
use wave_events::event::{Fields, body_commitment, body_matches, verify_signature};
use wave_events::grant::{
    AppGrant, Terms, device_grant_urn, is_app_domain, legacy_signin_statement, parse_signin_grant, signin_statement,
};
use wave_events::{B32, eth, hex};

// __tests__/lib/device-signing/device-signing-test-utils.ts (VECTORS)
const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const DEVICE_KEY: &str = "0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const AUTH_REF: &str = "0xe0b23044ded5e97599cd0d3f4ae0234df6aa13c90c633a9f12d9f597ea7f20bc";
const WAVE: &str = "4a1e0e2c-7a7d-4b38-9c0b-2f1d6d1c9a10";
const AUTHOR: &str = "0x1111111111111111111111111111111111111111";
const PARENT: &str = "b0c5d6e7-1111-4222-8333-944455556666";
const BODY_JSON: &str = r#"{"wave_id":"4a1e0e2c-7a7d-4b38-9c0b-2f1d6d1c9a10","title":null,"parts":[{"content":"gm é😀 \"q\"","media":[],"quoted_drop":null}],"referenced_nfts":[],"mentioned_users":[],"metadata":[],"reply_to":{"drop_id":"b0c5d6e7-1111-4222-8333-944455556666","drop_part_id":1},"signature":null,"is_safe_signature":false,"signer_address":"0x1111111111111111111111111111111111111111","drop_type":"CHAT","hide_link_preview":false}"#;
const CANONICAL_BODY: &str = r#"{"drop_type":"CHAT","hide_link_preview":false,"is_safe_signature":false,"mentioned_users":[],"metadata":[],"parts":[{"content":"gm é😀 \"q\"","media":[],"quoted_drop":null}],"referenced_nfts":[],"reply_to":{"drop_id":"b0c5d6e7-1111-4222-8333-944455556666","drop_part_id":1},"signature":null,"signer_address":"0x1111111111111111111111111111111111111111","title":null,"wave_id":"4a1e0e2c-7a7d-4b38-9c0b-2f1d6d1c9a10"}"#;
const BODY_HASH: &str = "0x21f35f2f1bfccadb13cb9ad660c3f7c38d971327557f4bf921b37511d808fcf5";
const EVENT_ID: &str = "0x85085439fde88ab7c9c2979f922c1eb9d3b7f528819e6e7c3befad77f935b02a";
const SIGNATURE: &str = "0xf8c7552edc9013ef82b331037b34dd7ae20fa4a6aab9feea1d906c6ee1b906db03e20254917fce0832ce5768e3a676fad76cb9d47d12b5e74536aa11e9e9cf04";
const TOMBSTONE_EVENT_ID: &str = "0x13ad6341cb212fcaee1b119a7fd2b65eba48e74310b1725dabc4697ec99355be";
const GRANT_STATEMENT: &str = "Sign in to 6529 and turn on signed messages on this device until 16 Apr 2027. This device will sign your posts, edits, deletes and reactions so anyone can verify they came from your wallet. It can't move funds, change your handle, add devices or act as an admin. No transaction, no gas, no token approvals. (Device key d75a9801...f707511a)";
const LEGACY_GRANT_STATEMENT: &str = "Sign in to 6529 and let this device post as you until 2027-04-16 12:00 UTC (device key d75a9801...f707511a). It may post, edit, delete and react. It cannot move funds, change your handle, add devices or act as an admin. This request does not create a blockchain transaction, cost gas, or approve tokens.";
const GRANT_RESOURCE: &str = "urn:6529:device-grant:v1:ed25519:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:post.edit.delete.react:1807876800";
const GRANT_EXPIRES: i64 = 1_807_876_800;
// ethers' and viem's hashMessage of grant_message() with each statement.
const GRANT_ID: &str = "0xca1380f7749791a392b2ec1b3f0d61c87185ebb8a8ec8015776ab22f0d83966c";
const LEGACY_GRANT_ID: &str = "0xbc8919da329042a76d44c36f892a613d6cd18cd776e0ed7ba9fe17b59bd3163b";

fn b32(s: &str) -> B32 {
    hex::decode_fixed::<32>(s).unwrap()
}

fn vector_event() -> Fields {
    Fields {
        kind: 1,
        kind_version: 1,
        wave: WAVE.into(),
        author: eth::parse_address(AUTHOR).unwrap(),
        key_type: 2,
        device_key: b32(DEVICE_KEY),
        auth_ref: b32(AUTH_REF),
        seq: 1_760_000_000_000,
        anchor: 0,
        claimed_time: 1_760_000_000_123,
        refs: vec![PARENT.into()],
        body_hash: b32(BODY_HASH),
        body_size: 418,
    }
}

fn grant_message(statement: &str) -> String {
    [
        "https://6529.io wants you to sign in with your Ethereum account:",
        AUTHOR,
        "",
        statement,
        "",
        "URI: https://6529.io",
        "Version: 1",
        "Chain ID: 1",
        "Nonce: a1b2c3d4e5f60718293a4b5c6d7e8f90",
        "Issued At: 2026-10-12T12:00:00.000Z",
        "Expiration Time: 2026-10-12T12:05:00.000Z",
        "Resources:",
        &format!("- {GRANT_RESOURCE}"),
    ]
    .join("\n")
}

#[test]
fn dn1_salt_and_auth_ref() {
    assert_eq!(hex::encode_0x(&eth::eip191_hash(b"example grant message")), AUTH_REF);
}

#[test]
fn dn1_body() {
    assert_eq!(cjson::canonicalize_text(BODY_JSON, Mode::Js).unwrap(), CANONICAL_BODY);
    let (hash, size) = body_commitment(Some(CANONICAL_BODY));
    assert_eq!(hex::encode_0x(&hash), BODY_HASH);
    assert_eq!(size, 418);
    assert!(body_matches(Some(CANONICAL_BODY), &hash, size));
    assert!(!body_matches(Some(BODY_JSON), &hash, size), "a non-canonical body never matches");
    assert_eq!(body_commitment(None), ([0u8; 32], 0));
}

#[test]
fn dn1_event_ids() {
    assert_eq!(hex::encode_0x(&vector_event().event_id()), EVENT_ID);
    let tombstone = Fields { kind: 3, seq: 1_760_000_000_001, body_hash: [0u8; 32], body_size: 0, ..vector_event() };
    assert_eq!(hex::encode_0x(&tombstone.event_id()), TOMBSTONE_EVENT_ID);
}

#[test]
fn dn1_backend_react_and_post_ids() {
    // Computed by the backend with ethers 6 (dn1-vectors.test.ts).
    let on = cjson::canonicalize_text(r#"{"on":true,"reaction":":+1:"}"#, Mode::Js).unwrap();
    let (on_hash, on_size) = body_commitment(Some(&on));
    assert_eq!(hex::encode_0x(&on_hash), "0xb4f2d00ed11f032283f010298cf872d11eb9d8060ce0b951a4b22fdfd8a45606");
    assert_eq!(on_size, 29);
    let react = Fields { kind: 4, seq: 1_760_000_000_002, body_hash: on_hash, body_size: on_size, ..vector_event() };
    assert_eq!(hex::encode_0x(&react.event_id()), "0xb66822b7d5148d6c5e2dd3b8adaebbd0594c9b20663ab6d09f12b617e6c3f76f");
    let post = Fields { refs: vec![], seq: 1_760_000_000_004, ..vector_event() };
    assert_eq!(hex::encode_0x(&post.event_id()), "0x52ce316e1fe8f4280d424445944f276d51524288f758cfe5d2170d2a954c77e6");
}

#[test]
fn dn1_signature() {
    let key = SigningKey::from_bytes(&b32(&format!("0x{SEED}")));
    assert_eq!(hex::encode_0x(key.verifying_key().as_bytes()), DEVICE_KEY);
    let id = b32(EVENT_ID);
    let sig = key.sign(&id);
    assert_eq!(hex::encode_0x(&sig.to_bytes()), SIGNATURE);
    assert!(verify_signature(&b32(DEVICE_KEY), &id, &sig.to_bytes()));
    assert!(!verify_signature(&b32(DEVICE_KEY), &b32(TOMBSTONE_EVENT_ID), &sig.to_bytes()));
}

#[test]
fn dn1_grant_statements_and_ids() {
    let terms = Terms {
        device_key: b32(DEVICE_KEY),
        scopes: ["post", "edit", "delete", "react"].map(String::from).to_vec(),
        expires_at_seconds: GRANT_EXPIRES,
    };
    assert_eq!(signin_statement(&terms), GRANT_STATEMENT);
    assert_eq!(legacy_signin_statement(&terms), LEGACY_GRANT_STATEMENT);
    assert_eq!(device_grant_urn(&terms), GRANT_RESOURCE);
    for (statement, id) in [(GRANT_STATEMENT, GRANT_ID), (LEGACY_GRANT_STATEMENT, LEGACY_GRANT_ID)] {
        let message = grant_message(statement);
        assert_eq!(hex::encode_0x(&eth::eip191_hash(message.as_bytes())), id);
        let parsed = parse_signin_grant(&message).expect("parses");
        assert_eq!(parsed.terms, terms);
        assert_eq!(parsed.domain, "6529.io");
        assert!(is_app_domain(&parsed.domain), "the app's own host counts without configuration");
    }
}

// __tests__/lib/device-signing/app-grant.test.ts; Hardhat's first test
// account, never a real wallet.
const APP_PRIVATE_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const APP_WALLET: &str = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
const APP_MLS_KEY: &str = "0x3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
const APP_SIGNING_STATEMENT: &str = "Turn on signed messages on this device until 16 Apr 2027. This device will sign your posts, edits, deletes and reactions so anyone can verify they came from your wallet. It can't move funds, change your handle, add devices or act as an admin. No transaction, no gas, no token approvals. (Device key d75a9801...f707511a)";
const APP_SIGNING_GRANT_ID: &str = "0x82c7577579d677929ef813cff39ffae1bacd6f1ec1e858687105cfae289d0b58";
const APP_SIGNING_SIGNATURE: &str = "0x69929366712f0057f41a94a75751ff2d5bc8185378c8f9c7dd89b3ea49d96f7553adf2b2a37572f097bc10227832da7ad9ae96d90ad21680167fa5b067bf31141c";
const APP_COMBINED_GRANT_ID: &str = "0xd0bbd126db3e79a4a79f55d3a75463242282268e231d4fc1b221a01ca2296bbd";
const APP_COMBINED_SIGNATURE: &str = "0x9b3615eb0e12c83a031239c055da1b29e1786f13c115044d2dae7e9c4f386f504da1b6ad0f8c4fad0aeb878fe290045b7c85cb02adc469404c31713c00b383d61b";

fn app_grant(mls: bool) -> AppGrant {
    AppGrant {
        version: 1,
        wallet: eth::parse_address(APP_WALLET).unwrap(),
        device_key: b32(DEVICE_KEY),
        scopes: ["post", "edit", "delete", "react"].map(String::from).to_vec(),
        mls: mls.then(|| (b32(APP_MLS_KEY), vec![0x004f])),
        issued_at_seconds: 1_792_324_800,
        expires_at_seconds: 1_807_876_800,
        origin: "6529 Desktop".into(),
    }
}

fn sign_prehash(digest: &B32) -> String {
    let key = k256::ecdsa::SigningKey::from_slice(&b32(APP_PRIVATE_KEY)).unwrap();
    let (sig, recid) = key.sign_prehash_recoverable(digest).unwrap();
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(27 + recid.to_byte());
    hex::encode_0x(&bytes)
}

#[test]
fn app_grant_vectors() {
    let signing = app_grant(false);
    assert!(signing.is_valid());
    assert_eq!(signing.statement(), APP_SIGNING_STATEMENT);
    assert_eq!(hex::encode_0x(&signing.digest()), APP_SIGNING_GRANT_ID);
    assert_eq!(sign_prehash(&signing.digest()), APP_SIGNING_SIGNATURE);
    let stored = format!(
        "{{\"statement\":\"{APP_SIGNING_STATEMENT}\",\"wallet\":\"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\",\"deviceKey\":\"{DEVICE_KEY}\",\"scopes\":\"post,edit,delete,react\",\"mlsDeviceKey\":\"0x{}\",\"ciphersuite\":0,\"issuedAt\":1792324800,\"expiresAt\":1807876800,\"origin\":\"6529 Desktop\"}}",
        "0".repeat(64)
    );
    assert_eq!(signing.message_text(), stored);
    assert_eq!(AppGrant::parse_message(&stored), Some(signing));

    let combined = app_grant(true);
    assert_eq!(hex::encode_0x(&combined.digest()), APP_COMBINED_GRANT_ID);
    let sig = sign_prehash(&combined.digest());
    assert_eq!(sig, APP_COMBINED_SIGNATURE);
    let recovered = eth::recover_prehash(&combined.digest(), &hex::decode(&sig).unwrap()).unwrap();
    assert_eq!(eth::lower(&recovered), APP_WALLET);
}

// D172 grant version 2, computed by lane E2EE-SUITE with ethers v6 straight
// from the type definitions (the backend tests pin the same values). The
// Hardhat key and terms are the version-1 vectors' own.
const APP_V2_SIGNING_GRANT_ID: &str = "0x9c049140e722cb25940749c8b9ba5167b4fa79c56d97aad08a3fa8bf9d98d29f";
const APP_V2_SIGNING_SIGNATURE: &str = "0xd63015f9778f55b14b90f9aefc091394a5e2a5c2e934d1f3d14ab0a029ea86390f299641867af17663b26ce4d367e2265ce78f1e226dd1edfce984fd6d34b2eb1c";
const APP_V2_COMBINED_GRANT_ID: &str = "0x512beaf4b8e41c4e3ed31526432e8c8ec44215f2157244750c8395b1bb06acb3";
const APP_V2_COMBINED_SIGNATURE: &str = "0xd48f0e4508c1c479fd8c746c7f1db8324a11daf65069ca1e71b849f6951770837abb735d30bffe543153fff9591be95ab2a8731e3b580be8dd113a5d51211e811c";

fn app_grant_v2(mls: bool) -> AppGrant {
    AppGrant { version: 2, mls: mls.then(|| (b32(APP_MLS_KEY), vec![0x004e])), ..app_grant(false) }
}

#[test]
fn app_grant_v2_vectors() {
    let signing = app_grant_v2(false);
    assert!(signing.is_valid());
    assert_eq!(signing.statement(), APP_SIGNING_STATEMENT, "the statement is unchanged");
    assert_eq!(hex::encode_0x(&signing.digest()), APP_V2_SIGNING_GRANT_ID);
    assert_eq!(sign_prehash(&signing.digest()), APP_V2_SIGNING_SIGNATURE);
    let stored = format!(
        "{{\"statement\":\"{APP_SIGNING_STATEMENT}\",\"wallet\":\"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\",\"deviceKey\":\"{DEVICE_KEY}\",\"scopes\":\"post,edit,delete,react\",\"mlsDeviceKey\":\"0x{}\",\"ciphersuites\":[],\"issuedAt\":1792324800,\"expiresAt\":1807876800,\"origin\":\"6529 Desktop\"}}",
        "0".repeat(64)
    );
    assert_eq!(signing.message_text(), stored);
    assert_eq!(AppGrant::parse_message(&stored), Some(signing));

    let combined = app_grant_v2(true);
    assert!(combined.is_valid());
    assert!(
        combined.statement().ends_with("(Device key d75a9801...f707511a, encrypted messages key 3d4017c3...2af4660c)")
    );
    assert_eq!(combined.statement(), app_grant(true).statement());
    assert_eq!(hex::encode_0x(&combined.digest()), APP_V2_COMBINED_GRANT_ID);
    let sig = sign_prehash(&combined.digest());
    assert_eq!(sig, APP_V2_COMBINED_SIGNATURE);
    assert!(
        combined
            .message_text()
            .contains(&format!("\"mlsDeviceKey\":\"{APP_MLS_KEY}\",\"ciphersuites\":[78],\"issuedAt\""))
    );
    assert_eq!(AppGrant::parse_message(&combined.message_text()), Some(combined));
}

/// The SIWE combined sign-in resource of a version-2 grant.
#[test]
fn signin_resource_v2_vector() {
    let urn =
        "urn:6529:mls-device-grant:v2:78:3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c:1807876800";
    let m = wave_events::grant::MlsTerms {
        device_key: b32(APP_MLS_KEY),
        version: 2,
        ciphersuites: vec![0x004e],
        expires_at_seconds: 1_807_876_800,
    };
    assert_eq!(wave_events::grant::mls_grant_urn(&m), urn);
}

/// A real-shaped event, as a relay receives it in a CRP `PUB`: the DN1
/// body in its wave, signed by the vectors' device key under the app grant
/// that the vectors' wallet signed (every grant value fixed above). It
/// verifies exactly as in 6529 Core: every check passes, the wallet's
/// signature is the wallet's own, and the drop verdict is the web's.
#[test]
fn a_real_shaped_event_verifies_as_in_core() {
    use wave_events::verify::{
        DropSignedEvents, GrantCheck, GrantProof, Limits, Reject, SignedEvent, Verdict, check_event, verify_drop,
    };
    let grant = app_grant(false);
    assert_eq!(hex::encode_0x(&grant.digest()), APP_SIGNING_GRANT_ID);
    let (body_hash, body_size) = body_commitment(Some(CANONICAL_BODY));
    let fields = Fields {
        kind: 1,
        kind_version: 1,
        wave: WAVE.into(),
        author: eth::parse_address(APP_WALLET).unwrap(),
        key_type: 2,
        device_key: b32(DEVICE_KEY),
        auth_ref: b32(APP_SIGNING_GRANT_ID),
        seq: 1_792_324_900_000,
        anchor: 0,
        claimed_time: 1_792_324_900_123,
        refs: vec![],
        body_hash,
        body_size,
    };
    let id = fields.event_id();
    let device = SigningKey::from_bytes(&b32(&format!("0x{SEED}")));
    let event = SignedEvent {
        id: hex::encode_0x(&id),
        kind: 1,
        kind_version: 1,
        wave: WAVE.into(),
        author: APP_WALLET.into(),
        key_type: 2,
        device_key: DEVICE_KEY.into(),
        auth_ref: APP_SIGNING_GRANT_ID.into(),
        seq: fields.seq,
        anchor: 0,
        claimed_time: fields.claimed_time,
        refs: vec![],
        body: Some(CANONICAL_BODY.into()),
        body_hash: hex::encode_0x(&body_hash),
        body_size,
        signature: hex::encode_0x(&device.sign(&id).to_bytes()),
    };
    let proof = GrantProof {
        id: APP_SIGNING_GRANT_ID.into(),
        message: grant.message_text(),
        wallet_signature: APP_SIGNING_SIGNATURE.into(),
        chain_id: 1,
        wallet: APP_WALLET.into(),
        device_key: DEVICE_KEY.into(),
        scopes: grant.scopes.clone(),
        domain: "6529 Desktop".into(),
        expires_at: grant.expires_at_seconds * 1000,
        revoked_at: None,
    };
    // As a relay receives it: JSON in a frame, read back.
    let event: SignedEvent = serde_json::from_str(&serde_json::to_string(&event).unwrap()).unwrap();
    let proof: GrantProof = serde_json::from_str(&serde_json::to_string(&proof).unwrap()).unwrap();
    let checked = check_event(&event, std::slice::from_ref(&proof), &Limits::default()).expect("verifies");
    assert_eq!(checked.id, id);
    assert_eq!(checked.grant, GrantCheck::Verified);
    assert_eq!(checked.grant_expires_at, 1_807_876_800_000);
    assert_eq!(checked.body.as_deref(), Some(CANONICAL_BODY));
    let drop = DropSignedEvents {
        drop_id: "d1".into(),
        current_event_id: Some(event.id.clone()),
        events: vec![event.clone()],
        grants: vec![proof.clone()],
    };
    assert!(matches!(verify_drop(&drop, None), Verdict::Signed { current_content_signed: true, .. }));
    // One flipped bit anywhere is refused with its reason.
    let mut moved = event.clone();
    moved.claimed_time += 1;
    assert_eq!(check_event(&moved, std::slice::from_ref(&proof), &Limits::default()), Err(Reject::EventId));
    let mut wallet = proof.clone();
    wallet.wallet_signature = APP_COMBINED_SIGNATURE.into();
    assert_eq!(
        check_event(&event, std::slice::from_ref(&wallet), &Limits::default()).map(|c| c.grant),
        Ok(GrantCheck::Unverifiable),
        "another digest's signature: only a contract wallet could explain it"
    );
}
