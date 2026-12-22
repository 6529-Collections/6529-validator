//! Rule version 2's AUTH kinds 2 and 3, their bytes (CHAIN-SPEC 8.1 at
//! the reference, vector `grantJoin`): chain-tx's side of item 9.
//! - The vector's items, two kind 2 grants and a kind 3 rejoin, decode
//!   under rule version 2 on $fake6529 and encode back to their bytes. A
//!   kind 2 is the authorization of zero principal and machine group with
//!   no limited key, and back. A kind 3 rejoins the account the vector
//!   names, for its block's day.
//! - Sizes: a kind 2 is 139 bytes and 146 a key, as encoded at 1, 2 and
//!   16 keys; a kind 3 is 166. 65 keys are refused, as a kind 1's are, at
//!   its own field 5.
//! - The gate: under rule version 1, and after the switch at rule version
//!   3 on $6529, kinds 2 and 3 fail 0x2C10 AUTH_KIND and kind 1 reads as
//!   before.
//! - A body that does not hold its struct exactly fails with the CE code
//!   at its own fields.
//! - `rejoin_digest`'s tag is the vectors' 6529.ChainRejoin.v1, and the
//!   digest binds the network, the account and the day.
//!
//! The checks of kinds 2 and 3, and AuthSource's reads and writes, are
//! chain-exec's (item 9's execution side).

use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{
    decode_auth_item_under, encode_auth_item, encode_grant_item, encode_rejoin_item, rejoin_digest, AuthItem, AuthKey,
    GrantAuthorization, Rejoin, AUTH_ITEM_PER_KEY, GRANT_ITEM_FIXED, REJOIN_ITEM_BYTES, REJOIN_TAG,
};
use chain_tx::hash::{tag, unhex, unhex32, ZERO32};
use chain_tx::ids::{self, NETWORK_ID_VALIDATOR_2};
use chain_tx::Rules;
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// The three rule sets of the gate: rule version 1, rule version 2 on
/// $fake6529 (the join rules open), and the switch at rule version 3 on
/// $6529.
fn rule_sets() -> (Rules, Rules, Rules) {
    let v1 = Rules::v1(NETWORK_ID_VALIDATOR_2);
    let v2 = Rules { version: 2, ..v1.clone() };
    let v3 = Rules { version: 3, min_tx_rule_version: 3, currency_asset: ids::asset_6529(), ..v1.clone() };
    assert!(!v1.grant_join_open() && v2.grant_join_open() && !v3.grant_join_open());
    (v1, v2, v3)
}

#[test]
fn the_vectors_kind_2_and_kind_3_items() {
    let v = vectors();
    let g = &v["8"]["grantJoin"];
    let (v1, v2, v3) = rule_sets();
    // Two kind 2 grants: the join, and a grant at authVersion 0.
    for (case, version) in [(&g["join"]["join"], 1), (&g["join"]["authVersionZero"], 0)] {
        let raw = bytes(&case["item"]);
        let AuthItem::Grant(grant) = decode_auth_item_under(&raw, &v2).unwrap() else { panic!("a kind 2") };
        assert_eq!(encode_grant_item(&grant).unwrap(), raw, "re-encoded");
        assert_eq!(raw.len() as u64, GRANT_ITEM_FIXED + AUTH_ITEM_PER_KEY * grant.keys.len() as u64);
        assert_eq!(grant.auth_version, version);
        let auth = grant.authorization();
        assert_eq!((auth.principal, auth.machine_group, auth.limited()), (ZERO32, ZERO32, None));
        assert_eq!(GrantAuthorization::of(&auth), Some(grant.clone()));
        // The gate: closed under rule version 1 and after the switch.
        for closed in [&v1, &v3] {
            assert_eq!(decode_auth_item_under(&raw, closed), Err(Reject::new(codes::AUTH_KIND)));
        }
        // Kind 1 reads as before under all three.
        let kind1 = encode_auth_item(&auth).unwrap();
        for r in [&v1, &v2, &v3] {
            assert_eq!(decode_auth_item_under(&kind1, r), Ok(AuthItem::Authorization(Box::new(auth.clone()))));
        }
    }
    // A kind 3 rejoin, 166 bytes, of the account the vector names, for its
    // block's day (slot 11, four slots a day from N0).
    let rj = &g["lapse"]["rejoin"];
    let raw = bytes(&rj["item"]);
    assert_eq!((raw.len() as u64, n(&rj["bytes"])), (REJOIN_ITEM_BYTES, REJOIN_ITEM_BYTES));
    let AuthItem::Rejoin(rejoin) = decode_auth_item_under(&raw, &v2).unwrap() else { panic!("a kind 3") };
    assert_eq!(encode_rejoin_item(&rejoin), raw);
    assert_eq!(rejoin.account, unhex32(rj["result"]["account"].as_str().unwrap()).unwrap());
    assert_eq!(u64::from(rejoin.day), n(&rj["after"]["authDay"]), "the block's day");
    for closed in [&v1, &v3] {
        assert_eq!(decode_auth_item_under(&raw, closed), Err(Reject::new(codes::AUTH_KIND)));
    }
    // Other kinds fail 0x2C10 under every rule set.
    for kind in [0u16, 4, 0xFFFF] {
        let other = [&kind.to_be_bytes()[..], &raw[2..]].concat();
        assert_eq!(decode_auth_item_under(&other, &v2), Err(Reject::new(codes::AUTH_KIND)), "kind {kind}");
    }
}

#[test]
fn the_kinds_sizes() {
    let v = vectors();
    let s = &v["8"]["grantJoin"]["sizes"];
    let key = AuthKey { pubkey: [0; 48], share: 1, pop: [0; 96] };
    let grant = |keys: usize| GrantAuthorization {
        wallet: [0; 20],
        auth_version: 1,
        ref_block_number: 1,
        ref_block_hash: ZERO32,
        keys: vec![key; keys],
        wallet_signature: [0; 65],
    };
    let (fixed, per_key) = (n(&s["kind2Bytes"]["fixed"]), n(&s["kind2Bytes"]["perKey"]));
    assert_eq!((fixed, per_key), (GRANT_ITEM_FIXED, AUTH_ITEM_PER_KEY));
    for keys in [1, 2, 16, 64] {
        assert_eq!(encode_grant_item(&grant(keys)).unwrap().len() as u64, fixed + per_key * keys as u64, "{keys}");
    }
    // 65 fewer than a kind 1 of no limited key, 204 (`kind1Bytes`).
    assert_eq!(n(&s["kind1Bytes"]["fixed"]) - fixed, 65);
    assert_eq!(encode_grant_item(&grant(65)), Err(Reject::field(codes::FIELD_BOUND, 5, 0)));
    let rejoin = Rejoin { account: [1; 32], key_id: [2; 32], day: 20_771, signature: [3; 96] };
    assert_eq!(encode_rejoin_item(&rejoin).len() as u64, n(&s["kind3Bytes"]));
}

#[test]
fn a_body_that_does_not_hold_its_struct() {
    let (_, v2, _) = rule_sets();
    let rejoin = encode_rejoin_item(&Rejoin { account: [1; 32], key_id: [2; 32], day: 7, signature: [3; 96] });
    // One byte short, in the signature: field 4. One byte more: trailing.
    let short = decode_auth_item_under(&rejoin[..rejoin.len() - 1], &v2).unwrap_err();
    assert_eq!((short.code, short.detail >> 16), (codes::MALFORMED, 4));
    let long = [&rejoin[..], &[0]].concat();
    assert_eq!(decode_auth_item_under(&long, &v2).unwrap_err().code, codes::TRAILING_BYTES);
    // A kind 2 cut inside its keys' list: field 5.
    let key = AuthKey { pubkey: [0xA0; 48], share: 1, pop: [0; 96] };
    let grant = encode_grant_item(&GrantAuthorization {
        wallet: [1; 20],
        auth_version: 2,
        ref_block_number: 3,
        ref_block_hash: [4; 32],
        keys: vec![key; 2],
        wallet_signature: [5; 65],
    })
    .unwrap();
    let cut = decode_auth_item_under(&grant[..GRANT_ITEM_FIXED as usize + 60], &v2).unwrap_err();
    assert_eq!((cut.code, cut.detail >> 16), (codes::MALFORMED, 5));
    // Two bytes, the kind alone: no body.
    assert!(decode_auth_item_under(&2u16.to_be_bytes(), &v2).is_err());
}

#[test]
fn the_rejoin_digest() {
    let v = vectors();
    assert_eq!(tag(REJOIN_TAG), unhex32(v["tags"][REJOIN_TAG].as_str().unwrap()).unwrap());
    let (a, b) = ([1; 32], [2; 32]);
    let d = rejoin_digest(&NETWORK_ID_VALIDATOR_2, &a, 20_771);
    let rejoin = Rejoin { account: a, key_id: [9; 32], day: 20_771, signature: [0; 96] };
    assert_eq!(rejoin.digest(&NETWORK_ID_VALIDATOR_2), d, "the key and signature are not in it");
    assert_ne!(rejoin_digest(&ids::network_id_p28_devnet(), &a, 20_771), d, "the network");
    assert_ne!(rejoin_digest(&NETWORK_ID_VALIDATOR_2, &b, 20_771), d, "the account");
    assert_ne!(rejoin_digest(&NETWORK_ID_VALIDATOR_2, &a, 20_772), d, "the day");
    // H(tag, network, account, day) in ABI words.
    let words = [&NETWORK_ID_VALIDATOR_2[..], &a, &[0; 28], &20_771u32.to_be_bytes()].concat();
    assert_eq!(d, chain_tx::hash::keccak256(&[&tag(REJOIN_TAG)[..], &words].concat()));
}
