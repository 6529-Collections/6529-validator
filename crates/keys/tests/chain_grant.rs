//! The daily grant as the chain reads it (P61 8.1's genesis grant form):
//! chain-tx's `Authorization::grant_digest` and `daily_pop_digest` against
//! this crate's P53 §5.1 and §5.2 forms, which daily validators signed.
//! Every grant the chain's anchor checks was signed for the daily network,
//! so the two must give the same bytes.
//!
//! - The pinned grant of `tests/vectors/keys.json`: its `grant_hash`, and
//!   its wallet signature recovered by chain-tx to its account; its
//!   possession proof's `pop_digest`, verified under the PoP DST.
//! - Grants drawn here, of 0 to 16 keys at their fields' edges, each digest
//!   both ways, and a daily proof that verifies over chain-tx's digest and
//!   not over the chain's own (`pop_digest`, NETWORK_ID).

use chain_tx::consensus::{daily_pop_digest, pop_digest, registry_domain, AuthKey, Authorization};
use keys::bls::SecretKey;
use keys::digests;
use keys::eip712::{GrantKey, ValidatorGrant};
use keys::hex::decode_fixed;
use keys::{keccak256, provisional, Address, B32};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/keys.json")).unwrap()
}

fn s<'a>(v: &'a Value, p: &str) -> &'a str {
    v.pointer(p).and_then(Value::as_str).unwrap_or_else(|| panic!("{p}"))
}

/// The authorization chain-tx reads a grant as: of principal zero, with no
/// machine group or limited key, its keys' proofs `pops`.
fn as_authorization(g: &ValidatorGrant, pops: &[[u8; 96]], wallet_signature: [u8; 65]) -> Authorization {
    Authorization {
        wallet: g.account.0,
        principal: [0; 32],
        auth_version: g.auth_version,
        ref_block_number: g.ref_block_number,
        ref_block_hash: g.ref_block_hash,
        machine_group: [0; 32],
        keys: g.keys.iter().zip(pops).map(|(k, pop)| AuthKey { pubkey: k.pubkey, share: k.share, pop: *pop }).collect(),
        limited_key: None,
        wallet_signature,
    }
}

#[test]
fn the_pinned_grant_is_the_chains_grant() {
    let v = vectors();
    let rd = registry_domain();
    assert_eq!(rd, provisional::registry_domain());
    assert_eq!(rd, decode_fixed::<32>(s(&v, "/registry_domain")).unwrap());
    assert_eq!(chain_tx::consensus::GRANT_PURPOSE, provisional::GRANT_PURPOSE);
    assert_eq!(s(&v, "/grant/purpose"), chain_tx::consensus::GRANT_PURPOSE);
    let account = decode_fixed::<20>(s(&v, "/grant/account")).unwrap();
    let keys: Vec<GrantKey> = v["grant"]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| GrantKey {
            pubkey: decode_fixed::<48>(k["pubkey"].as_str().unwrap()).unwrap(),
            share: k["share"].as_u64().unwrap() as u16,
        })
        .collect();
    let g = ValidatorGrant {
        account: Address(account),
        auth_version: v["grant"]["auth_version"].as_u64().unwrap(),
        ref_block_number: v["grant"]["ref_block_number"].as_u64().unwrap(),
        ref_block_hash: decode_fixed::<32>(s(&v, "/grant/ref_block_hash")).unwrap(),
        keys,
    };
    let want = decode_fixed::<32>(s(&v, "/grant/grant_hash")).unwrap();
    assert_eq!(g.digest(&rd), want, "this crate's digest is the pinned one");
    let sig = decode_fixed::<65>(s(&v, "/grant/wallet_signature")).unwrap();
    let a = as_authorization(&g, &[[0; 96]; 2], sig);
    assert_eq!(a.grant_digest(&rd), Ok(want), "chain-tx's");
    assert_eq!(chain_tx::sig::recover_secp256k1(&want, &sig), Ok(account), "the wallet, recovered by chain-tx");
    assert_ne!(
        a.digest(&chain_tx::ids::NETWORK_ID_VALIDATOR_2, &rd),
        want,
        "the chain's own authorization signs another digest"
    );
    // The pinned proof: the BLS vector's key for the grant's account.
    let pk = keys::bls::PublicKey::from_bytes(&decode_fixed::<48>(s(&v, "/bls/pubkey")).unwrap()).unwrap();
    let pop_account = decode_fixed::<20>(s(&v, "/pop/account")).unwrap();
    let d = daily_pop_digest(&rd, &pk.key_id(), &pop_account);
    assert_eq!(d, decode_fixed::<32>(s(&v, "/pop/pop_digest")).unwrap());
    let pop = keys::bls::Signature::from_bytes(&decode_fixed::<96>(s(&v, "/pop/signature")).unwrap()).unwrap();
    assert!(pk.verify_pop(&d, &pop));
}

#[test]
fn drawn_grants_give_the_same_digests() {
    let rd = registry_domain();
    let edges = [0u64, 1, 26_165_481, u64::MAX];
    for n in 0..=16usize {
        let sks: Vec<SecretKey> =
            (0..n).map(|i| SecretKey::from_ikm(&keccak256(&[n as u8, i as u8, 0x67])).unwrap()).collect();
        let keys: Vec<GrantKey> = sks
            .iter()
            .enumerate()
            .map(|(i, sk)| GrantKey { pubkey: sk.public_key().to_bytes(), share: [1, 10_000, 7_000][i % 3] })
            .collect();
        let account = Address(keccak256(&[n as u8, 0xAC])[..20].try_into().unwrap());
        let g = ValidatorGrant {
            account,
            auth_version: edges[n % 4],
            ref_block_number: edges[(n + 1) % 4],
            ref_block_hash: keccak256(&[n as u8]),
            keys,
        };
        let pops: Vec<[u8; 96]> = sks.iter().map(|sk| sk.sign_pop(&rd, &account).to_bytes()).collect();
        let a = as_authorization(&g, &pops, [0; 65]);
        assert_eq!(a.grant_digest(&rd), Ok(g.digest(&rd)), "{n} keys");
        // A devnet family's grant, as this crate signs it in that family's
        // domain, is chain-tx's in the same domain (rc.16), and another
        // grant than the main network's.
        let dev = commit::network::registry_domain("6529-validator-devnet");
        assert_eq!(a.grant_digest(&dev), Ok(g.digest(&dev)), "{n} keys, a devnet's");
        assert_ne!(g.digest(&dev), g.digest(&rd));
        for (sk, pop) in sks.iter().zip(&pops) {
            let pk = sk.public_key();
            let kid = chain_tx::consensus::validator_key_id(&pk.to_bytes());
            assert_eq!(kid, pk.key_id());
            let daily: B32 = daily_pop_digest(&rd, &kid, &account.0);
            assert_eq!(daily, digests::pop_digest(&rd, &kid, &account));
            let pop = keys::bls::Signature::from_bytes(pop).unwrap();
            assert!(pk.verify_pop(&daily, &pop), "a daily proof over chain-tx's daily digest");
            let chain = pop_digest(&chain_tx::ids::NETWORK_ID_VALIDATOR_2, &kid, &account.0);
            assert!(!pk.verify_pop(&chain, &pop), "and not over the chain's");
        }
    }
    // More keys than an authorization holds are refused, as its encoding is.
    let mut a = as_authorization(
        &ValidatorGrant {
            account: Address([1; 20]),
            auth_version: 1,
            ref_block_number: 0,
            ref_block_hash: [0; 32],
            keys: vec![],
        },
        &[],
        [0; 65],
    );
    a.keys = vec![AuthKey { pubkey: [0xA0; 48], share: 1, pop: [0; 96] }; 65];
    assert_eq!(a.grant_digest(&rd), Err(chain_tx::codes::Reject::field(chain_tx::codes::FIELD_BOUND, 7, 0)));
}

#[test]
fn the_chain_spec_pins_this_crates_grant() {
    // the reference's `genesisGrantRoster` pins P53's keys crate's own
    // grant vector, the daily grant's digest and popDigest the chain's
    // anchor checks a RosterFile v2 by: they are this crate's, byte for
    // byte.
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let p = &all["8"]["genesisGrantRoster"]["p53KeysCrate"];
    let v = vectors();
    let bare = |x: &str| x.trim_start_matches("0x").to_ascii_lowercase();
    assert_eq!(bare(s(p, "/grantHash")), bare(s(&v, "/grant/grant_hash")));
    assert_eq!(bare(s(p, "/popDigest")), bare(s(&v, "/pop/pop_digest")));
}
