//! The chain's possession proof (P61 §8.1) against section 8's vectors, and
//! the daily signatures pinned as the crate made them before it had one.
//!
//! The test reads `tests/vectors/chain-pop.json`. The fixture manifest
//! records the file digest.

use keys::bls::{PublicKey, SecretKey, Signature, POP_DST};
use keys::digests::{chain_pop_digest, pop_digest, ReportKind};
use keys::hex::{decode_fixed, encode0x};
use keys::{keccak256, tags, Address, B32};
use serde_json::Value;

const FILE: &str = include_str!("vectors/chain-pop.json");

fn field<const N: usize>(c: &Value, name: &str) -> [u8; N] {
    decode_fixed::<N>(c[name].as_str().unwrap()).unwrap()
}

/// The case's key, from its public label, checked against the file.
fn case_key(c: &Value) -> (SecretKey, PublicKey) {
    let ikm = keccak256(c["ikmLabel"].as_str().unwrap().as_bytes());
    assert_eq!(ikm, field::<32>(c, "ikm"), "{}", c["from"]);
    let sk = SecretKey::from_ikm(&ikm).unwrap();
    let pk = sk.public_key();
    assert_eq!(pk.to_bytes(), field::<48>(c, "pubkey"), "{}", c["from"]);
    assert_eq!(pk.key_id(), field::<32>(c, "keyId"), "{}", c["from"]);
    (sk, pk)
}

#[test]
fn section_8_possession_proofs() {
    let v: Value = serde_json::from_str(FILE).unwrap();
    assert_eq!(v["tag"].as_str().unwrap(), tags::CHAIN_KEY_POP);
    assert_eq!(commit::abi::tag(tags::CHAIN_KEY_POP), field::<32>(&v, "tagHash"));
    assert_eq!(v["dstPop"].as_str().unwrap().as_bytes(), POP_DST);
    let nid: B32 = field(&v, "networkId");
    // Chain 2's NETWORK_ID (P61 §1.1, D168), as the crate pins it.
    assert_eq!(nid, keys::provisional::network_id_2());
    // Another chain's NETWORK_ID.
    let other_nid = keys::provisional::network_id();
    assert_ne!(other_nid, nid);

    let accepted = v["accepted"].as_array().unwrap();
    assert_eq!(accepted.len(), 4);
    for c in accepted {
        let (sk, pk) = case_key(c);
        let wallet = Address(field(c, "wallet"));
        let digest: B32 = field(c, "digest");
        let pop = Signature::from_bytes(&field::<96>(c, "pop")).unwrap();
        assert_eq!(chain_pop_digest(&nid, &pk.key_id(), &wallet), digest, "{}", c["from"]);
        assert_eq!(sk.sign_chain_pop(&nid, &wallet), pop, "{}", c["from"]);
        assert!(pk.verify_pop(&digest, &pop), "{}", c["from"]);
        assert!(pk.verify_chain_pop(&nid, &wallet, &pop), "{}", c["from"]);
        // The same proof counts nowhere else: not on another network, not
        // as P53's proof over the same words, not under the signature DST.
        assert!(!pk.verify_chain_pop(&other_nid, &wallet, &pop));
        assert!(!pk.verify_pop(&pop_digest(&nid, &pk.key_id(), &wallet), &pop));
        assert!(!pk.verify(&digest, &pop));
        // And a P53 proof by the same key never passes the chain's check.
        assert!(!pk.verify_chain_pop(&nid, &wallet, &sk.sign_pop(&nid, &wallet)));
        assert!(!pk.verify_chain_pop(&nid, &wallet, &sk.sign_pop(&keys::provisional::registry_domain(), &wallet)));
    }

    let refused = v["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 1);
    for c in refused {
        assert_eq!(c["refusal"]["name"], "AUTH_POP");
        let (sk, pk) = case_key(c);
        let wallet = Address(field(c, "wallet"));
        let digest: B32 = field(c, "digest");
        let pop = Signature::from_bytes(&field::<96>(c, "pop")).unwrap();
        assert_eq!(chain_pop_digest(&nid, &pk.key_id(), &wallet), digest, "{}", c["from"]);
        assert!(!pk.verify_pop(&digest, &pop), "{}", c["from"]);
        assert!(!pk.verify_chain_pop(&nid, &wallet, &pop), "{}", c["from"]);
        // It is this key's proof for the other wallet, made by the same signer.
        let signed_for = Address(field(c, "signedFor"));
        let signed_digest: B32 = field(c, "signedDigest");
        assert_eq!(chain_pop_digest(&nid, &pk.key_id(), &signed_for), signed_digest);
        assert_eq!(sk.sign_chain_pop(&nid, &signed_for), pop);
        assert!(pk.verify_pop(&signed_digest, &pop));
        assert!(pk.verify_chain_pop(&nid, &signed_for, &pop));
    }
}

/// P53's possession proofs, a report and a peer-key statement, as the crate
/// signed them (rc.13), before `sign_chain_pop` existed. Keys
/// from public labels; the first proof is also `keys.json`'s.
#[test]
fn daily_signatures_are_unchanged() {
    let sk = |label: &str| SecretKey::from_ikm(&keccak256(label.as_bytes())).unwrap();
    let rd: B32 = decode_fixed("0xa4d41ae1171d32737944fb118f91b8dba1d7084559658d457310a4bf12e52bf0").unwrap();
    let v: Value = serde_json::from_str(FILE).unwrap();
    let nid: B32 = field(&v, "networkId");
    // keys.json's test wallet, and the wallet of section 8's first case.
    let w1 = keys::eip712::address_of_secret(&keccak256(b"6529 validator v1 test wallet 1")).unwrap();
    let a1 = Address(field(&v["accepted"][0], "wallet"));
    let hex = |s: Signature| encode0x(s.as_bytes());
    assert_eq!(
        hex(sk("6529 validator v1 test key 1").sign_pop(&rd, &w1)),
        "0x957e69401f475aff229c53083cd525aac34d6f9c6fcc0e0e6776049823df9c95f675305bc24c88b67bbcea6e295199a90dff28af5db24e08aeec308f37482456c0a99ab42582911dcacdbc070f1c50999aa9bb625ccd56d65b2ee904ac9de559"
    );
    assert_eq!(
        hex(sk("6529 validator v1 test key 2").sign_pop(&rd, &a1)),
        "0x879549f2831cbf60cf2e1bb1d1aa433e272773096818b2fe557b93d3649b6f9744bac0d5be5f5158c4a30875151d922706dadfd16b3e28fc628bb217a0efc803fc5a8d19cb77afd114450b43c5a4c454af11252fed05c747bbe3b96a09d4b076"
    );
    assert_eq!(
        hex(sk("P61 test validator key 12").sign_pop(&nid, &a1)),
        "0x849e219e11a6545c6992a8ee48782e216117935fcdd1cc31f8cd3ac1469a0567705b7bfad9d94eb631ff261e13dbc76618461aa51e0fa9a2ac40afc6cf2b99486bfc8a2d1c39f16e92c0730fcb0865d395689d0a3e6c10ed91099793db68aa2b"
    );
    assert_eq!(
        hex(sk("6529 validator v1 test key 1").sign_report(&nid, 20_737, ReportKind::Cycle, &keccak256(b"example CE body"))),
        "0xa4acff15b82cd8a7e85ca131c486eb23053270b51c062d120c5a7b995e4c076aef1c2debdb74c3eb3f12da24100d8f82030894c7326cf63b1a001c053f4cbc1b17f524e8345f21e3e32e633001a392c8817f28af40e9edaa40029cf63fa9f9a2"
    );
    assert_eq!(
        hex(sk("6529 validator v1 test key 1").sign_peer_key(&nid, b"12D3KooWExamplePeer")),
        "0xb06ee7f0f1c04406df2058e38d35b936942136c3f688272e7e2397c22070f387dbfb720afbf28db801c2828adc98669a0582757248f18b10cf6b6ad75b9551075c4dc1caa2aca5d2c923886fa786448a6221b9eb40a61afb195e3174a4dc78c3"
    );
}
