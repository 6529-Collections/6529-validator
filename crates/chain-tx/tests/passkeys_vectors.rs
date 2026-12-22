//! P61 passkey vectors for step 8. The reference generated
//! `vectors-passkeys.json` using `vectors_passkeys.py` and `passkeys.py`.
//! The fixture manifest pins the JSON copy. These are the comparisons.
//!
//! - `p256`: RFC 6979's known answers (A.2.5), signed by the test signer;
//! - `keyAddresses`: `H` with a dynamic `bytes` field and the key
//!   addresses of one point as keyType 5 and as keyType 6 under each rpId;
//! - `keyType5`, `keyType6`: signatures that pass, each with its key
//!   address, and for keyType 6 the client data and authenticator data the
//!   chain rebuilds, byte for byte; a batch's challenge;
//! - `refusals`: one fault each, with its code and detail;
//! - `sizes`: a signature entry's bytes.
//!
//! The policy, bucket, lock and transaction vectors are the executor's.

use chain_tx::codes::Reject;
use chain_tx::hash::{hex, keccak256, unhex, unhex32, Abi, B32};
use chain_tx::header::{encode_signatures, SigEntry};
use chain_tx::ids;
use chain_tx::sig::{self, Native, SigError, WebAuthnProof};
use chain_tx::testing::P256Wallet;
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/vectors/spec/vectors-passkeys.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn b(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap_or_else(|| panic!("not hex: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap_or_else(|| panic!("not 32 bytes: {j}"))
}

fn sig64(j: &Json) -> [u8; 64] {
    b(j).try_into().unwrap_or_else(|_| panic!("not 64 bytes: {j}"))
}

fn addr(j: &Json) -> [u8; 20] {
    b(j).try_into().unwrap_or_else(|_| panic!("not 20 bytes: {j}"))
}

fn list<'a>(v: &'a Json, key: &str) -> &'a [Json] {
    v[key].as_array().unwrap_or_else(|| panic!("no list {key}"))
}

/// keyType `kt`'s step 8 over `tx_id`: its key address or its refusal.
fn verify(kt: u64, tx_id: &B32, sig: &[u8; 64], proof: &[u8]) -> Result<[u8; 20], SigError> {
    match kt {
        5 => sig::verify_p256_tx(&Native, tx_id, sig, proof),
        6 => sig::verify_webauthn_tx(&Native, tx_id, sig, proof),
        _ => panic!("keyType {kt}"),
    }
}

#[test]
fn rfc6979_known_answers() {
    let v = file();
    let r = &v["p256"]["rfc6979"];
    let key = P256Wallet::from_secret(b32(&r["d"]));
    let (qx, qy) = (b32(&r["Qx"]), b32(&r["Qy"]));
    let mut q = [0u8; 33];
    q[0] = 2 + (qy[31] & 1);
    q[1..].copy_from_slice(&qx);
    assert_eq!(key.key_desc(), q);
    let sigs = r["signatures"].as_array().unwrap();
    assert!(!sigs.is_empty());
    for c in sigs {
        let msg = s(&c["message"]);
        let e: B32 = {
            use sha2::{Digest, Sha256};
            Sha256::digest(msg.as_bytes()).into()
        };
        let got = key.sign_prehash(&e);
        assert_eq!(hex(&got[..32]), s(&c["r"]), "{msg}: r");
        let low = c.get("lowS").map_or_else(|| s(&c["s"]), s);
        assert_eq!(hex(&got[32..]), low, "{msg}: low s");
        let k = sig::P256Key::decode(&q).unwrap();
        assert_eq!(sig::check_p256_scalars(&got), Ok(()), "{msg}");
        assert_eq!(sig::verify_p256(&k, &e, &got), Ok(()), "{msg}");
    }
}

#[test]
fn key_addresses() {
    let v = file();
    let ka = &v["keyAddresses"];
    // H with one dynamic bytes field: the words abi.encode writes.
    let h = &ka["h"];
    let enc = b(&h["abiEncode"]);
    assert_eq!(hex(&keccak256(&enc)), s(&h["H"]));
    let points = list(ka, "points");
    assert_eq!(points.len(), 4);
    let first = b(&points[0]["keyDesc"]);
    let kt = h["keyType"].as_u64().unwrap() as u8;
    assert_eq!(hex(&Abi::tagged("6529.KeyAddress.v1").uint(kt.into()).hash_with_bytes(&first)), s(&h["H"]));
    for p in points {
        let kt = p["keyType"].as_u64().unwrap() as u8;
        let desc = b(&p["keyDesc"]);
        assert_eq!(ids::key_address(kt, &desc), addr(&p["keyAddress"]), "{p}");
    }
    let rc = &v["recoveryCode"];
    let desc5 = b(&rc["keyDesc5"]);
    assert_eq!(ids::key_address(5, &desc5), addr(&rc["keyAddress"]));
    // The recovery code's key signs as its keyDesc5 says.
    let code = P256Wallet::from_secret(b32(&rc["d"]));
    assert_eq!(code.key_desc().to_vec(), desc5);
    assert_eq!(code.address(), addr(&rc["keyAddress"]));
}

#[test]
fn key_type_5_signatures() {
    let v = file();
    let cases = list(&v, "keyType5");
    assert!(!cases.is_empty());
    for c in cases {
        let id = s(&c["id"]);
        let got = verify(5, &b32(&c["txId"]), &sig64(&c["sig"]), &b(&c["proof"]));
        assert_eq!(got, Ok(addr(&c["expect"]["keyAddress"])), "{id}");
    }
}

/// keyType 6's rebuilt client data and authenticator data for `proof` over
/// `tx_id`, as checks 3 to 6 make them.
fn rebuilt(tx_id: &B32, proof: &WebAuthnProof) -> (String, Vec<u8>) {
    let rp = &proof.key_desc[35..];
    let origin = sig::webauthn_origin(rp, proof.port).unwrap();
    let challenge = sig::webauthn_challenge(tx_id, &proof.batch).unwrap();
    let cd = sig::client_data_json(&challenge, &origin, proof.form, &proof.tail);
    (String::from_utf8(cd).unwrap(), sig::authenticator_data(rp, proof.flags, proof.sign_count).to_vec())
}

#[test]
fn key_type_6_signatures() {
    let v = file();
    let cases = list(&v, "keyType6");
    assert!(cases.len() >= 7);
    for c in cases {
        let id = s(&c["id"]);
        let (sig, proof_bytes) = (sig64(&c["sig"]), b(&c["proof"]));
        let proof = WebAuthnProof::decode(&proof_bytes).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(proof.encode(), proof_bytes, "{id}: CE round trip");
        // A batch: one assertion, checked once for each of its txIds.
        let each: Vec<(B32, [u8; 20])> = match c.get("each") {
            Some(e) => {
                let batch: Vec<B32> = list(c, "batch").iter().map(b32).collect();
                assert_eq!(proof.batch, batch, "{id}");
                assert_eq!(hex(&sig::batch_challenge(&batch)), s(&c["challenge"]), "{id}");
                e.as_array().unwrap().iter().map(|x| (b32(&x["txId"]), addr(&x["expect"]["keyAddress"]))).collect()
            }
            None => vec![(b32(&c["txId"]), addr(&c["expect"]["keyAddress"]))],
        };
        for (tx_id, want) in each {
            let (cd, ad) = rebuilt(&tx_id, &proof);
            assert_eq!(cd, s(&c["clientDataJSON"]), "{id}: clientDataJSON");
            if let Some(a) = c.get("authenticatorData") {
                assert_eq!(hex(&ad), s(a), "{id}: authenticatorData");
            }
            assert_eq!(verify(6, &tx_id, &sig, &proof_bytes), Ok(want), "{id}");
            assert_eq!(ids::key_address(6, &proof.key_desc), want, "{id}");
        }
    }
}

#[test]
fn refusals() {
    let v = file();
    let cases = list(&v, "refusals");
    assert!(cases.len() >= 27);
    for c in cases {
        let id = s(&c["id"]);
        let kt = c["keyType"].as_u64().unwrap();
        let e = &c["expect"];
        let code = u16::from_str_radix(s(&e["code"]).trim_start_matches("0x"), 16)
            .unwrap_or_else(|_| panic!("{id}: code {} not numbered", e["code"]));
        let detail = u32::from_str_radix(s(&e["detail"]).trim_start_matches("0x"), 16).unwrap();
        let sig_bytes = b(&c["sig"]);
        let got = match <[u8; 64]>::try_from(sig_bytes.as_slice()) {
            Ok(sig) => verify(kt, &b32(&c["txId"]), &sig, &b(&c["proof"])).map_err(|x| Reject::signatures(x.code(), 1)),
            Err(_) => panic!("{id}: a signature of {} bytes", sig_bytes.len()),
        };
        assert_eq!(got.map(|_| ()), Err(Reject { code, detail }), "{id}");
    }
}

#[test]
fn entry_sizes() {
    let v = file();
    for c in list(&v, "sizes") {
        let id = s(&c["id"]);
        let want = c["entry"].as_u64().unwrap() as usize;
        let (sig_len, proof_len) = match c.get("proof") {
            Some(p) => (64, p.as_u64().unwrap() as usize),
            None if id.contains("keyType 1") => (65, 0),
            None => (64, 33),
        };
        let mut out = Vec::new();
        encode_signatures(
            &[SigEntry { role: 0, key_type: 6, sig: vec![0; sig_len], proof: vec![0; proof_len] }],
            &mut out,
        );
        // CE of a one-entry list, less its 4-byte count.
        assert_eq!(out.len() - 4, want, "{id}");
    }
    assert_eq!(sig::WEBAUTHN_PROOF_MAX, 535);
}

/// The spec's oneKeyOnce cases (one P-256 key is one signer at step 8),
/// where the copy holds them: each case a whole list, every entry with its
/// signature and proof, run in list order as step 8 runs it: each entry
/// verified (`sig::wallet_signer`), then its key `Q` (`sig::p256_key_bytes`)
/// refused 0x010F if an earlier entry carried it. The first refusal is the
/// case's code and item; a list that passes gives its key addresses. The
/// group must be in the copy (the reference's, six cases), each case
/// a list of keyType, sig and proof with either a code and detail or the key
/// addresses; any other shape fails here.
#[test]
fn one_key_once() {
    let v = file();
    let cases = v.get("oneKeyOnce").and_then(Json::as_array).expect("the oneKeyOnce group, a list of cases");
    assert_eq!(cases.len(), 6, "f103f692's six cases");
    let list_field = |item: usize| (chain_tx::codes::SIGNATURE_FIELD << 16) | item as u32;
    for c in cases {
        let id = s(&c["id"]);
        let tx_id = b32(&c["txId"]);
        let mut keys: Vec<[u8; 33]> = Vec::new();
        let mut got: Result<Vec<[u8; 20]>, Reject> = Ok(Vec::new());
        for (i, e) in c["entries"].as_array().unwrap().iter().enumerate() {
            let kt = e["keyType"].as_u64().unwrap() as u8;
            let proof = b(&e["proof"]);
            let item = i + 1;
            let step = sig::wallet_signer(&Native, &tx_id, kt, &b(&e["sig"]), &proof)
                .map_err(|x| Reject { code: x.code(), detail: list_field(item) })
                .and_then(|a| {
                    let q = sig::p256_key_bytes(kt, &proof).expect("a verified key");
                    if keys.contains(&q) {
                        return Err(Reject { code: chain_tx::codes::SIGNATURE_LIST, detail: list_field(item) });
                    }
                    keys.push(q);
                    Ok(a)
                });
            match step {
                Ok(a) => {
                    if let Ok(list) = got.as_mut() {
                        list.push(a);
                    }
                }
                Err(r) => {
                    got = Err(r);
                    break;
                }
            }
        }
        let x = &c["expect"];
        assert!(
            x.get("code").is_some() == x.get("detail").is_some()
                && x.get("code").is_some() != x.get("keyAddresses").is_some(),
            "{id}: an expect of code and detail, or of key addresses"
        );
        match x.get("code") {
            Some(code) => {
                let want = Reject {
                    code: u16::from_str_radix(&s(code)[2..], 16).unwrap(),
                    detail: u32::from_str_radix(&s(&x["detail"])[2..], 16).unwrap(),
                };
                assert_eq!(got, Err(want), "{id}");
            }
            None => {
                let want: Vec<[u8; 20]> = x["keyAddresses"].as_array().unwrap().iter().map(addr).collect();
                assert_eq!(got, Ok(want), "{id}");
            }
        }
    }
}
