//! The document routes over a store in a folder of their own and a hub
//! whose finalized state holds an identity P: its bound wallet W, an
//! Ed25519 session key and a secp256k1 one whose grants list
//! PROFILE_REPLACE, and an Ed25519 key whose grant lists RATING_SET only.

use std::path::PathBuf;
use std::sync::Arc;

use chain_exec::typed::{self, Capability, Principal, Profile, SessionKey};
use chain_state::{keys, State};
use chain_tx::hash::{keccak256, Abi, B32};
use chain_tx::ops::{code, GRANTEE_KEY};
use chain_tx::rules::Rules;
use chain_tx::schedule::{Entry, Schedule};
use chain_tx::testing::{SessionKey as EdKey, Wallet};
use node_api::docs::{self as store, DocStore};
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::*;
use crate::api_mode::{Hub, Point, Side, Views};

const NID: B32 = [0x42; 32];
const T0: u64 = 1_800_000_000_000;
const NOW: u64 = T0 + 3_600_000;
const P: B32 = [0xa1; 32];
const G_ED: B32 = [0x61; 32];
const G_SECP: B32 = [0x62; 32];
const G_RATING: B32 = [0x63; 32];
const NONCE: B32 = [0x5c; 32];
const FIELDS: &[(&str, &str)] = &[("bio", "plain words"), ("displayName", "Sample_1")];

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("chain-api-docs-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// W, the wallet bound to P.
fn w() -> Wallet {
    Wallet::from_seed(b"chain-api docs wallet")
}

/// A wallet bound to no identity.
fn stranger() -> Wallet {
    Wallet::from_seed(b"chain-api docs stranger")
}

/// P's secp256k1 session key (keyType 1 with a grant).
fn secp_key() -> Wallet {
    Wallet::from_seed(b"chain-api docs secp256k1 key")
}

/// P's Ed25519 session key whose grant lists PROFILE_REPLACE.
fn ed() -> EdKey {
    EdKey::from_seed(b"chain-api docs ed25519 key")
}

/// P's Ed25519 session key whose grant lists RATING_SET alone.
fn ed_rating() -> EdKey {
    EdKey::from_seed(b"chain-api docs ratings key")
}

fn session(s: &mut State, key_type: u8, key_id: B32, public_key: Vec<u8>, g: B32, ops: Vec<u16>) {
    let k = SessionKey {
        key_type,
        public_key,
        grant_id: g,
        status: SessionKey::ACTIVE,
        added_height: 1,
        ..Default::default()
    };
    typed::put(s, &keys::session_key(&P, &key_id), &k).unwrap();
    let grant = Capability {
        version: 1,
        grantor: P,
        grantee_kind: GRANTEE_KEY,
        grantee: key_id,
        ops,
        not_before: 0,
        expires_at: NOW + 86_400_000,
        accept_mode: 1,
        status: Capability::ACTIVE,
        ..Capability::default()
    };
    typed::put(s, &keys::capability(&g), &grant).unwrap();
}

fn state() -> State {
    let mut s = State::new();
    let pr = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        anchor: w().address(),
        wallets: 1,
        session_keys: 3,
        grants: 3,
        ..Principal::default()
    };
    typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
    chain_exec::membership::write_binding_blind(&mut s, &P, &w().address(), 7, 0, 3).unwrap();
    session(&mut s, 2, ed().key_id(), ed().public_key().to_vec(), G_ED, vec![code::PROFILE_REPLACE]);
    session(&mut s, 1, secp_key().key_id(), Vec::new(), G_SECP, vec![code::PROFILE_REPLACE]);
    session(&mut s, 2, ed_rating().key_id(), ed_rating().public_key().to_vec(), G_RATING, vec![code::RATING_SET]);
    s
}

/// A hub whose finalized state (and head) is `s`, at NOW.
fn hub_of(s: &State) -> Arc<Hub> {
    let at = Point { height: 10, slot: 10, root: [10; 32], time_ms: NOW };
    let hub = Hub::local();
    hub.set_views(Views {
        head: Side { state: s.fork(), at, binding: None },
        finalized: Side { state: s.fork(), at, binding: None },
        above: Vec::new(),
        schedule: Arc::new(Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)),
        network_id: NID,
        made_ms: NOW,
    });
    hub
}

/// A ProfileDoc.v1 of `p` at `version` with `fields` and the CE bytes
/// `sig`, the identity-snapshot tool's encoding.
fn encode(p: &B32, version: u32, fields: &[(&str, &str)], sig: &[u8]) -> Vec<u8> {
    fn put(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }
    let mut out = Vec::new();
    put(&mut out, SCHEMA.as_bytes());
    out.extend_from_slice(p);
    out.extend_from_slice(&version.to_be_bytes());
    put(&mut out, &[]);
    out.extend_from_slice(&[0x77; 32]);
    out.extend_from_slice(&(fields.len() as u32).to_be_bytes());
    for (k, v) in fields {
        put(&mut out, k.as_bytes());
        put(&mut out, v.as_bytes());
    }
    put(&mut out, sig);
    out
}

/// `sig`'s CE: `(uint8 keyType, bytes32 keyId, bytes signature)`.
fn ce(key_type: u8, key_id: &B32, signature: &[u8]) -> Vec<u8> {
    let mut out = vec![key_type];
    out.extend_from_slice(key_id);
    out.extend_from_slice(&(signature.len() as u32).to_be_bytes());
    out.extend_from_slice(signature);
    out
}

/// Who signs a test document.
enum By<'a> {
    Wallet(&'a Wallet),
    Ed(&'a EdKey),
}

/// The digest of P's document at `version` with `fields`: its bytes
/// before `sig`'s length are the same whatever the signature.
fn digest_of(p: &B32, version: u32, fields: &[(&str, &str)]) -> B32 {
    let unsigned = encode(p, version, fields, &[]);
    profile_document_digest(&NID, p, version, &keccak256(&unsigned[..unsigned.len() - 4]))
}

fn signed_as(p: &B32, version: u32, fields: &[(&str, &str)], by: &By<'_>) -> Vec<u8> {
    let d = digest_of(p, version, fields);
    let sig = match by {
        By::Wallet(x) => ce(1, &x.key_id(), &x.sign(&d)),
        By::Ed(k) => ce(2, &k.key_id(), &k.sign(&d)),
    };
    encode(p, version, fields, &sig)
}

fn signed(by: &By<'_>) -> Vec<u8> {
    signed_as(&P, 2, FIELDS, by)
}

/// One route's status and JSON.
fn call(st: &DocStore, hub: Option<&Hub>, method: &str, route: &str, body: J) -> (u16, J) {
    let a = answer(Some(st), hub, method, route, &serde_json::to_vec(&body).unwrap());
    (a.status, serde_json::from_slice(&a.body).unwrap())
}

fn statement_body(doc: &[u8]) -> J {
    json!({ "principal": h32(&P), "slot": 1, "nonce": h32(&NONCE), "doc": store::base64_encode(doc) })
}

fn profile_body(doc: &[u8]) -> J {
    json!({ "doc": store::base64_encode(doc) })
}

/// The code of a refusal.
fn code_of(j: &J) -> &str {
    j["error"]["code"].as_str().unwrap_or("")
}

#[test]
fn a_statements_document_is_stored_read_and_erased() {
    let d = dir("statement");
    let st = DocStore::open(&d).unwrap();
    let doc = b"I am the holder of this identity.";
    let (s, j) = call(&st, None, "POST", "docs/statement", statement_body(doc));
    assert_eq!(s, 200, "{j}");
    // The commitment by chain-tx's H, P61's: the store's is the same.
    let want = Abi::tagged("6529.OffchainDoc.v1").uint(2).bytes32(&NONCE).bytes32(&keccak256(doc)).hash();
    assert_eq!(j["data"], json!({ "contentHash": h32(&want) }));
    assert_eq!(store::statement_commitment(&NONCE, doc), want);
    // The same write again gives the same answer; the commitment may be
    // given, and must be this one.
    assert_eq!(call(&st, None, "POST", "docs/statement", statement_body(doc)).1, j);
    let mut with = statement_body(doc);
    with["contentHash"] = json!(h32(&want));
    assert_eq!(call(&st, None, "POST", "docs/statement", with.clone()).0, 200);
    with["contentHash"] = json!(h32(&[7; 32]));
    let (s, j) = call(&st, None, "POST", "docs/statement", with);
    assert_eq!((s, code_of(&j)), (400, "wrong_id"), "{j}");
    // The read: the document and its nonce, no chain needed.
    let route = format!("docs/{}", h32(&want));
    let (s, j) = call(&st, None, "GET", &route, J::Null);
    assert_eq!(s, 200, "{j}");
    assert_eq!(j["data"], json!({ "kind": "statement", "doc": store::base64_encode(doc), "nonce": h32(&NONCE) }));
    // Erased: gone, and a second delete finds nothing.
    let (s, j) = call(&st, None, "DELETE", &route, J::Null);
    assert_eq!((s, j["data"]["deleted"].clone()), (200, json!(h32(&want))));
    assert_eq!(call(&st, None, "GET", &route, J::Null).0, 404);
    assert_eq!(call(&st, None, "DELETE", &route, J::Null).0, 404);
    assert_eq!(st.len(), 0);
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn a_statement_write_with_a_bad_field_is_refused_in_words() {
    let d = dir("statement-bad");
    let st = DocStore::open_with(&d, 2, 16).unwrap();
    let good = statement_body(b"sixteen bytes ok");
    assert_eq!(call(&st, None, "POST", "docs/statement", good.clone()).0, 200);
    let with = |k: &str, v: J| {
        let mut b = good.clone();
        b[k] = v;
        b
    };
    for (body, status, words) in [
        (with("principal", json!("0x12")), 400, "The identity's ID must be 0x and 64 hex digits."),
        (with("principal", json!(h32(&[0; 32]))), 400, "The identity's ID can't be zero."),
        (with("slot", json!(0)), 400, "The slot must be a whole number from 1 to 64."),
        (with("slot", json!(65)), 400, "The slot must be a whole number from 1 to 64."),
        (with("slot", json!("1")), 400, "The slot must be a whole number from 1 to 64."),
        (with("nonce", json!(h32(&[0; 32]))), 400, "The nonce must be 32 fresh random bytes, not all zero."),
        (with("doc", json!("Zm9")), 400, ""),
        (with("doc", json!("")), 400, "The document is empty."),
        (with("doc", json!(7)), 400, "Send the document's bytes in base64, as doc."),
        (with("doc", json!(store::base64_encode(&[1; 17]))), 413, "this computer keeps documents of at most 16 bytes"),
        (with("contentHash", json!("0x99")), 400, "The document's commitment must be 0x and 64 hex digits."),
        (json!([1, 2]), 400, "Send a JSON object."),
    ] {
        let (s, j) = call(&st, None, "POST", "docs/statement", body.clone());
        assert_eq!(s, status, "{body}: {j}");
        let m = j["error"]["message"].as_str().unwrap();
        assert!(m.contains(words), "{body}: {m}");
        assert!(!m.to_lowercase().contains("principal") && !m.to_lowercase().contains("profile"), "{m}");
    }
    // Not JSON at all.
    let a = answer(Some(&st), None, "POST", "docs/statement", b"not json");
    assert_eq!(a.status, 400);
    // The count: a second document fits, a third is refused in words.
    assert_eq!(call(&st, None, "POST", "docs/statement", with("slot", json!(2))).0, 200, "the slot is no part of it");
    assert_eq!(call(&st, None, "POST", "docs/statement", with("nonce", json!(h32(&[9; 32])))).0, 200);
    let (s, j) = call(&st, None, "POST", "docs/statement", with("nonce", json!(h32(&[8; 32]))));
    assert_eq!((s, code_of(&j)), (507, "store_full"), "{j}");
    let m = j["error"]["message"].as_str().unwrap();
    assert!(m.starts_with("This computer keeps 2 documents, the most it keeps."), "{m}");
    assert!(m.ends_with("Remove a detail you no longer need, or try again tomorrow."), "{m}");
    let _ = std::fs::remove_dir_all(d);
}

/// The commitment the route answers is the one P61 gives for docClass 2:
/// the store's own and chain-tx's agree on many documents.
#[test]
fn the_store_and_chain_tx_give_one_commitment() {
    for n in 0..64u8 {
        let doc: Vec<u8> = (0..u16::from(n) * 7).map(|i| (i % 251) as u8).collect();
        let nonce = [n.wrapping_mul(37) | 1; 32];
        assert_eq!(store::statement_commitment(&nonce, &doc), statement_commitment(&nonce, &doc), "{n}");
    }
}

#[test]
fn a_profile_document_signed_by_a_bound_wallet_and_a_restart() {
    let d = dir("profile");
    let hub = hub_of(&state());
    let st = DocStore::open(&d).unwrap();
    let doc = signed(&By::Wallet(&w()));
    let (s, j) = call(&st, Some(&hub), "POST", "docs/profile", profile_body(&doc));
    assert_eq!(s, 200, "{j}");
    let cid = store::cid(&doc);
    assert_eq!(j["data"], json!({ "docCid": h(&cid) }));
    assert!(h(&cid).starts_with("0x01551220"));
    // docCid may be given, and must be this one.
    let mut body = profile_body(&doc);
    body["docCid"] = json!(h(&cid));
    assert_eq!(call(&st, Some(&hub), "POST", "docs/profile", body.clone()).0, 200);
    body["docCid"] = json!(h(&store::cid(b"another document")));
    let (s, j) = call(&st, Some(&hub), "POST", "docs/profile", body.clone());
    assert_eq!((s, code_of(&j)), (400, "wrong_id"), "{j}");
    body["docCid"] = json!(h32(&[1; 32]));
    assert_eq!(call(&st, Some(&hub), "POST", "docs/profile", body).0, 400, "a commitment is no CID");
    // The read: the document, no nonce.
    let route = format!("docs/{}", h(&cid));
    let (s, j) = call(&st, None, "GET", &route, J::Null);
    assert_eq!((s, j["data"].clone()), (200, json!({ "kind": "profile", "doc": store::base64_encode(&doc) })));
    // A restart keeps it.
    drop(st);
    let st = DocStore::open(&d).unwrap();
    assert_eq!(call(&st, None, "GET", &route, J::Null).1["data"]["doc"], json!(store::base64_encode(&doc)));
    // An ID of no document here, and IDs of other forms.
    assert_eq!(call(&st, None, "GET", &format!("docs/{}", h(&store::cid(b"x"))), J::Null).0, 404);
    let dag = format!("docs/0x01711220{}", "00".repeat(32));
    for bad in [dag.as_str(), "docs/0x12", "docs/cid", "docs/0x"] {
        let (s, j) = call(&st, None, "GET", bad, J::Null);
        assert_eq!((s, code_of(&j)), (400, "bad_request"), "{bad}: {j}");
    }
    assert_eq!(call(&st, None, "DELETE", &route, J::Null).0, 200);
    drop(st);
    let st = DocStore::open(&d).unwrap();
    assert_eq!(call(&st, None, "GET", &route, J::Null).0, 404, "erased for good");
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn a_profile_document_signed_by_a_session_key_whose_grant_lists_profile_replace() {
    let d = dir("profile-keys");
    let s0 = state();
    let hub = hub_of(&s0);
    let st = DocStore::open(&d).unwrap();
    let post = |doc: &[u8], hub: &Hub| call(&st, Some(hub), "POST", "docs/profile", profile_body(doc));
    // An Ed25519 key and a secp256k1 key, each under a live grant listing
    // 0x0102.
    assert_eq!(post(&signed(&By::Ed(&ed())), &hub).0, 200);
    assert_eq!(post(&signed_as(&P, 3, FIELDS, &By::Wallet(&secp_key())), &hub).0, 200);
    // A key whose grant lists RATING_SET only.
    let (s, j) = post(&signed(&By::Ed(&ed_rating())), &hub);
    assert_eq!((s, code_of(&j)), (422, "not_signed"), "{j}");
    assert_eq!(j["error"]["message"], json!(NOT_ITS_KEY));
    // The grant expired by the finalized state's time.
    let mut s1 = s0.fork();
    let mut g = typed::get::<Capability, _>(&s1, &keys::capability(&G_ED)).unwrap();
    g.expires_at = NOW;
    typed::put(&mut s1, &keys::capability(&G_ED), &g).unwrap();
    assert_eq!(post(&signed_as(&P, 4, FIELDS, &By::Ed(&ed())), &hub_of(&s1)).0, 422);
    // The key revoked.
    let mut s2 = s0.fork();
    let mut k = typed::get::<SessionKey, _>(&s2, &keys::session_key(&P, &ed().key_id())).unwrap();
    k.status = SessionKey::REVOKED;
    typed::put(&mut s2, &keys::session_key(&P, &ed().key_id()), &k).unwrap();
    assert_eq!(post(&signed_as(&P, 5, FIELDS, &By::Ed(&ed())), &hub_of(&s2)).0, 422);
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn a_bad_signature_is_refused() {
    let d = dir("profile-bad");
    let hub = hub_of(&state());
    let st = DocStore::open(&d).unwrap();
    let post = |doc: &[u8]| call(&st, Some(&hub), "POST", "docs/profile", profile_body(doc));
    let refused = |doc: &[u8]| {
        let (s, j) = post(doc);
        assert_eq!((s, code_of(&j)), (422, "not_signed"), "{j}");
        j["error"]["message"].as_str().unwrap().to_string()
    };
    // A wallet bound to no identity, or to another than the document's.
    assert_eq!(refused(&signed(&By::Wallet(&stranger()))), NOT_ITS_KEY);
    assert_eq!(refused(&signed_as(&[0xa2; 32], 2, FIELDS, &By::Wallet(&w()))), NOT_ITS_KEY);
    // Changed after it was signed: a field's text, the version.
    let good = signed(&By::Wallet(&w()));
    let mut changed = good.clone();
    let at = changed.windows(5).position(|x| x == b"plain").unwrap();
    changed[at] = b'P';
    assert!(refused(&changed).contains("doesn't match the document"));
    let digest = digest_of(&P, 2, FIELDS);
    assert!(refused(&encode(&P, 3, FIELDS, &ce(1, &w().key_id(), &w().sign(&digest)))).contains("doesn't match"));
    // The wallet's signature under another wallet's keyId.
    assert!(refused(&encode(&P, 2, FIELDS, &ce(1, &stranger().key_id(), &w().sign(&digest)))).contains("doesn't match"));
    // A signature of the wrong length, a sig that isn't the CE triple, a
    // key type no one has.
    assert!(refused(&encode(&P, 2, FIELDS, &ce(1, &w().key_id(), &[1; 64]))).contains("doesn't match"));
    assert!(refused(&encode(&P, 2, FIELDS, &[1, 2, 3])).contains("isn't a key type, a key ID and a signature"));
    assert!(refused(&encode(&P, 2, FIELDS, &ce(3, &w().key_id(), &[1; 65]))).contains("key type"));
    // An Ed25519 signature of another key under the listed key's ID.
    let other = EdKey::from_seed(b"chain-api docs another key");
    assert!(refused(&encode(&P, 2, FIELDS, &ce(2, &ed().key_id(), &other.sign(&digest)))).contains("doesn't match"));
    // Unsigned: only version 1 the chain already names, an import's.
    let unsigned = encode(&P, 1, FIELDS, &[]);
    assert!(refused(&unsigned).contains("isn't signed"));
    let mut s = state();
    let pf = Profile { version: 1, doc_cid: store::cid(&unsigned).to_vec(), updated_height: 2 };
    typed::put(&mut s, &keys::profile(&P), &pf).unwrap();
    let imported = hub_of(&s);
    assert_eq!(call(&st, Some(&imported), "POST", "docs/profile", profile_body(&unsigned)).0, 200);
    let v2 = encode(&P, 2, FIELDS, &[]);
    assert_eq!(call(&st, Some(&imported), "POST", "docs/profile", profile_body(&v2)).0, 422);
    // Nothing refused was stored.
    assert_eq!(st.len(), 1);
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn a_document_that_isnt_one_or_is_too_large() {
    let d = dir("profile-form");
    let hub = hub_of(&state());
    let st = DocStore::open(&d).unwrap();
    let post = |body: J, hub: Option<&Hub>| call(&st, hub, "POST", "docs/profile", body);
    let good = signed(&By::Wallet(&w()));
    // Bytes that aren't a ProfileDoc.v1: junk, a cut, a byte past the end,
    // keys out of order, an empty value.
    let mut long = good.clone();
    long.push(0);
    for bad in [
        b"junk".to_vec(),
        good[..good.len() - 1].to_vec(),
        long,
        encode(&P, 2, &[("displayName", "a"), ("bio", "b")], &[]),
        encode(&P, 2, &[("bio", "")], &[]),
    ] {
        let (s, j) = post(profile_body(&bad), Some(&hub));
        assert_eq!((s, code_of(&j)), (400, "not_a_document"), "{j}");
        let m = j["error"]["message"].as_str().unwrap();
        assert!(m.starts_with("That isn't an identity document this computer reads: "), "{m}");
        assert!(!m.contains("rofile") && !m.contains("rincipal"), "{m}");
    }
    // Over P37's 524,288 bytes for a whole document: refused before it is
    // read.
    let (s, j) = post(profile_body(&vec![1; MAX_PROFILE_DOC + 1]), Some(&hub));
    assert_eq!((s, code_of(&j)), (413, "too_large"), "{j}");
    // Over the store's 2 MiB: refused before it is decoded.
    let (s, j) = post(json!({ "doc": "A".repeat(4 * 1024 * 1024) }), Some(&hub));
    assert_eq!((s, code_of(&j)), (413, "too_large"), "{j}");
    // With no chain state to check the signature against: 503.
    let (s, j) = post(profile_body(&good), None);
    assert_eq!((s, code_of(&j)), (503, "starting"), "{j}");
    assert_eq!(post(profile_body(&good), Some(&Hub::local())).0, 503, "a hub with no views yet");
    assert_eq!(st.len(), 0);
    let _ = std::fs::remove_dir_all(d);
}

/// Must fail: a document reader whose strings keep another rule than a
/// transaction's. node-api reads documents with its own copy of chain-tx's
/// string rule; the two agree on every Unicode scalar value.
#[test]
fn a_documents_strings_keep_the_chains_rule() {
    let mut buf = [0u8; 4];
    let mut refused = 0;
    for u in 0..=0x10_FFFF_u32 {
        let Some(c) = char::from_u32(u) else { continue };
        let s: &str = c.encode_utf8(&mut buf);
        let chain = chain_tx::text::is_valid_text(s);
        assert_eq!(store::is_valid_text(s), chain, "U+{u:04X}");
        refused += usize::from(!chain);
    }
    // NUL, the byte-order mark, U+FDD0-U+FDEF and two in each of 17 planes
    assert_eq!(refused, 1 + 1 + 32 + 2 * 17);
}

/// The ProfileDocument digest a wallet signs (P37 4.2), pinned to one
/// computed apart from chain-tx, from the EIP-712 strings with the devnet
/// tools' keccak (idcrypto.py): `keccak256(0x1901 || domainSeparator ||
/// hashStruct)`, the domain `EIP712Domain(string name,string version,bytes32
/// salt)` = ("6529 Network", "1", networkId).
#[test]
fn the_profile_document_digest_is_eip712s() {
    let doc_hash = keccak256(b"a ProfileDoc.v1's bytes before sig");
    assert_eq!(
        h32(&chain_tx::envelope::domain_separator(&NID)),
        "0x701165705898dd12b21d392429214463c9799dcd637e1d2b3e820ca6a3a322a4"
    );
    assert_eq!(
        h32(&keccak256(PROFILE_DOCUMENT_TYPE.as_bytes())),
        "0x501df82787a94265f29d368f012ad8e6ee6c10901a7625ffd3fef5cd11b35659"
    );
    assert_eq!(
        h32(&profile_document_digest(&NID, &P, 2, &doc_hash)),
        "0x7e584b80c0cbafdd6b6f43a3930876d452e1d5275298cc91443eb8544dd76773"
    );
}

#[test]
fn no_store_or_no_such_route() {
    assert_eq!(answer(None, None, "GET", &format!("docs/{}", h32(&[1; 32])), b"").status, 404);
    let d = dir("routes");
    let st = DocStore::open(&d).unwrap();
    for (m, r) in [("GET", "docs/a/b"), ("PUT", "docs/statement"), ("POST", "docs/other")] {
        assert_eq!(answer(Some(&st), None, m, r, b"{}").status, 404, "{m} {r}");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// P's statement in `slot`: the record the chain keeps for `doc` with
/// `nonce`, version 1, set by a wallet.
fn record(s: &mut State, slot: u8, nonce: &B32, doc: &[u8]) {
    let st = typed::Statement {
        statement_type: 1,
        version: 1,
        content_hash: statement_commitment(nonce, doc),
        set_by: typed::Statement::BY_WALLET,
    };
    typed::put(s, &keys::statement(&P, &chain_tx::statements::statement_id(&P, slot)), &st).unwrap();
}

fn stored(slot: u8, nonce: B32, doc: &[u8]) -> StoredDoc {
    StoredDoc { kind: DocKind::Statement, identity: P, slot, nonce, doc: doc.to_vec() }
}

/// A stored statement document is unused when its identity's slot on the
/// chain holds another commitment, or none; a profile document never is.
#[test]
fn a_statement_document_no_record_names_is_unused() {
    let mut s = state();
    record(&mut s, 1, &NONCE, b"shown now");
    assert!(!unused(&s, &stored(1, NONCE, b"shown now")), "the record's own");
    assert!(unused(&s, &stored(1, [9; 32], b"shown now")), "another nonce: another commitment");
    assert!(unused(&s, &stored(1, NONCE, b"replaced")), "words the slot no longer holds");
    assert!(unused(&s, &stored(2, NONCE, b"shown now")), "an empty slot");
    let profile = StoredDoc { kind: DocKind::Profile, identity: P, slot: 0, nonce: [0; 32], doc: b"p".to_vec() };
    assert!(!unused(&s, &profile));
    assert!(!unused(&s, &stored(0, NONCE, b"x")) && !unused(&s, &stored(65, NONCE, b"x")), "no slot");
}

/// The sweep: with the chain's state known, a day-old statement document
/// no record names goes; one a record names, a young one and a profile
/// document stay. With no state yet it deletes nothing.
#[test]
fn the_sweep_deletes_what_no_record_names_a_day_on() {
    let d = dir("sweep");
    let st = DocStore::open(&d).unwrap();
    let mut s = state();
    record(&mut s, 1, &NONCE, b"shown now");
    let (kept, _) = st.put_statement(&P, 1, &NONCE, b"shown now").unwrap();
    let (gone, _) = st.put_statement(&P, 1, &[9; 32], b"an older version").unwrap();
    let (p, _) = st.put_profile(&P, b"a profile document").unwrap();
    let now = std::time::SystemTime::now();
    let later = now + store::SWEEP_AFTER + std::time::Duration::from_secs(60);
    assert_eq!(sweep(&st, &Hub::local(), later), None, "no state yet: nothing is deleted");
    let hub = hub_of(&s);
    assert_eq!(sweep(&st, &hub, now), Some(vec![]), "nothing a day old yet");
    assert_eq!(sweep(&st, &hub, later), Some(vec![DocId::Commitment(gone)]));
    assert!(st.holds(&DocId::Commitment(kept)) && st.holds(&DocId::Cid(p)));
    let _ = std::fs::remove_dir_all(d);
}

/// A full store says how many documents it keeps, how many of them no
/// detail uses, and what to do.
#[test]
fn a_full_store_says_how_many_and_what_to_remove() {
    let d = dir("full");
    let st = DocStore::open_with(&d, 3, 1_000).unwrap();
    let mut s = state();
    record(&mut s, 1, &NONCE, b"shown now");
    let hub = hub_of(&s);
    let post = |slot: u64, nonce: B32, doc: &[u8]| {
        let body =
            json!({ "principal": h32(&P), "slot": slot, "nonce": h32(&nonce), "doc": store::base64_encode(doc) });
        call(&st, Some(&hub), "POST", "docs/statement", body)
    };
    assert_eq!(post(1, NONCE, b"shown now").0, 200);
    assert_eq!(post(2, [7; 32], b"removed since").0, 200);
    assert_eq!(post(3, [8; 32], b"replaced since").0, 200);
    let (s4, j) = post(4, [6; 32], b"one more");
    assert_eq!((s4, code_of(&j)), (507, "store_full"), "{j}");
    assert_eq!(
        j["error"]["message"],
        "This computer keeps 3 documents, the most it keeps. 2 of them hold words no detail uses now; it deletes \
         those a day after they stop being used. Remove a detail you no longer need, or try again tomorrow."
    );
    let _ = std::fs::remove_dir_all(d);
}

/// A statement document is at most 64 KiB; a profile document keeps P37's
/// limits.
#[test]
fn a_statement_document_over_64_kib_is_refused() {
    let d = dir("statement-64k");
    let st = DocStore::open(&d).unwrap();
    let most = store::MAX_STATEMENT_DOC_BYTES;
    assert_eq!(call(&st, None, "POST", "docs/statement", statement_body(&vec![b'a'; most])).0, 200);
    let (s, j) = call(&st, None, "POST", "docs/statement", statement_body(&vec![b'b'; most + 1]));
    assert_eq!((s, code_of(&j)), (413, "too_large"), "{j}");
    assert!(j["error"]["message"].as_str().unwrap().contains("at most 65536 bytes"), "{j}");
    let _ = std::fs::remove_dir_all(d);
}
