//! The local API's document routes over the node's document store
//! (node-api's `docs`): the off-chain documents of the node's own holder,
//! the statement documents PROFILE_STATEMENT_SET commits to (D192) and the
//! profile documents PROFILE_REPLACE names (P37 4.2). Routes, under
//! `/api/v1/chain/id/` (node-api's `docs_route_open`):
//!
//! | Route | Body | Answer `data` |
//! | --- | --- | --- |
//! | `POST docs/statement` | `{ principal, slot, nonce, doc, contentHash? }` | `{ contentHash }` |
//! | `POST docs/profile` | `{ doc, docCid? }` | `{ docCid }` |
//! | `GET docs/{id}` | | `{ kind: "statement", doc, nonce }` or `{ kind: "profile", doc }` |
//! | `DELETE docs/{id}` | | `{ deleted }` |
//!
//! `doc` is the document's bytes in base64 (RFC 4648, padded); `principal`,
//! `nonce` and `contentHash` are `0x` and 64 hex digits; `docCid` and a
//! profile document's `{id}` are `0x01551220` and 64. A refusal is API
//! mode's `{ "error": { "code", "message" } }`, its message in plain words.
//!
//! - **A statement's document**: the store keeps the bytes and the nonce
//!   and answers the commitment the SET carries, `H("6529.OffchainDoc.v1",
//!   2, nonce, keccak256(doc))`. The slot is 1 to 64 and the nonce 32
//!   random bytes, never zero (P37 DR2). A `contentHash` given must be
//!   that commitment. The chain is not read.
//! - **A profile document**: its bytes must read as ProfileDoc.v1 (P37
//!   4.2), at most [`MAX_PROFILE_DOC`] bytes, and carry a signature the
//!   finalized state accepts ([`check_signature`]): a wallet bound to the
//!   document's identity, or a session key of the identity whose live
//!   grant lists PROFILE_REPLACE (0x0102). An unsigned document is taken
//!   only when it is the identity's version 1 that the chain already
//!   names, an imported identity's. The answer is its CID.
//! - **A read** gives what the store holds, checked against its id; a
//!   delete erases the file (P37 DR4), for after a REMOVE or an emptied
//!   profile.
//!
//! An identity's document read with its `principal`, which the node may
//! fetch from IPFS, and the pictures it names are [`ipfs`]'s.
//!
//! Reads, writes and deletes come only from the node's own app (the
//! page's session with its CSRF token, and for a write or a delete its
//! Origin) or the admin token: node-ui's check before the route. A
//! statement's words and nonce are this computer's until its holder
//! publishes them. The node serves only what its holder stored here and
//! what [`ipfs`] fetched for a document the chain names; nothing is
//! fetched from or given to another node.
//!
//! - **The sweep** ([`sweep`]): on the node's start and every hour, a
//!   statement document the chain's finalized record no longer names (its
//!   identity's slot holds another commitment, or none), written a day ago
//!   or more, is deleted. So a removed or changed detail's words go by
//!   themselves; a profile document is never swept. A document posted
//!   again for the same identity and slot (its SET sent again) counts its
//!   day from then.
//! - **A full store** answers how many documents it keeps and how many of
//!   them no detail uses, which the sweep deletes, and what to remove.
//! - **A statement document** is at most 64 KiB
//!   (`docs::MAX_STATEMENT_DOC_BYTES`); a profile document keeps P37's
//!   limits.

use chain_exec::typed::{self, Capability, Profile, SessionKey};
use chain_state::keys;
use chain_state::State;
use chain_tx::hash::{address_word, keccak256, keccak256_parts, Abi, B32, ZERO32};
use chain_tx::ops::{code, GRANTEE_KEY};
use node_api::chain::IdAnswer;
use node_api::docs::{self, DocError, DocId, DocKind, DocStore, StoredDoc};
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use crate::api_mode::{Hub, Views};

pub mod ipfs;
#[cfg(test)]
mod tests;

/// The most bytes a profile document may have (P37 4.2: a whole document
/// is at most 524,288 bytes).
pub const MAX_PROFILE_DOC: usize = 524_288;

/// The EIP-712 type a profile document's signature is over (P37 4.2), in
/// the transactions' "6529 Network" domain; never a transaction's.
pub const PROFILE_DOCUMENT_TYPE: &str = "ProfileDocument(bytes32 principal,uint32 version,bytes32 docHash)";

/// Answers one document route: `method` (`GET`, `HEAD`, `POST` or
/// `DELETE`) on `route`, the path after `/api/v1/chain/id/`, which the
/// local API has checked is one (`docs_route_open`) and the caller's right
/// to. `store` is the node's; `hub` gives the finalized state a profile
/// document's signature is checked against.
pub fn answer(store: Option<&DocStore>, hub: Option<&Hub>, method: &str, route: &str, body: &[u8]) -> IdAnswer {
    let Some(store) = store else {
        return refuse(404, "not_found", "This computer keeps no documents.");
    };
    let parts: Vec<&str> = route.split('/').collect();
    match (method, parts.as_slice()) {
        ("POST", ["docs", "statement"]) => put_statement(store, hub, body),
        ("POST", ["docs", "profile"]) => put_profile(store, hub.and_then(Hub::views).as_deref(), body),
        ("GET" | "HEAD", ["docs", id]) => get(store, id),
        ("DELETE", ["docs", id]) => delete(store, id),
        _ => refuse(404, "not_found", "no such document route"),
    }
}

/// `{ "data": data }`.
fn ok(data: J) -> IdAnswer {
    IdAnswer { status: 200, body: serde_json::to_vec(&json!({ "data": data })).unwrap_or_default() }
}

fn refuse(status: u16, code: &str, message: &str) -> IdAnswer {
    IdAnswer::error(status, code, message)
}

fn store_refusal(e: &DocError) -> IdAnswer {
    let words = e.to_string();
    match e {
        DocError::Size { .. } => refuse(413, "too_large", &words),
        DocError::Full { .. } => refuse(507, "store_full", &words),
        DocError::Damaged(_) | DocError::Io(_) => refuse(500, "store", &words),
    }
}

/// The JSON object of a write, or a 400.
fn object(body: &[u8]) -> Result<serde_json::Map<String, J>, IdAnswer> {
    match serde_json::from_slice::<J>(body) {
        Ok(J::Object(m)) => Ok(m),
        _ => Err(refuse(400, "bad_request", "Send a JSON object.")),
    }
}

/// A field that is `0x` and 64 hex digits, or a 400 that says what `what`
/// must be.
fn word(m: &serde_json::Map<String, J>, name: &str, what: &str) -> Result<B32, IdAnswer> {
    let bad = || refuse(400, "bad_request", &format!("{what} must be 0x and 64 hex digits."));
    let s = m.get(name).and_then(J::as_str).ok_or_else(bad)?;
    node_api::hex::parse32(s).map_err(|_| bad())
}

/// `doc`: the document's bytes in base64, not empty, within the store's
/// limit.
fn doc_bytes(store: &DocStore, m: &serde_json::Map<String, J>) -> Result<Vec<u8>, IdAnswer> {
    let Some(s) = m.get("doc").and_then(J::as_str) else {
        return Err(refuse(400, "bad_request", "Send the document's bytes in base64, as doc."));
    };
    // Base64 holds 3 bytes in 4 characters: a text past the limit's is
    // refused before it is decoded.
    if s.len() / 4 * 3 > store.max_bytes() + 2 {
        return Err(store_refusal(&DocError::Size { size: s.len() / 4 * 3, most: store.max_bytes() }));
    }
    let b = docs::base64_decode(s).map_err(|why| refuse(400, "bad_request", &format!("{why}.")))?;
    if b.is_empty() {
        return Err(refuse(400, "bad_request", "The document is empty."));
    }
    store.check_size(b.len()).map_err(|e| store_refusal(&e))?;
    Ok(b)
}

/// The commitment PROFILE_STATEMENT_SET carries for `doc` with `nonce`,
/// by chain-tx's H (P61's text): the store's own must equal it.
pub fn statement_commitment(nonce: &B32, doc: &[u8]) -> B32 {
    Abi::tagged("6529.OffchainDoc.v1")
        .uint(u128::from(docs::STATEMENT_DOC_CLASS))
        .bytes32(nonce)
        .bytes32(&keccak256(doc))
        .hash()
}

/// A statement write's fields: the identity, the slot, the nonce, the
/// document and the commitment the caller expects, if it gave one.
type StatementWrite = (B32, u8, B32, Vec<u8>, Option<B32>);

fn statement_write(store: &DocStore, body: &[u8]) -> Result<StatementWrite, IdAnswer> {
    let m = object(body)?;
    let identity = word(&m, "principal", "The identity's ID")?;
    if identity == ZERO32 {
        return Err(refuse(400, "bad_request", "The identity's ID can't be zero."));
    }
    let slot = match m.get("slot").and_then(J::as_u64) {
        Some(s @ 1..=64) => s as u8,
        _ => return Err(refuse(400, "bad_request", "The slot must be a whole number from 1 to 64.")),
    };
    let nonce = word(&m, "nonce", "The nonce, 32 fresh random bytes,")?;
    if nonce == ZERO32 {
        return Err(refuse(400, "bad_request", "The nonce must be 32 fresh random bytes, not all zero."));
    }
    let doc = doc_bytes(store, &m)?;
    let given = match m.get("contentHash") {
        None | Some(J::Null) => None,
        Some(_) => Some(word(&m, "contentHash", "The document's commitment")?),
    };
    Ok((identity, slot, nonce, doc, given))
}

fn put_statement(store: &DocStore, hub: Option<&Hub>, body: &[u8]) -> IdAnswer {
    let (identity, slot, nonce, doc, given) = match statement_write(store, body) {
        Ok(x) => x,
        Err(a) => return a,
    };
    let want = statement_commitment(&nonce, &doc);
    if given.is_some_and(|g| g != want) {
        return refuse(
            400,
            "wrong_id",
            "That commitment isn't this document's with this nonce: the document or the nonce differs from the \
             one it was made from.",
        );
    }
    match store.put_statement(&identity, slot, &nonce, &doc) {
        Ok((c, _)) if c == want => ok(json!({ "contentHash": h32(&c) })),
        Ok(_) => refuse(500, "store", "This computer's document store computed another commitment."),
        Err(DocError::Full { .. }) => full(store, hub),
        Err(e) => store_refusal(&e),
    }
}

/// A full store's refusal: how many documents it keeps, how many of them
/// no detail on the chain uses now (when the finalized state can be read),
/// which the sweep deletes a day after they stop being used, and what to
/// remove.
fn full(store: &DocStore, hub: Option<&Hub>) -> IdAnswer {
    let held = store.len();
    let views = hub.and_then(Hub::views);
    let idle =
        views.as_deref().map(|v| store.statements().iter().filter(|(d, _)| unused(&v.finalized.state, d)).count());
    let count = |n: usize| {
        let t = n.to_string();
        let mut out = String::new();
        for (i, c) in t.chars().enumerate() {
            if i > 0 && (t.len() - i).is_multiple_of(3) {
                out.push(',');
            }
            out.push(c);
        }
        out
    };
    let mut words = format!("This computer keeps {} documents, the most it keeps.", count(held));
    if let Some(n) = idle {
        let them = if n == 1 { "1 of them holds".to_string() } else { format!("{} of them hold", count(n)) };
        words.push(' ');
        words.push_str(&them);
        words.push_str(" words no detail uses now; it deletes those a day after they stop being used.");
    }
    words.push_str(" Remove a detail you no longer need, or try again tomorrow.");
    refuse(507, "store_full", &words)
}

/// Whether no record on the chain in `state` names the stored statement
/// document `d` any more: its identity's slot holds another commitment, or
/// none (removed, or its identity merged away). A profile document, or a
/// record that can't be read, counts as used.
pub fn unused(state: &State, d: &StoredDoc) -> bool {
    if d.kind != DocKind::Statement || !(1..=chain_tx::statements::SLOTS).contains(&d.slot) {
        return false;
    }
    let k = keys::statement(&d.identity, &chain_tx::statements::statement_id(&d.identity, d.slot));
    match typed::get::<typed::Statement, _>(state, &k) {
        Ok(st) => st.version == 0 || st.content_hash != statement_commitment(&d.nonce, &d.doc),
        Err(_) => false,
    }
}

/// The sweep: deletes each statement document of `store` that the
/// finalized state of `hub` no longer names ([`unused`]) and that was
/// written [`docs::SWEEP_AFTER`] or more before `now`. The ids deleted;
/// `None` while the hub has no state to read, so nothing is deleted
/// before the node knows the chain.
pub fn sweep(store: &DocStore, hub: &Hub, now: std::time::SystemTime) -> Option<Vec<DocId>> {
    let views = hub.views()?;
    store.sweep(now, docs::SWEEP_AFTER, |d| unused(&views.finalized.state, d)).ok()
}

/// The words for a `docCid` of another form.
const CID_FORM: &str = "The document's CID must be 0x01551220 and 64 hex digits.";

fn put_profile(store: &DocStore, views: Option<&Views>, body: &[u8]) -> IdAnswer {
    let m = match object(body) {
        Ok(m) => m,
        Err(a) => return a,
    };
    let bytes = match doc_bytes(store, &m) {
        Ok(b) => b,
        Err(a) => return a,
    };
    if bytes.len() > MAX_PROFILE_DOC {
        return refuse(
            413,
            "too_large",
            &format!(
                "The document is {} bytes, more than the {MAX_PROFILE_DOC} bytes an identity's document may have.",
                bytes.len()
            ),
        );
    }
    let d = match ProfileDoc::parse(&bytes) {
        Ok(d) => d,
        Err(why) => {
            return refuse(
                400,
                "not_a_document",
                &format!("That isn't an identity document this computer reads: {why}."),
            )
        }
    };
    let cid = docs::cid(&bytes);
    let given = match m.get("docCid") {
        None | Some(J::Null) => None,
        Some(J::String(s)) => match DocId::parse(s) {
            Ok(DocId::Cid(c)) => Some(c),
            _ => return refuse(400, "bad_request", CID_FORM),
        },
        Some(_) => return refuse(400, "bad_request", CID_FORM),
    };
    if given.is_some_and(|g| g != cid) {
        return refuse(400, "wrong_id", "That CID isn't this document's: its bytes give another.");
    }
    let Some(v) = views else {
        return refuse(
            503,
            "starting",
            "This computer has no final chain state yet to check the document's signature against. Try again in a \
             minute.",
        );
    };
    if let Err(why) = check_signature(v, &d, &bytes, &cid) {
        return refuse(422, "not_signed", &why);
    }
    match store.put_profile(&d.principal, &bytes) {
        Ok((c, _)) => ok(json!({ "docCid": h(&c) })),
        Err(e) => store_refusal(&e),
    }
}

fn id_of(id: &str) -> Result<DocId, IdAnswer> {
    DocId::parse(id).map_err(|why| refuse(400, "bad_request", &format!("{why}.")))
}

fn get(store: &DocStore, id: &str) -> IdAnswer {
    let id = match id_of(id) {
        Ok(i) => i,
        Err(a) => return a,
    };
    match store.get(&id) {
        Ok(Some(d)) => {
            let mut j = json!({ "kind": d.kind.name(), "doc": docs::base64_encode(&d.doc) });
            if d.kind == DocKind::Statement {
                j["nonce"] = json!(h32(&d.nonce));
            }
            ok(j)
        }
        Ok(None) => refuse(404, "not_found", "This computer doesn't keep that document."),
        Err(e) => store_refusal(&e),
    }
}

fn delete(store: &DocStore, id: &str) -> IdAnswer {
    let id = match id_of(id) {
        Ok(i) => i,
        Err(a) => return a,
    };
    match store.delete(&id) {
        Ok(true) => ok(json!({ "deleted": id.hex() })),
        Ok(false) => refuse(404, "not_found", "This computer doesn't keep that document."),
        Err(e) => store_refusal(&e),
    }
}

/// A ProfileDoc.v1 as read from its exact bytes: node-api's
/// reader, which the content fetch also keeps documents by.
pub use node_api::docs::ProfileDoc;

/// ProfileDoc.v1's schema string, node-api's.
pub const SCHEMA: &str = node_api::docs::PROFILE_DOC_SCHEMA;

/// The digest a profile document's signature is over (P37 4.2): EIP-712
/// in the "6529 Network" domain of `network_id`, primary type
/// [`PROFILE_DOCUMENT_TYPE`], `docHash` the keccak256 of the document's
/// bytes before `sig`'s length.
pub fn profile_document_digest(network_id: &B32, principal: &B32, version: u32, doc_hash: &B32) -> B32 {
    let msg = Abi::tagged(PROFILE_DOCUMENT_TYPE).bytes32(principal).uint(u128::from(version)).bytes32(doc_hash).hash();
    keccak256_parts(&[b"\x19\x01", &chain_tx::envelope::domain_separator(network_id), &msg])
}

/// The words of a signature that doesn't match its document.
const NOT_THIS_DOC: &str = "The signature doesn't match the document: it was changed after it was signed, or signed \
                            by another key.";

/// The words of a document no key of its identity signed.
const NOT_ITS_KEY: &str = "This document wasn't signed by a wallet of the identity, or by a key the identity lets \
                           change its details.";

/// Whether the finalized state of `v` accepts `d`'s signature (P37 4.2):
/// `sig` is CE `(uint8 keyType, bytes32 keyId, bytes signature)` over
/// [`profile_document_digest`].
///
/// - keyType 1: a 65-byte secp256k1 signature whose address is keyId's,
///   and that address a wallet bound to the identity; or, not bound, a
///   secp256k1 session key of the identity under a live grant that lists
///   PROFILE_REPLACE.
/// - keyType 2: an Ed25519 session key of the identity, ACTIVE, under a
///   live grant that lists PROFILE_REPLACE, its 64-byte signature
///   verified over the digest.
/// - No signature: only the identity's version 1 that the finalized state
///   names already, as an imported identity's is.
///
/// # Errors
///
/// Why not, in words.
pub fn check_signature(v: &Views, d: &ProfileDoc, bytes: &[u8], cid: &[u8]) -> Result<(), String> {
    let state = &v.finalized.state;
    let read = |e: chain_exec::ExecError| format!("This computer couldn't read its chain state: {e}.");
    if d.sig.is_empty() {
        let pf = typed::get::<Profile, _>(state, &keys::profile(&d.principal)).map_err(read)?;
        if d.version == 1 && pf.version == 1 && pf.doc_cid == cid {
            return Ok(());
        }
        return Err("This document isn't signed. Only an imported identity's first document comes unsigned.".into());
    }
    // a key type, a key ID, and the signature after its 4-byte length,
    // nothing more
    let shape = || "The document's signature isn't a key type, a key ID and a signature.".to_string();
    let (&key_type, rest) = d.sig.split_first().ok_or_else(shape)?;
    if rest.len() < 32 + 4 {
        return Err(shape());
    }
    let (key_id, rest) = rest.split_at(32);
    let key_id: B32 = key_id.try_into().map_err(|_| shape())?;
    let (n, signature) = rest.split_at(4);
    let n = u32::from_be_bytes(n.try_into().map_err(|_| shape())?);
    if signature.len() as u64 != u64::from(n) {
        return Err(shape());
    }
    let signature = signature.to_vec();
    let digest = profile_document_digest(&v.network_id, &d.principal, d.version, &keccak256(&bytes[..d.sig_at]));
    let wrong = || NOT_THIS_DOC.to_string();
    match key_type {
        1 => {
            let sig: &[u8; 65] = signature.as_slice().try_into().map_err(|_| wrong())?;
            let a = chain_tx::sig::recover_secp256k1(&digest, sig).map_err(|_| wrong())?;
            if address_word(&a) != key_id {
                return Err(wrong());
            }
            if chain_exec::policy::bound_to(state, &a).map_err(read)? == Some(d.principal) {
                return Ok(());
            }
            session_key(state, &d.principal, &key_id, 1, v.finalized.at.time_ms).map(|_| ())
        }
        2 => {
            let k = session_key(state, &d.principal, &key_id, 2, v.finalized.at.time_ms)?;
            let pk: [u8; 32] = k.public_key.as_slice().try_into().map_err(|_| NOT_ITS_KEY.to_string())?;
            let sig: &[u8; 64] = signature.as_slice().try_into().map_err(|_| wrong())?;
            chain_tx::sig::verify_ed25519(&pk, &digest, sig).map_err(|_| wrong())
        }
        _ => Err("The document's signature names a key type this computer doesn't know.".into()),
    }
}

/// `SessionKey[identity, keyId]` ACTIVE of `key_type`, its grant the
/// identity's KEY grant to it, live at `time_ms` and listing
/// PROFILE_REPLACE: the key, or [`NOT_ITS_KEY`].
fn session_key(state: &State, identity: &B32, key_id: &B32, key_type: u8, time_ms: u64) -> Result<SessionKey, String> {
    let read = |e: chain_exec::ExecError| format!("This computer couldn't read its chain state: {e}.");
    let k = typed::get::<SessionKey, _>(state, &keys::session_key(identity, key_id)).map_err(read)?;
    if k.status != SessionKey::ACTIVE || k.key_type != key_type {
        return Err(NOT_ITS_KEY.into());
    }
    let g = typed::get::<Capability, _>(state, &keys::capability(&k.grant_id)).map_err(read)?;
    let ours = g.grantor == *identity && g.grantee_kind == GRANTEE_KEY && g.grantee == *key_id;
    if !ours || !g.live_at(time_ms) || !g.ops.contains(&code::PROFILE_REPLACE) {
        return Err(NOT_ITS_KEY.into());
    }
    Ok(k)
}
