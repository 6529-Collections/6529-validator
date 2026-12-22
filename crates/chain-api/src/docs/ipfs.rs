//! An identity's profile document and pictures for the page, from IPFS
//! (node-api's `content`), beside the node's own document store.
//!
//! | Route | Answer |
//! | --- | --- |
//! | `GET docs/{cid}?principal=0x..` | `{ kind: "profile", doc, docCid, chainDocCid, refreshed, images: { picture, banner } }` |
//! | `GET media/{cid}` | the picture's bytes, its type by its first bytes |
//!
//! - **The document.** `{cid}` must be the one the finalized state names for
//!   `principal` now (`Profile[p].docCid`), else 404 `not_named`: the node
//!   fetches only what the chain names, never any CID a caller gives. The
//!   holder's own copy in the store is read first, then the cache; else it
//!   is asked for and the answer is 404 with the fetch's state as its code
//!   (`fetching`, `not_yet`, `off`; `off`, where nothing is fetched, says
//!   so, [`NOT_FETCHED`]). The fetch keeps only bytes that read in full
//!   as a ProfileDoc.v1. The document must name `principal` and carry
//!   `Profile[p].version`, else 422 `wrong` and the copy is dropped. Its
//!   signature is not read: the chain named its CID, and the CID is its
//!   bytes. A blocked document is 410 `blocked`.
//! - **A refreshed document.** Where the picture map has an entry for the
//!   chain's document, its use is on, and it names a refreshed document,
//!   that one is shown once it is held and checks: it reads whole, names
//!   `principal`, carries the same version, its `prev` is the chain
//!   document's CID and it has no signature. Until then, and if it fails,
//!   the chain's document is shown.
//! - **Its pictures.** `picture` is the shown document's `avatar` when that
//!   is a CID ([`node_api::content::parse_cid_text`]), else the map's picture
//!   when the entry's address is the document's ([`picture_of`]); `banner`
//!   is `banner1` when that is a CID. Each is `{ cid, state, source }` or
//!   `null`; `state` is the fetch's (`ready`, `fetching`, `not_yet`,
//!   `blocked`, `no_list`, `off`), and the page shows a picture only when it
//!   is `ready`. `source` is `document`, or `copy` for one the picture map
//!   gave.
//! - **The picture route** reads the cache only: a held picture, checked
//!   again, or 404; a blocked one is 410. It is read with the read rule,
//!   so the page's `<img>` shows it; it never fetches.
//! - **While waiting for a block list**, a picture has state `no_list`.
//!   The page draws the identity's colours until the picture is ready.

use chain_exec::typed::{self, Profile};
use chain_state::keys;
use chain_tx::hash::B32;
use node_api::chain::{IdAnswer, MediaAnswer};
use node_api::content::{parse_cid_hex, parse_cid_text, picture_of, Cid, Content, ImageType, Kind, State};
use node_api::docs::{self, DocId, DocStore};
use node_api::hex::h;
use serde_json::json;

use super::{ok, refuse, ProfileDoc};
use crate::api_mode::Hub;

#[cfg(test)]
mod tests;

/// What the page says while a document isn't held: on its way, or asked
/// for again after a wait.
pub const NOT_YET: &str = "These details aren't on this computer yet.";
/// What it says where nothing is fetched: `[content] enabled = false`, or
/// no gateway.
pub const NOT_FETCHED: &str = "This computer doesn't fetch identities' details.";
/// A blocked document's words.
pub const NOT_SHOWN: &str = "These details aren't shown.";
/// A blocked picture's words.
pub const PICTURE_NOT_SHOWN: &str = "This picture isn't shown.";
const NO_PICTURE: &str = "This computer doesn't keep that picture.";

/// `GET docs/{id}` with the read's query. With `principal` and a profile
/// document's CID, the document the chain names for that identity, from
/// the store, the cache or IPFS; anything else as the store answers it
/// ([`super::answer`]).
pub fn read(
    store: Option<&DocStore>,
    hub: Option<&Hub>,
    content: Option<&Content>,
    route: &str,
    query: &[(String, String)],
) -> IdAnswer {
    let principal = query.iter().find(|(k, _)| k == "principal").map(|(_, v)| v.as_str());
    let parts: Vec<&str> = route.split('/').collect();
    let (Some(p), ["docs", id]) = (principal, parts.as_slice()) else {
        return super::answer(store, hub, "GET", route, &[]);
    };
    let Ok(DocId::Cid(c)) = DocId::parse(id) else {
        return super::answer(store, hub, "GET", route, &[]);
    };
    let Ok(p) = node_api::hex::parse32(p) else {
        return refuse(400, "bad_request", "principal must be 0x and 64 hex digits.");
    };
    let Some(v) = hub.and_then(Hub::views) else {
        return refuse(503, "starting", "This computer has no final chain state yet. Try again in a minute.");
    };
    let pf = match typed::get::<Profile, _>(&v.finalized.state, &keys::profile(&p)) {
        Ok(pf) => pf,
        Err(e) => return refuse(500, "state", &format!("This computer couldn't read its chain state: {e}.")),
    };
    if pf.doc_cid.as_slice() != c.as_slice() {
        return refuse(404, "not_named", "The chain doesn't name that document for this identity now.");
    }
    shown(store, content, &p, pf.version, &c)
}

/// The document shown for `p`, whose finalized record names `c` at
/// `version`, and its pictures.
fn shown(store: Option<&DocStore>, content: Option<&Content>, p: &B32, version: u32, c: &Cid) -> IdAnswer {
    if content.is_some_and(|n| n.blocked(c)) {
        return refuse(410, "blocked", NOT_SHOWN);
    }
    let Some(bytes) = own_or_held(store, content, c) else {
        let state = content.map_or(State::Off, |n| n.want(c, Kind::Document));
        return refuse(404, state.name(), if state == State::Off { NOT_FETCHED } else { NOT_YET });
    };
    let d = match chain_document(&bytes, p, version) {
        Ok(d) => d,
        Err(why) => {
            if let Some(n) = content {
                n.refuse(c);
            }
            return refuse(422, "wrong", &why);
        }
    };
    let entry = content.filter(|n| n.copies()).and_then(|n| n.entry(c));
    let mut doc = (bytes, d, *c, false);
    if let (Some(n), Some(r)) = (content, entry.as_ref().and_then(|e| e.refreshed)) {
        if n.refreshed_on() && !n.blocked(&r) {
            match n.held(&r, Kind::Document) {
                Some(rb) => match refreshed_document(&rb, p, version, c) {
                    Ok(rd) => doc = (rb, rd, r, true),
                    Err(_) => n.refuse(&r),
                },
                None => {
                    n.want(&r, Kind::Document);
                }
            }
        }
    }
    let (bytes, d, cid, refreshed) = doc;
    let field = |k: &str| d.fields.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
    let avatar = field("avatar");
    let own_source = if refreshed { "copy" } else { "document" };
    let picture = match avatar.and_then(parse_cid_text) {
        Some(x) => Some((x, own_source)),
        None => picture_of(avatar, entry.as_ref()).map(|x| (x, "copy")),
    };
    let banner = field("banner1").and_then(parse_cid_text).map(|x| (x, own_source));
    let image = |(x, source): (Cid, &str)| {
        let state = content.map_or(State::Off, |n| n.want(&x, Kind::Image));
        json!({ "cid": h(&x), "state": state.name(), "source": source })
    };
    ok(json!({
        "kind": "profile",
        "doc": docs::base64_encode(&bytes),
        "docCid": h(&cid),
        "chainDocCid": h(c),
        "refreshed": refreshed,
        "images": { "picture": picture.map(image), "banner": banner.map(image) },
    }))
}

/// The holder's own copy of `c` from the store, else the cache's.
fn own_or_held(store: Option<&DocStore>, content: Option<&Content>, c: &Cid) -> Option<Vec<u8>> {
    if let Some(Ok(Some(d))) = store.map(|s| s.get(&DocId::Cid(*c))) {
        return Some(d.doc);
    }
    content.and_then(|n| n.held(c, Kind::Document))
}

/// The chain's document for `p` at `version`, or why not, in words.
fn chain_document(bytes: &[u8], p: &B32, version: u32) -> Result<ProfileDoc, String> {
    let d = ProfileDoc::parse(bytes)
        .map_err(|why| format!("That isn't an identity document this computer reads: {why}."))?;
    if d.principal != *p {
        return Err("That document is another identity's.".into());
    }
    if d.version != version {
        return Err(format!("That document is version {}, and the chain names version {version}.", d.version));
    }
    Ok(d)
}

/// A refreshed document for `p` at `version` made from `chain`'s document,
/// or why not.
fn refreshed_document(bytes: &[u8], p: &B32, version: u32, chain: &Cid) -> Result<ProfileDoc, String> {
    let d = chain_document(bytes, p, version)?;
    if d.prev.as_slice() != chain.as_slice() {
        return Err("It wasn't made from the document the chain names.".into());
    }
    if !d.sig.is_empty() {
        return Err("A refreshed document carries no signature.".into());
    }
    Ok(d)
}

/// `GET media/{id}`: a picture the node holds, checked again; 410 for a
/// blocked one, 404 for one it doesn't hold, and 404 `off` for every one
/// when the release has picture support off. It never fetches.
pub fn media(content: Option<&Content>, id: &str) -> MediaAnswer {
    let Some(c) = parse_cid_hex(id) else {
        return MediaAnswer::error(400, "bad_request", "A picture's id is 0x01551220 and 64 hex digits.");
    };
    let Some(n) = content else {
        return MediaAnswer::error(404, "not_found", NO_PICTURE);
    };
    if n.blocked(&c) {
        return MediaAnswer::error(410, "blocked", PICTURE_NOT_SHOWN);
    }
    if !n.pictures_fetched() {
        return MediaAnswer::error(404, "off", PICTURE_NOT_SHOWN);
    }
    match n.held(&c, Kind::Image) {
        Some(b) => {
            let content_type = ImageType::of(&b).map_or("application/octet-stream", ImageType::mime);
            MediaAnswer { status: 200, content_type, body: b }
        }
        None => MediaAnswer::error(404, "not_found", NO_PICTURE),
    }
}
