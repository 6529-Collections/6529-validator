//! An identity's document and pictures from made-up gateways: the
//! identities, documents, pictures and gateways here are all made up. The
//! hub's finalized state names P's document; Q is another identity.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chain_exec::typed::{self, Profile};
use chain_state::{keys, State};
use chain_tx::hash::B32;
use chain_tx::rules::Rules;
use chain_tx::schedule::{Entry, Schedule};
use node_api::content::{
    cid_text, gateway_url, BlockList, Cache, Content, Copied, Fetch, Files, Pictures, CACHE_BYTES,
};
use node_api::docs::{self as store, cid, DocStore, PROFILE_DOC_START};
use node_api::hex::h;
use serde_json::Value as J;

use super::*;
use crate::api_mode::{Hub, Point, Side, Views};
use crate::docs::SCHEMA;

const NID: B32 = [0x42; 32];
const T0: u64 = 1_800_000_000_000;
const NOW: u64 = T0 + 3_600_000;
const P: B32 = [0xa1; 32];
const Q: B32 = [0xb2; 32];
const GW: &str = "https://gw.example";
const ADDRESS: &str = "https://pictures.example/p/1.webp?d=1";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("chain-api-ipfs-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// A made-up PNG.
fn png(tail: &[u8]) -> Vec<u8> {
    let mut b = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    b.extend_from_slice(tail);
    b
}

/// A ProfileDoc.v1 of `p` at `version` after `prev`, with `fields` (in key
/// order) and the bytes `sig`.
fn encode(p: &B32, version: u32, prev: &[u8], fields: &[(&str, &str)], sig: &[u8]) -> Vec<u8> {
    fn put(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }
    let mut out = Vec::new();
    put(&mut out, SCHEMA.as_bytes());
    out.extend_from_slice(p);
    out.extend_from_slice(&version.to_be_bytes());
    put(&mut out, prev);
    out.extend_from_slice(&[0x77; 32]);
    out.extend_from_slice(&(fields.len() as u32).to_be_bytes());
    for (k, v) in fields {
        put(&mut out, k.as_bytes());
        put(&mut out, v.as_bytes());
    }
    put(&mut out, sig);
    out
}

/// A move document of P's, version 1, as the import wrote them: an
/// address for its picture, two banner colours and an About.
fn move_doc() -> Vec<u8> {
    let fields = [("avatar", ADDRESS), ("banner1", "#112233"), ("banner2", "#445566"), ("bio", "plain words")];
    encode(&P, 1, &[], &fields, &[])
}

/// A hub whose finalized state names `doc` for P at `version`.
fn hub_naming(doc: &[u8], version: u32) -> Arc<Hub> {
    let mut s = State::new();
    let pf = Profile { version, doc_cid: cid(doc).to_vec(), updated_height: 1 };
    typed::put(&mut s, &keys::profile(&P), &pf).unwrap();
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

/// A made-up gateway: the blocks it gives, and every URL asked.
#[derive(Clone, Default)]
struct Gateway {
    blocks: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Gateway {
    fn give(&self, bytes: &[u8]) {
        self.blocks.lock().unwrap().insert(gateway_url(GW, &cid(bytes)), bytes.to_vec());
    }
    fn asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
    fn fetch(&self) -> Fetch {
        let me = self.clone();
        Box::new(move |url: &str, _most: u64| {
            me.asked.lock().unwrap().push(url.to_string());
            me.blocks.lock().unwrap().get(url).cloned().ok_or_else(|| "HTTP status 404".to_string())
        })
    }
}

/// Files with no block list set, so pictures are shown, and the picture
/// map's entries used.
fn files() -> Files {
    Files {
        block_list: None,
        block_list_is_6529: false,
        pictures: None,
        network_id: NID,
        refreshed: true,
        copies: true,
    }
}

/// Content with the release defaults.
fn content(name: &str, g: &Gateway, files: Files) -> Content {
    Content::new(Cache::open(dir(name), CACHE_BYTES).unwrap(), vec![GW.to_string()], Some(g.fetch()), files)
}

/// The read of `doc`'s CID for `p`: its status and JSON.
fn read_doc(hub: &Hub, n: Option<&Content>, st: Option<&DocStore>, doc: &[u8], p: &B32) -> (u16, J) {
    let route = format!("docs/{}", h(&cid(doc)));
    let a = read(st, Some(hub), n, &route, &[("principal".to_string(), h(p))]);
    (a.status, serde_json::from_slice(&a.body).unwrap())
}

fn code_of(j: &J) -> &str {
    j["error"]["code"].as_str().unwrap_or("")
}

/// Every waiting fetch, done.
fn work(n: &Content) {
    while n.work_one() {}
}

#[test]
fn a_document_the_chain_names_is_fetched_checked_and_shown() {
    let doc = move_doc();
    let hub = hub_naming(&doc, 1);
    let g = Gateway::default();
    g.give(&doc);
    let n = content("named", &g, files());
    let (s, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    assert_eq!((s, code_of(&j)), (404, "fetching"), "{j}");
    assert_eq!(j["error"]["message"], NOT_YET);
    work(&n);
    let (s, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    assert_eq!(s, 200, "{j}");
    let d = &j["data"];
    assert_eq!(d["kind"], "profile");
    assert_eq!(store::base64_decode(d["doc"].as_str().unwrap()).unwrap(), doc);
    assert_eq!(d["docCid"], h(&cid(&doc)));
    assert_eq!(d["chainDocCid"], h(&cid(&doc)));
    assert_eq!(d["refreshed"], false);
    // an address is never fetched: no picture, and the banner's colours
    assert!(d["images"]["picture"].is_null() && d["images"]["banner"].is_null(), "{d}");
    assert_eq!(g.asked(), 1);
}

/// Must fail: a node that fetches whatever CID a read names, an open
/// proxy for any block.
#[test]
fn a_cid_the_chain_doesnt_name_is_never_fetched() {
    let doc = move_doc();
    let hub = hub_naming(&doc, 1);
    let g = Gateway::default();
    let other = encode(&P, 1, &[], &[("bio", "other words")], &[]);
    g.give(&other);
    let n = content("unnamed", &g, files());
    let (s, j) = read_doc(&hub, Some(&n), None, &other, &P);
    assert_eq!((s, code_of(&j)), (404, "not_named"));
    // nor for another identity, whose record names nothing
    let (s, j) = read_doc(&hub, Some(&n), None, &doc, &Q);
    assert_eq!((s, code_of(&j)), (404, "not_named"));
    work(&n);
    assert_eq!(g.asked(), 0);
}

/// Must fail: a node that shows a document whose bytes give the CID but
/// that is another identity's, or another version.
#[test]
fn a_document_of_another_identity_or_version_is_refused_and_dropped() {
    for (name, doc, version) in
        [("other-id", encode(&Q, 1, &[], &[("bio", "not P's")], &[]), 1), ("other-version", move_doc(), 2)]
    {
        let hub = hub_naming(&doc, version);
        let g = Gateway::default();
        g.give(&doc);
        let n = content(name, &g, files());
        read_doc(&hub, Some(&n), None, &doc, &P);
        work(&n);
        let (s, j) = read_doc(&hub, Some(&n), None, &doc, &P);
        assert_eq!((s, code_of(&j)), (422, "wrong"), "{name}: {j}");
        assert!(!n.cache().holds(&cid(&doc)), "{name}");
        // not asked for again at once
        let (s, j) = read_doc(&hub, Some(&n), None, &doc, &P);
        assert_eq!((s, code_of(&j)), (404, "not_yet"), "{name}: {j}");
    }
}

/// Must fail: a node that writes to disk whatever the chain names as a
/// document, or bytes that only start as one. A holder can name any CID as
/// the document; the gateway is asked, since a CID doesn't say what it
/// holds, but bytes that don't read in full as a ProfileDoc.v1 are dropped
/// before anything is written.
#[test]
fn bytes_that_arent_a_whole_document_are_never_written() {
    let pic = png(b"made-up picture");
    for (name, bytes) in [
        ("pic-as-doc", pic.clone()),
        // a document's first bytes, then a picture
        ("start-then-pic", [&PROFILE_DOC_START[..], &pic[..]].concat()),
        // it starts as a document does, and ends early
        ("cut-short", [&PROFILE_DOC_START[..], &b"cut short"[..]].concat()),
        // a whole document, then more
        ("doc-then-more", [&move_doc()[..], &b"!"[..]].concat()),
    ] {
        let hub = hub_naming(&bytes, 1);
        let g = Gateway::default();
        g.give(&bytes);
        let n = content(name, &g, files());
        let (s, j) = read_doc(&hub, Some(&n), None, &bytes, &P);
        assert_eq!((s, code_of(&j)), (404, "fetching"), "{name}: {j}");
        work(&n);
        assert_eq!(g.asked(), 1, "{name}");
        assert!(!n.cache().holds(&cid(&bytes)), "{name}");
        assert_eq!(std::fs::read_dir(n.cache().dir()).unwrap().count(), 0, "{name}");
        // what the page reads next: nothing held, nothing shown
        let (s, j) = read_doc(&hub, Some(&n), None, &bytes, &P);
        assert_eq!((s, code_of(&j)), (404, "not_yet"), "{name}: {j}");
        assert_eq!(std::fs::read_dir(n.cache().dir()).unwrap().count(), 0, "{name}");
    }
}

#[test]
fn the_holders_own_copy_is_read_without_fetching() {
    let doc = move_doc();
    let hub = hub_naming(&doc, 1);
    let st = DocStore::open(dir("own-store")).unwrap();
    st.put_profile(&P, &doc).unwrap();
    let g = Gateway::default();
    let n = content("own", &g, files());
    let (s, j) = read_doc(&hub, Some(&n), Some(&st), &doc, &P);
    assert_eq!(s, 200, "{j}");
    // and a node with no IPFS content reads it too
    let (s, _) = read_doc(&hub, None, Some(&st), &doc, &P);
    assert_eq!(s, 200);
    assert_eq!(g.asked(), 0);
}

#[test]
fn a_node_that_fetches_nothing_says_so() {
    let doc = move_doc();
    let hub = hub_naming(&doc, 1);
    let (s, j) = read_doc(&hub, None, None, &doc, &P);
    assert_eq!((s, code_of(&j)), (404, "off"));
    // nothing is coming, so it doesn't say "yet"
    assert_eq!(j["error"]["message"], NOT_FETCHED);
    let n = Content::new(Cache::open(dir("off"), CACHE_BYTES).unwrap(), vec![], None, files());
    let (s, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    assert_eq!((s, code_of(&j)), (404, "off"));
    assert_eq!(j["error"]["message"], NOT_FETCHED);
    // no gateway set
    let g = Gateway::default();
    let none = Content::new(Cache::open(dir("off-none"), CACHE_BYTES).unwrap(), vec![], Some(g.fetch()), files());
    let (s, j) = read_doc(&hub, Some(&none), None, &doc, &P);
    assert_eq!((s, code_of(&j), j["error"]["message"].as_str()), (404, "off", Some(NOT_FETCHED)));
    assert_eq!(g.asked(), 0);
}

#[test]
fn without_a_principal_the_read_is_the_stores() {
    let doc = move_doc();
    let hub = hub_naming(&doc, 1);
    let st = DocStore::open(dir("plain-store")).unwrap();
    let route = format!("docs/{}", h(&cid(&doc)));
    assert_eq!(read(Some(&st), Some(&hub), None, &route, &[]).status, 404);
    st.put_profile(&P, &doc).unwrap();
    assert_eq!(read(Some(&st), Some(&hub), None, &route, &[]).status, 200);
    let bad = [("principal".to_string(), "P".to_string())];
    assert_eq!(read(Some(&st), Some(&hub), None, &route, &bad).status, 400);
}

/// A document of P's own whose picture and banner are CIDs.
fn doc_with_pictures(picture: &[u8], banner: &[u8]) -> Vec<u8> {
    let (pc, bc) = (cid_text(&cid(picture)), cid_text(&cid(banner)));
    encode(&P, 1, &[], &[("avatar", &pc), ("banner1", &bc), ("banner2", "#445566")], &[])
}

#[test]
fn a_documents_pictures_are_fetched_checked_and_served() {
    let (pic, ban) = (png(b"made-up picture"), png(b"made-up banner"));
    let doc = doc_with_pictures(&pic, &ban);
    let hub = hub_naming(&doc, 1);
    let g = Gateway::default();
    for b in [&doc, &pic, &ban] {
        g.give(b);
    }
    let n = content("pictures", &g, files());
    read_doc(&hub, Some(&n), None, &doc, &P);
    work(&n);
    let (_, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    let im = &j["data"]["images"];
    assert_eq!(im["picture"]["cid"], h(&cid(&pic)));
    assert_eq!(im["picture"]["state"], "fetching");
    assert_eq!(im["picture"]["source"], "document");
    assert_eq!(im["banner"]["state"], "fetching");
    work(&n);
    let (_, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    let im = &j["data"]["images"];
    assert_eq!((im["picture"]["state"].as_str(), im["banner"]["state"].as_str()), (Some("ready"), Some("ready")));
    let m = media(Some(&n), &h(&cid(&pic)));
    assert_eq!((m.status, m.content_type), (200, "image/png"));
    assert_eq!(m.body, pic);
    // in upper case too
    assert_eq!(media(Some(&n), &h(&cid(&pic)).to_uppercase().replacen("0X", "0x", 1)).status, 200);
}

/// With pictures off, as in earlier releases, ask only for the document.
/// With pictures on and no list configured, fetch the images too.
#[test]
fn with_pictures_off_a_chain_named_picture_makes_no_gateway_request() {
    let (pic, ban) = (png(b"made-up picture"), png(b"made-up banner"));
    let doc = doc_with_pictures(&pic, &ban);
    let hub = hub_naming(&doc, 1);
    let g = Gateway::default();
    for b in [&doc, &pic, &ban] {
        g.give(b);
    }
    let n = content("shipped", &g, files()).without_pictures();
    for _ in 0..3 {
        read_doc(&hub, Some(&n), None, &doc, &P);
        work(&n);
    }
    assert_eq!(*g.asked.lock().unwrap(), vec![gateway_url(GW, &cid(&doc))], "the document only");
    let (s, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    assert_eq!(s, 200, "{j}");
    let im = &j["data"]["images"];
    assert_eq!((im["picture"]["state"].as_str(), im["banner"]["state"].as_str()), (Some("off"), Some("off")), "{j}");
    assert!(!n.pictures_fetched());
    for x in [&pic, &ban] {
        assert!(!n.cache().holds(&cid(x)));
        let m = media(Some(&n), &h(&cid(x)));
        let e: J = serde_json::from_slice(&m.body).unwrap();
        assert_eq!((m.status, code_of(&e)), (404, "off"));
        assert_eq!(e["error"]["message"], PICTURE_NOT_SHOWN);
    }
    // with the release defaults: the same document's pictures are fetched
    let on = content("shipped-on", &g, files());
    for _ in 0..3 {
        read_doc(&hub, Some(&on), None, &doc, &P);
        work(&on);
    }
    assert!(g.asked.lock().unwrap().contains(&gateway_url(GW, &cid(&pic))));
    assert_eq!(media(Some(&on), &h(&cid(&pic))).status, 200);
}

/// Must fail: a picture served from the cache after the block list names
/// it, or a picture route that fetches.
#[test]
fn a_blocked_picture_or_document_is_never_served() {
    let (pic, ban) = (png(b"made-up picture"), png(b"made-up banner"));
    let doc = doc_with_pictures(&pic, &ban);
    let hub = hub_naming(&doc, 1);
    let g = Gateway::default();
    for b in [&doc, &pic, &ban] {
        g.give(b);
    }
    let n = content("blocked", &g, files());
    read_doc(&hub, Some(&n), None, &doc, &P);
    work(&n);
    read_doc(&hub, Some(&n), None, &doc, &P);
    work(&n);
    n.set_block_list(BlockList::new([node_api::content::digest(&cid(&pic))]));
    let m = media(Some(&n), &h(&cid(&pic)));
    assert_eq!(m.status, 410);
    let j: J = serde_json::from_slice(&m.body).unwrap();
    assert_eq!(j["error"]["message"], PICTURE_NOT_SHOWN);
    let (_, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    assert_eq!(j["data"]["images"]["picture"]["state"], "blocked");
    assert_eq!(j["data"]["images"]["banner"]["state"], "ready");
    // the picture route never fetches
    let asked = g.asked();
    let unheld = png(b"never asked for");
    assert_eq!(media(Some(&n), &h(&cid(&unheld))).status, 404);
    work(&n);
    assert_eq!(g.asked(), asked);
    // a blocked document
    n.set_block_list(BlockList::new([node_api::content::digest(&cid(&doc))]));
    let (s, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    assert_eq!((s, code_of(&j)), (410, "blocked"));
    assert_eq!(j["error"]["message"], NOT_SHOWN);
    assert_eq!(media(Some(&n), "0x1234").status, 400);
    assert_eq!(media(None, &h(&cid(&pic))).status, 404);
}

/// With 6529's list set and none delivered yet: the document shows, its
/// pictures don't, and nothing is wrong.
#[test]
fn with_no_block_list_held_the_document_shows_and_its_pictures_wait() {
    let (pic, ban) = (png(b"made-up picture"), png(b"made-up banner"));
    let doc = doc_with_pictures(&pic, &ban);
    let hub = hub_naming(&doc, 1);
    let g = Gateway::default();
    for b in [&doc, &pic, &ban] {
        g.give(b);
    }
    let d = dir("nolist-files");
    let f = Files {
        block_list: Some(d.join("block-list")),
        block_list_is_6529: true,
        pictures: Some(d.join("pictures")),
        copies: false,
        ..files()
    };
    let n = content("nolist", &g, f);
    assert!(n.reload().is_empty());
    read_doc(&hub, Some(&n), None, &doc, &P);
    work(&n);
    let (s, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    assert_eq!(s, 200, "{j}");
    assert_eq!(j["data"]["images"]["picture"]["state"], "no_list");
    work(&n);
    assert_eq!(g.asked(), 1, "the document only");
    assert_eq!(media(Some(&n), &h(&cid(&pic))).status, 404);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("block-list"), b"version: 1\nname: 6529\nsequence: 1\n---\n").unwrap();
    assert!(n.reload().is_empty());
    read_doc(&hub, Some(&n), None, &doc, &P);
    work(&n);
    let (_, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    for (label, bytes) in [("picture", &pic), ("banner", &ban)] {
        assert_eq!(j["data"]["images"][label]["state"], "ready");
        assert_eq!(media(Some(&n), &h(&cid(bytes))).status, 200);
    }
}

#[test]
fn the_maps_picture_counts_for_the_exact_address_while_the_chain_names_the_document() {
    let doc = move_doc();
    let hub = hub_naming(&doc, 1);
    let pic = png(b"a made-up copied picture");
    let g = Gateway::default();
    g.give(&doc);
    g.give(&pic);
    let n = content("map", &g, files());
    let entry = |avatar: &str| Copied { avatar: Some(avatar.into()), picture: Some(cid(&pic)), refreshed: None };
    n.set_pictures(Pictures::new([(cid(&doc), entry(ADDRESS))]));
    read_doc(&hub, Some(&n), None, &doc, &P);
    work(&n);
    let (_, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    let p = &j["data"]["images"]["picture"];
    assert_eq!((p["cid"].as_str(), p["source"].as_str()), (Some(h(&cid(&pic)).as_str()), Some("copy")), "{j}");
    // another address, byte for byte: none
    n.set_pictures(Pictures::new([(cid(&doc), entry("https://pictures.example/p/1.webp?d=2"))]));
    let (_, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    assert!(j["data"]["images"]["picture"].is_null());
    // the holder's next document: the entry no longer counts
    n.set_pictures(Pictures::new([(cid(&doc), entry(ADDRESS))]));
    let next = encode(&P, 2, &[], &[("avatar", ADDRESS)], &[1]);
    let hub2 = hub_naming(&next, 2);
    g.give(&next);
    read_doc(&hub2, Some(&n), None, &next, &P);
    work(&n);
    let (s, j) = read_doc(&hub2, Some(&n), None, &next, &P);
    assert_eq!(s, 200, "{j}");
    assert!(j["data"]["images"]["picture"].is_null());
}

/// Must fail: the map's entries used while they are turned off.
#[test]
fn with_the_maps_entries_off_only_the_chains_document_shows() {
    let doc = move_doc();
    let hub = hub_naming(&doc, 1);
    let pic = png(b"a made-up copied picture");
    let fresh = encode(&P, 1, &cid(&doc), &[("bio", "newer words")], &[]);
    let g = Gateway::default();
    for b in [&doc, &pic, &fresh] {
        g.give(b);
    }
    let n = content("map-off", &g, Files { copies: false, ..files() });
    let e = Copied { avatar: Some(ADDRESS.into()), picture: Some(cid(&pic)), refreshed: Some(cid(&fresh)) };
    n.set_pictures(Pictures::new([(cid(&doc), e)]));
    for _ in 0..3 {
        read_doc(&hub, Some(&n), None, &doc, &P);
        work(&n);
    }
    let (_, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    assert_eq!(j["data"]["refreshed"], false);
    assert!(j["data"]["images"]["picture"].is_null());
    assert_eq!(g.asked(), 1, "the chain's document only");
}

#[test]
fn a_refreshed_document_is_shown_once_held_and_checked() {
    let doc = move_doc();
    let hub = hub_naming(&doc, 1);
    let fields: &[(&str, &str)] = &[("banner1", "#010203"), ("banner2", "#040506"), ("bio", "newer words")];
    let fresh = encode(&P, 1, &cid(&doc), fields, &[]);
    let g = Gateway::default();
    g.give(&doc);
    g.give(&fresh);
    let n = content("refreshed", &g, files());
    let e = Copied { avatar: None, picture: None, refreshed: Some(cid(&fresh)) };
    n.set_pictures(Pictures::new([(cid(&doc), e.clone())]));
    read_doc(&hub, Some(&n), None, &doc, &P);
    work(&n);
    // the chain's document while the refreshed one is fetched
    let (_, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    assert_eq!(j["data"]["refreshed"], false);
    work(&n);
    let (_, j) = read_doc(&hub, Some(&n), None, &doc, &P);
    let d = &j["data"];
    assert_eq!(d["refreshed"], true, "{d}");
    assert_eq!(d["docCid"], h(&cid(&fresh)));
    assert_eq!(d["chainDocCid"], h(&cid(&doc)));
    assert_eq!(store::base64_decode(d["doc"].as_str().unwrap()).unwrap(), fresh);
    // turned off: the chain's
    let off = content("refreshed-off", &g, Files { refreshed: false, ..files() });
    off.set_pictures(Pictures::new([(cid(&doc), e)]));
    for _ in 0..2 {
        read_doc(&hub, Some(&off), None, &doc, &P);
        work(&off);
    }
    let (_, j) = read_doc(&hub, Some(&off), None, &doc, &P);
    assert_eq!(j["data"]["refreshed"], false);
}

/// Must fail: a refreshed document taken without each of its checks.
#[test]
fn a_refreshed_document_that_fails_a_check_is_never_shown() {
    let doc = move_doc();
    let hub = hub_naming(&doc, 1);
    let fields: &[(&str, &str)] = &[("bio", "newer words")];
    for (name, fresh) in [
        ("signed", encode(&P, 1, &cid(&doc), fields, &[1, 2, 3])),
        ("other-prev", encode(&P, 1, &cid(b"another"), fields, &[])),
        ("no-prev", encode(&P, 1, &[], fields, &[])),
        ("other-version", encode(&P, 2, &cid(&doc), fields, &[])),
        ("other-identity", encode(&Q, 1, &cid(&doc), fields, &[])),
    ] {
        let g = Gateway::default();
        g.give(&doc);
        g.give(&fresh);
        let n = content(&format!("fresh-{name}"), &g, files());
        let e = Copied { avatar: None, picture: None, refreshed: Some(cid(&fresh)) };
        n.set_pictures(Pictures::new([(cid(&doc), e)]));
        for _ in 0..3 {
            read_doc(&hub, Some(&n), None, &doc, &P);
            work(&n);
        }
        let (s, j) = read_doc(&hub, Some(&n), None, &doc, &P);
        assert_eq!(s, 200, "{name}");
        assert_eq!(j["data"]["refreshed"], false, "{name}");
        assert_eq!(j["data"]["docCid"], h(&cid(&doc)), "{name}");
    }
}
