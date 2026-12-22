//! The node's IPFS content: CIDs in IPFS's text form, the gateway request,
//! the picture types, the cache, the fetch over made-up gateways, the
//! block list and the picture map. Every gateway, picture and document
//! here is made up.

use super::*;
use std::collections::HashMap;

use crate::docs::PROFILE_DOC_START;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("node-api-content-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// A made-up PNG: the type's first bytes, then `tail`.
fn png(tail: &[u8]) -> Vec<u8> {
    let mut b = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    b.extend_from_slice(tail);
    b
}

/// A made-up ProfileDoc.v1 whose one field, its About, is `bio`. Nothing
/// here checks its signature.
fn doc(bio: &str) -> Vec<u8> {
    doc_of(&[("bio".to_string(), bio.to_string())])
}

/// A made-up ProfileDoc.v1 of a made-up identity with `fields`, in key
/// order, and no signature.
fn doc_of(fields: &[(String, String)]) -> Vec<u8> {
    fn put(b: &mut Vec<u8>, s: &[u8]) {
        b.extend_from_slice(&(s.len() as u32).to_be_bytes());
        b.extend_from_slice(s);
    }
    let mut b = PROFILE_DOC_START.to_vec();
    b.extend_from_slice(&[0xa1; 32]);
    b.extend_from_slice(&1u32.to_be_bytes());
    put(&mut b, b"");
    b.extend_from_slice(&[0x5c; 32]);
    b.extend_from_slice(&(fields.len() as u32).to_be_bytes());
    for (k, v) in fields {
        put(&mut b, k.as_bytes());
        put(&mut b, v.as_bytes());
    }
    put(&mut b, b"");
    b
}

/// A made-up document of exactly `n` bytes: fields "f000", "f001", ... of
/// 'a's, each value at most 65,536 bytes, a document's most.
fn doc_sized(n: usize) -> Vec<u8> {
    let mut left = n - doc_of(&[]).len();
    let mut fields = Vec::new();
    while left > 0 {
        // a field is its 4-byte key and its value, each after a 4-byte length
        let v = (left - 12).min(65_536);
        fields.push((format!("f{:03}", fields.len()), "a".repeat(v)));
        left -= 12 + v;
    }
    doc_of(&fields)
}

const GW_A: &str = "https://gw-a.example";
const GW_B: &str = "https://gw-b.example";

/// What each URL answers.
type Answers = HashMap<String, Result<Vec<u8>, String>>;

/// Made-up gateways: what each URL answers, and every URL asked, in order.
#[derive(Clone, Default)]
struct Gateways {
    answers: Arc<Mutex<Answers>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Gateways {
    fn answer(&self, gateway: &str, c: &Cid, a: Result<Vec<u8>, String>) {
        self.answers.lock().unwrap().insert(gateway_url(gateway, c), a);
    }
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
    fn fetch(&self) -> Fetch {
        let me = self.clone();
        Box::new(move |url: &str, most: u64| {
            me.asked.lock().unwrap().push(url.to_string());
            let a = me.answers.lock().unwrap().get(url).cloned().unwrap_or_else(|| Err("HTTP status 404".into()));
            match a {
                Ok(b) if b.len() as u64 > most => Err(format!("body larger than {most} bytes")),
                other => other,
            }
        })
    }
}

/// Content with the release defaults.
fn content(name: &str, g: &Gateways, files: Files) -> Content {
    let cache = Cache::open(dir(name), CACHE_BYTES).unwrap();
    Content::new(cache, vec![GW_A.to_string(), GW_B.to_string()], Some(g.fetch()), files)
}

/// Files with the block list turned off: pictures are shown.
fn no_list() -> Files {
    Files {
        block_list: None,
        block_list_is_6529: false,
        pictures: None,
        network_id: [0x0d; 32],
        refreshed: true,
        copies: true,
    }
}

#[test]
fn a_cid_in_ipfs_text_form_and_back() {
    // IPFS's own CID of the empty block (raw, sha2-256), and one more.
    let empty = cid(b"");
    assert_eq!(cid_text(&empty), "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku");
    let other = cid(b"made-up picture");
    assert_eq!(cid_text(&other), "bafkreih5ldgvwgplvrgmr5iqzrwjbhd2uvdyvcjli6seji2tp6c6knfj5m");
    for c in [empty, other, cid(&png(b"x"))] {
        assert_eq!(parse_cid_text(&cid_text(&c)), Some(c));
        assert_eq!(parse_cid_hex(&crate::hex::h(&c)), Some(c));
    }
}

/// Must fail: a parser that takes anything base32, or a URL.
#[test]
fn only_a_raw_sha256_cid_in_lower_case_reads() {
    let good = cid_text(&cid(b"made-up picture"));
    for bad in [
        String::new(),
        "b".to_string(),
        good.to_uppercase(),
        good[1..].to_string(),
        format!("{good}a"),
        good[..good.len() - 1].to_string(),
        "https://pictures.example/p.png".to_string(),
        // a CIDv1 of dag-pb (bafybei...), another codec
        "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi".to_string(),
    ] {
        assert_eq!(parse_cid_text(&bad), None, "{bad:?}");
    }
    assert_eq!(parse_cid_hex("0x0170122000"), None);
    assert_eq!(parse_cid_hex(&format!("0x01701220{}", "ab".repeat(32))), None);
}

#[test]
fn the_gateway_request_is_the_trustless_raw_form() {
    let c = cid(b"");
    let want = format!("https://gw-a.example/ipfs/{}?format=raw", cid_text(&c));
    assert_eq!(gateway_url("https://gw-a.example/", &c), want);
    assert_eq!(gateway_url(GW_A, &c), format!("{GW_A}/ipfs/{}?format=raw", cid_text(&c)));
}

#[test]
fn no_default_gateway_is_6529s() {
    for g in DEFAULT_GATEWAYS {
        assert!(g.starts_with("https://"), "{g}");
        assert!(!g.contains("6529"), "{g}");
    }
}

#[test]
fn a_picture_is_png_jpeg_webp_or_gif_by_its_first_bytes() {
    assert_eq!(ImageType::of(&png(b"")), Some(ImageType::Png));
    assert_eq!(ImageType::of(&[0xff, 0xd8, 0xff, 0xe0]), Some(ImageType::Jpeg));
    assert_eq!(ImageType::of(b"RIFF\x10\0\0\0WEBPVP8 "), Some(ImageType::Webp));
    assert_eq!(ImageType::of(b"GIF89a.."), Some(ImageType::Gif));
    assert_eq!(ImageType::of(b"GIF87a.."), Some(ImageType::Gif));
    for bad in [&b"<svg xmlns='x'/>"[..], b"RIFF\x10\0\0\0WAVE", b"", b"\x89PN"] {
        assert_eq!(ImageType::of(bad), None);
    }
    assert_eq!(ImageType::Webp.mime(), "image/webp");
    assert!(Kind::Image.takes(&png(&vec![0; MAX_IMAGE_BYTES - 8])));
    assert!(!Kind::Image.takes(&png(&vec![0; MAX_IMAGE_BYTES - 7])));
    assert!(!Kind::Image.takes(b"<svg/>"));
    let most = doc_sized(MAX_DOCUMENT_BYTES);
    assert_eq!(most.len(), MAX_DOCUMENT_BYTES);
    assert!(Kind::Document.takes(&most));
    assert!(!Kind::Document.takes(&doc_sized(MAX_DOCUMENT_BYTES + 1)));
    assert!(!Kind::Document.takes(b""));
}

/// Must fail: a fetch that keeps any bytes the chain names as a document,
/// or bytes that only start as one. A document is only bytes that read in
/// full as a ProfileDoc.v1: a picture named as one, or a picture behind a
/// document's first bytes, is dropped before anything is written.
#[test]
fn a_document_is_only_bytes_that_read_as_one() {
    assert_eq!(PROFILE_DOC_START[..], b"\0\0\0\x126529.ProfileDoc.v1"[..]);
    let whole = doc("made up");
    assert!(Kind::Document.takes(&whole));
    let pic = png(b"made-up picture");
    let start_then_pic = [&PROFILE_DOC_START[..], &pic[..]].concat();
    for bad in [
        pic.clone(),
        vec![1; MAX_DOCUMENT_BYTES],
        PROFILE_DOC_START.to_vec(),
        start_then_pic.clone(),
        whole[..whole.len() - 1].to_vec(),
        [&whole[..], &b"!"[..]].concat(),
        [&b"\0\0\0\x126529.ProfileDoc.v2"[..], &whole[PROFILE_DOC_START.len()..]].concat(),
    ] {
        assert!(!Kind::Document.takes(&bad), "{bad:?}");
    }
    for (name, bytes) in [("doc-pic", pic), ("doc-start-pic", start_then_pic)] {
        let g = Gateways::default();
        g.answer(GW_A, &cid(&bytes), Ok(bytes.clone()));
        g.answer(GW_B, &cid(&bytes), Ok(bytes.clone()));
        let n = content(name, &g, no_list());
        assert_eq!(n.want(&cid(&bytes), Kind::Document), State::Fetching, "{name}");
        assert!(n.work_one(), "{name}");
        assert_eq!(g.asked().len(), 2, "{name}: both gateways asked: {:?}", g.asked());
        assert!(!n.cache().holds(&cid(&bytes)), "{name}");
        assert_eq!(std::fs::read_dir(n.cache().dir()).unwrap().count(), 0, "{name}");
        assert_eq!(n.held(&cid(&bytes), Kind::Document), None, "{name}");
    }
}

/// Must fail: built-in gateways that are all one server. On 2026-12-12
/// dweb.link sent a raw read on to the first gateway and ipfs.io
/// redirected it too, so one server down stopped all three. The list holds
/// another, second, and it gives the block in the same item's turn when the
/// first answers that its server is down.
#[test]
fn the_built_in_gateways_are_not_one_origin() {
    const ONE_SERVER: [&str; 3] = ["https://trustless-gateway.link", "https://ipfs.io", "https://dweb.link"];
    assert!(DEFAULT_GATEWAYS.iter().all(|g| g.starts_with("https://")), "{DEFAULT_GATEWAYS:?}");
    assert_eq!(DEFAULT_GATEWAYS[0], ONE_SERVER[0]);
    assert!(!ONE_SERVER.contains(&DEFAULT_GATEWAYS[1]), "{DEFAULT_GATEWAYS:?}");
    assert_eq!(DEFAULT_GATEWAYS[1], "https://ipfs.filebase.io");
    let block = doc("made up");
    let c = cid(&block);
    let g = Gateways::default();
    g.answer(DEFAULT_GATEWAYS[0], &c, Err("HTTP status 521".into()));
    g.answer(DEFAULT_GATEWAYS[1], &c, Ok(block.clone()));
    let gateways = DEFAULT_GATEWAYS.iter().map(|g| (*g).to_string()).collect();
    let n = Content::new(Cache::open(dir("one-origin"), CACHE_BYTES).unwrap(), gateways, Some(g.fetch()), no_list());
    assert_eq!(n.want(&c, Kind::Document), State::Fetching);
    assert!(n.work_one());
    assert_eq!(g.asked(), vec![gateway_url(DEFAULT_GATEWAYS[0], &c), gateway_url(DEFAULT_GATEWAYS[1], &c)]);
    assert_eq!(n.held(&c, Kind::Document), Some(block));
}

/// Must fail: an item's time that ends before the last built-in gateway
/// has had its own. Whichever gateway an item starts at, every one of them
/// gets its whole time, the last too when all the others stall.
#[test]
fn an_items_time_holds_every_built_in_gateways_time() {
    let n = u32::try_from(DEFAULT_GATEWAYS.len()).unwrap();
    assert!(GATEWAY_TIMEOUT * n <= ITEM_TIMEOUT, "{GATEWAY_TIMEOUT:?} x {n} > {ITEM_TIMEOUT:?}");
}

#[test]
fn the_cache_keeps_checked_blocks_and_the_least_recently_used_go_first() {
    let d = dir("cache");
    let (a, b, c) = (png(b"a"), png(b"bb"), png(b"ccc"));
    // room for a and c, not for all three
    let size = (a.len() + c.len()) as u64;
    let cache = Cache::open(&d, size).unwrap();
    // bytes of another CID are refused
    assert!(cache.put(&cid(&a), &b).is_err());
    cache.put(&cid(&a), &a).unwrap();
    cache.put(&cid(&b), &b).unwrap();
    assert_eq!(cache.bytes(), (a.len() + b.len()) as u64);
    // a is used, so b is the least recently used when c comes
    assert_eq!(cache.get(&cid(&a)), Some(a.clone()));
    cache.put(&cid(&c), &c).unwrap();
    assert!(cache.holds(&cid(&a)) && cache.holds(&cid(&c)) && !cache.holds(&cid(&b)));
    assert!(cache.bytes() <= size);
    // opened again, it holds what it held
    let again = Cache::open(&d, size).unwrap();
    assert_eq!(again.get(&cid(&c)), Some(c.clone()));
    assert_eq!(again.len(), 2);
}

/// Must fail: a cache that serves a file without checking it again.
#[test]
fn a_changed_file_in_the_cache_is_never_served() {
    let d = dir("changed");
    let a = png(b"a");
    let cache = Cache::open(&d, CACHE_BYTES).unwrap();
    cache.put(&cid(&a), &a).unwrap();
    std::fs::write(d.join(file_name(&cid(&a))), png(b"not a")).unwrap();
    assert_eq!(cache.get(&cid(&a)), None);
    assert!(!cache.holds(&cid(&a)));
    // a write a crash cut short is removed when the cache opens
    std::fs::write(d.join(format!("{}{TMP}", file_name(&cid(&a)))), b"half").unwrap();
    let _ = Cache::open(&d, CACHE_BYTES).unwrap();
    assert!(!d.join(format!("{}{TMP}", file_name(&cid(&a)))).exists());
}

/// With pictures off, as in earlier releases, ask only for the document.
/// With pictures on and no list configured, fetch the images too.
#[test]
fn with_pictures_off_a_picture_makes_no_gateway_request_and_nothing_is_kept() {
    let g = Gateways::default();
    let pic = png(b"made-up picture");
    let doc = doc("made up");
    for b in [&pic, &doc] {
        g.answer(GW_A, &cid(b), Ok(b.clone()));
        g.answer(GW_B, &cid(b), Ok(b.clone()));
    }
    let n = content("shipped", &g, no_list()).without_pictures();
    let state = n.want(&cid(&pic), Kind::Image);
    let worked = n.work_one();
    let fetched = n.fetch_one(&cid(&pic), Kind::Image);
    assert!(g.asked().is_empty(), "no gateway request: {:?}", g.asked());
    assert_eq!((state, worked), (State::Off, false));
    assert!(fetched.is_err());
    assert!(!n.pictures_fetched() && !n.pictures_shown());
    // bytes put in the cache by hand are never given as a picture
    n.cache().put(&cid(&pic), &pic).unwrap();
    assert_eq!(n.held(&cid(&pic), Kind::Image), None);
    assert_eq!(n.want(&cid(&pic), Kind::Image), State::Off);
    // a document is fetched
    assert_eq!(n.want(&cid(&doc), Kind::Document), State::Fetching);
    assert!(n.work_one());
    assert_eq!(n.held(&cid(&doc), Kind::Document), Some(doc));
    let text = cid_text(&cid(&pic));
    assert!(g.asked().iter().all(|u| !u.contains(&text)), "{:?}", g.asked());
    assert_eq!(g.asked().len(), 1, "the document only");
    // with the release defaults: the picture is fetched
    let on = content("shipped-on", &g, no_list());
    assert_eq!(on.want(&cid(&pic), Kind::Image), State::Fetching);
    assert!(on.work_one());
    assert!(g.asked().iter().any(|u| u.contains(&text)));
    assert_eq!(on.held(&cid(&pic), Kind::Image), Some(pic));
}

#[test]
fn a_picture_is_fetched_from_a_gateway_checked_and_kept() {
    let g = Gateways::default();
    let pic = png(b"made-up picture");
    let c = cid(&pic);
    g.answer(GW_A, &c, Ok(pic.clone()));
    g.answer(GW_B, &c, Ok(pic.clone()));
    let n = content("fetch", &g, no_list());
    assert_eq!(n.held(&c, Kind::Image), None);
    assert_eq!(n.want(&c, Kind::Image), State::Fetching);
    // asked once, not twice
    assert_eq!(n.want(&c, Kind::Image), State::Fetching);
    assert!(n.work_one());
    assert!(!n.work_one());
    assert_eq!(g.asked().len(), 1);
    assert_eq!(n.want(&c, Kind::Image), State::Held);
    assert_eq!(n.held(&c, Kind::Image), Some(pic));
}

/// Must fail: a fetch that keeps a gateway's bytes without checking them
/// against the CID.
#[test]
fn bytes_that_arent_the_cids_are_dropped_and_the_next_gateway_is_asked() {
    let g = Gateways::default();
    let pic = png(b"made-up picture");
    let c = cid(&pic);
    g.answer(GW_A, &c, Ok(png(b"another picture")));
    g.answer(GW_B, &c, Ok(png(b"another picture")));
    let n = content("wrong", &g, no_list());
    assert_eq!(n.want(&c, Kind::Image), State::Fetching);
    n.work_one();
    assert_eq!(g.asked().len(), 2, "both gateways asked");
    assert_eq!(n.held(&c, Kind::Image), None);
    assert!(n.cache().is_empty());
    // no gateway gave it: not asked again for a while
    assert_eq!(n.want(&c, Kind::Image), State::NotYet);
    n.work_one();
    assert_eq!(g.asked().len(), 2);
    // one gateway with the right bytes is enough
    let g2 = Gateways::default();
    g2.answer(GW_A, &c, Err("timed out".into()));
    g2.answer(GW_B, &c, Ok(pic.clone()));
    let n2 = content("wrong2", &g2, no_list());
    n2.want(&c, Kind::Image);
    n2.work_one();
    assert_eq!(n2.held(&c, Kind::Image), Some(pic));
}

/// Must fail: a picture kept for its CID alone, whatever it is.
#[test]
fn a_picture_of_a_type_not_shown_or_too_large_is_never_kept() {
    let g = Gateways::default();
    let svg = b"<svg xmlns='x'><script/></svg>".to_vec();
    let big = png(&vec![7; MAX_IMAGE_BYTES]);
    for b in [&svg, &big] {
        g.answer(GW_A, &cid(b), Ok(b.clone()));
        g.answer(GW_B, &cid(b), Ok(b.clone()));
    }
    let n = content("type", &g, no_list());
    for b in [&svg, &big] {
        n.want(&cid(b), Kind::Image);
        n.work_one();
        assert_eq!(n.held(&cid(b), Kind::Image), None);
    }
    assert!(n.cache().is_empty());
}

/// Must fail: a block list checked only when serving, after the fetch.
#[test]
fn a_blocked_cid_is_never_fetched_kept_or_served() {
    let g = Gateways::default();
    let pic = png(b"made-up picture");
    let c = cid(&pic);
    g.answer(GW_A, &c, Ok(pic.clone()));
    g.answer(GW_B, &c, Ok(pic.clone()));
    let n = content("blocked", &g, no_list());
    n.want(&c, Kind::Image);
    n.work_one();
    assert_eq!(n.held(&c, Kind::Image), Some(pic.clone()));
    // the list arrives: the copy is deleted, and nothing is asked again
    n.set_block_list(BlockList::new([digest(&c)]));
    assert!(!n.cache().holds(&c));
    assert_eq!(n.held(&c, Kind::Image), None);
    assert_eq!(n.want(&c, Kind::Image), State::Blocked);
    let asked = g.asked().len();
    assert!(!n.work_one());
    assert_eq!(g.asked().len(), asked);
    // blocked by digest, whatever the codec: a dag-pb CID of the same digest
    let mut pb = c;
    pb[1] = 0x70;
    assert!(BlockList::new([digest(&pb)]).contains(&c));
}

#[test]
fn with_no_fetch_or_no_gateway_nothing_is_fetched() {
    let cache = Cache::open(dir("off"), CACHE_BYTES).unwrap();
    let n = Content::new(cache, vec![], None, no_list());
    assert_eq!(n.want(&cid(b"x"), Kind::Document), State::Off);
    assert!(n.fetch_one(&cid(b"x"), Kind::Document).is_err());
    let g = Gateways::default();
    let cache = Cache::open(dir("off2"), CACHE_BYTES).unwrap();
    let n = Content::new(cache, vec![], Some(g.fetch()), no_list());
    assert_eq!(n.want(&cid(b"x"), Kind::Document), State::Off);
    assert!(g.asked().is_empty());
}

/// The release check hasn't delivered a block list or a picture map, in a
/// test build with pictures on. Nothing is wrong, the node says once that
/// it has no list yet, documents are fetched, and no picture is. Must
/// fail: a node that shows pictures before the list the setting names is
/// held.
#[test]
fn with_no_list_or_map_delivered_documents_show_and_pictures_wait() {
    let d = dir("absent");
    let files = Files {
        block_list: Some(d.join("content").join("block-list")),
        block_list_is_6529: true,
        pictures: Some(d.join("content").join("pictures")),
        network_id: [0x0d; 32],
        refreshed: true,
        copies: false,
    };
    let g = Gateways::default();
    let doc = doc("made up");
    g.answer(GW_A, &cid(&doc), Ok(doc.clone()));
    g.answer(GW_B, &cid(&doc), Ok(doc.clone()));
    let n = content("absent-cache", &g, files);
    assert_eq!(n.reload(), Vec::<String>::new());
    assert!(n.said_no_list());
    assert!(!n.pictures_shown());
    assert_eq!(n.entry(&cid(&doc)), None);
    // read again: still nothing wrong
    assert_eq!(n.reload(), Vec::<String>::new());
    // a document is fetched
    assert_eq!(n.want(&cid(&doc), Kind::Document), State::Fetching);
    n.work_one();
    assert_eq!(n.held(&cid(&doc), Kind::Document), Some(doc));
    // a picture isn't, until a list is held
    let pic = png(b"made-up picture");
    assert_eq!(n.want(&cid(&pic), Kind::Image), State::NoList);
    assert!(!n.work_one());
    assert_eq!(g.asked().len(), 1);
    n.set_block_list(BlockList::default());
    assert!(n.pictures_shown());
    assert_eq!(n.want(&cid(&pic), Kind::Image), State::Fetching);
}

#[test]
fn with_the_list_turned_off_pictures_show_and_nothing_is_said() {
    let g = Gateways::default();
    let n = content("listoff", &g, no_list());
    assert_eq!(n.reload(), Vec::<String>::new());
    assert!(n.pictures_shown());
    assert!(!n.said_no_list());
}

#[test]
fn a_list_file_that_cant_be_read_leaves_the_list_before() {
    let d = dir("badlist");
    std::fs::create_dir_all(&d).unwrap();
    let path = d.join("block-list");
    // a later format: refused whole
    std::fs::write(&path, b"version: 2\n---\n").unwrap();
    let files = Files { block_list: Some(path), block_list_is_6529: true, ..no_list() };
    let g = Gateways::default();
    let n = content("badlist-cache", &g, files);
    let c = cid(b"x");
    n.set_block_list(BlockList::new([digest(&c)]));
    let problems = n.reload();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(n.blocked(&c));
}

/// Lists block by double hash by default. IPIP-383's own example rule and
/// a legacy double hash of a raw CID each block a picture the list never
/// names, with no header and with a header whose `double_hash_fn` hint
/// says sha256: never fetched, held or served, and a copy held before the
/// list is deleted. Must fail: a node that checks the list's plain rules
/// alone.
#[test]
fn a_double_hashed_rule_blocks_a_picture_it_never_names() {
    // the content IPIP-383's example rule blocks, as a raw CID
    let named = releases::content::sha256_of_any_cid("QmVTF1yEejXd9iMgoRTFDxBv7HAz9kuZcQNBzHrceuK9HR").unwrap();
    let mut example = [0u8; CID_LEN];
    example[..4].copy_from_slice(&CID_PREFIX);
    example[4..].copy_from_slice(&named);
    let pic = png(b"a made-up picture a legacy double hash blocks");
    let legacy = format!("//{}", sha256_hex(format!("{}/", cid_text(&cid(&pic))).as_bytes()));
    let rules = format!("//QmX9dhRcQcKUw3Ws8485T5a9dtjrSCQaUAHnG4iK9i4ceM reason:abuse\n{legacy} reason:illegal\n");
    for (name, header) in [("double-a", ""), ("double-b", "version: 1\nhints:\n  double_hash_fn: sha256\n---\n")] {
        let d = dir(name);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("block-list");
        std::fs::write(&path, format!("{header}{rules}")).unwrap();
        let g = Gateways::default();
        g.answer(GW_A, &cid(&pic), Ok(pic.clone()));
        g.answer(GW_B, &cid(&pic), Ok(pic.clone()));
        let files = Files { block_list: Some(path), block_list_is_6529: true, ..no_list() };
        let n = content(&format!("{name}-cache"), &g, files);
        n.cache().put(&cid(&pic), &pic).unwrap();
        assert_eq!(n.reload(), Vec::<String>::new(), "{name}");
        assert!(n.pictures_shown());
        assert!(!n.cache().holds(&cid(&pic)), "{name}: the copy held before the list is deleted");
        for c in [example, cid(&pic)] {
            assert!(n.blocked(&c), "{name}: {}", cid_text(&c));
            assert_eq!(n.want(&c, Kind::Image), State::Blocked, "{name}");
            assert_eq!(n.held(&c, Kind::Image), None, "{name}");
        }
        assert!(!n.work_one());
        assert!(g.asked().is_empty(), "{name}");
        assert!(!n.blocked(&cid(&png(b"another made-up picture"))), "{name}");
    }
}

#[test]
fn a_document_shows_its_own_picture_or_the_maps_by_the_exact_address() {
    let own = cid(&png(b"own"));
    let copied = cid(&png(b"copied"));
    let address = "https://pictures.example/p/1.webp?d=1";
    let entry = Copied { avatar: Some(address.to_string()), picture: Some(copied), refreshed: None };
    // the document's own CID wins
    assert_eq!(picture_of(Some(&cid_text(&own)), Some(&entry)), Some(own));
    // the address, byte for byte
    assert_eq!(picture_of(Some(address), Some(&entry)), Some(copied));
    assert_eq!(picture_of(Some("https://pictures.example/p/1.webp?d=2"), Some(&entry)), None);
    assert_eq!(picture_of(None, Some(&entry)), None);
    // no entry, no picture
    assert_eq!(picture_of(Some(address), None), None);
    let no_avatar = Copied { avatar: None, picture: Some(copied), refreshed: None };
    assert_eq!(picture_of(Some(address), Some(&no_avatar)), None);
}

#[test]
fn the_maps_entry_is_by_the_move_documents_cid() {
    let doc = cid(b"a made-up move document");
    let refreshed = cid(b"a made-up refreshed document");
    let e = Copied {
        avatar: Some("https://pictures.example/a.png".into()),
        picture: Some(cid(&png(b"p"))),
        refreshed: Some(refreshed),
    };
    let g = Gateways::default();
    let n = content("map", &g, no_list());
    n.set_pictures(Pictures::new([(doc, e.clone())]));
    assert_eq!(n.entry(&doc), Some(e));
    assert_eq!(n.entry(&refreshed), None);
    assert!(n.refreshed_on());
}

// ---------------------------------------------------------------- following the release list

/// A pointer to `file` cut into parts, as the list's makers write one.
fn pointer_to(file: &[u8]) -> ContentPointer {
    ContentPointer {
        bytes: file.len() as u64,
        sha256: sha256_hex(file),
        parts: file.chunks(PART_BYTES).map(|p| cid_text(&cid(p))).collect(),
    }
}

/// Both made-up gateways give every part of `file`.
fn serve(g: &Gateways, file: &[u8]) {
    for p in file.chunks(PART_BYTES) {
        g.answer(GW_A, &cid(p), Ok(p.to_vec()));
        g.answer(GW_B, &cid(p), Ok(p.to_vec()));
    }
}

/// The release list's `content`, always `p`.
fn pointers(p: Option<ContentPointers>) -> Pointers {
    Box::new(move || p.clone())
}

/// 6529's list and the picture map in `<d>/content/`, the map's entries
/// used.
fn of_6529(d: &Path) -> Files {
    Files {
        block_list: Some(d.join("content").join("block-list")),
        block_list_is_6529: true,
        pictures: Some(d.join("content").join("pictures")),
        copies: true,
        ..no_list()
    }
}

/// A made-up block list blocking `c`.
fn list_blocking(c: &Cid) -> Vec<u8> {
    format!("version: 1\nname: a made-up list\n---\n/ipfs/{} reason:other\n", cid_text(c)).into_bytes()
}

/// The release list without the field, or no list held: nothing fetched,
/// no file written, nothing wrong, and the node as with no list.
#[test]
fn with_no_content_field_nothing_is_fetched_or_written() {
    let d = dir("follow-none");
    let g = Gateways::default();
    let none = content("follow-none-a", &g, of_6529(&d)).with_pointers(pointers(None));
    assert_eq!(none.follow(), (false, Vec::new()));
    let empty = ContentPointers { pictures: None, block_list: None };
    let n = content("follow-none-b", &g, of_6529(&d)).with_pointers(pointers(Some(empty)));
    assert_eq!(n.follow(), (false, Vec::new()));
    let unhooked = content("follow-none-c", &g, of_6529(&d));
    assert_eq!(unhooked.follow(), (false, Vec::new()));
    assert!(g.asked().is_empty());
    assert!(!d.join("content").exists());
    assert_eq!(none.reload(), Vec::<String>::new());
    assert!(none.said_no_list() && !none.pictures_shown());
}

/// A list with no entries is present. Losing the file hides cached
/// pictures again and stops a request already waiting in the queue.
#[test]
fn an_empty_list_is_distinct_from_a_missing_list() {
    let d = dir("empty-list");
    let g = Gateways::default();
    let list = b"version: 1\nname: 6529\nsequence: 1\n---\n";
    let pointer = pointer_to(list);
    assert_eq!(pointer.bytes, 38);
    assert_eq!(pointer.sha256, "70c09e277a9029d441dfeb763a1f4d54cce34df451c5adbb0e03e78394d4998f");
    assert_eq!(pointer.parts, ["bafkreidqycpco6uqfhkedx7loy5b6tkuztru35cryww3wdqd46bzjvezr4"]);
    let parsed = releases::content::BlockList::parse(list).unwrap();
    assert_eq!((parsed.len(), parsed.skipped(), parsed.sequence()), (0, 0, Some(1)));
    serve(&g, list);
    let pic = png(b"a picture");
    let c = cid(&pic);
    serve(&g, &pic);
    let f = Files { copies: false, ..of_6529(&d) };
    let path = f.block_list.clone().unwrap();
    let p = ContentPointers { pictures: None, block_list: Some(pointer) };
    let n = content("empty-cache", &g, f).with_pointers(pointers(Some(p)));
    assert!(n.reload().is_empty());
    assert_eq!(n.want(&c, Kind::Image), State::NoList);
    assert!(n.fetch_one(&c, Kind::Image).is_err());
    assert!(g.asked().is_empty());
    assert_eq!(n.follow(), (true, Vec::new()));
    assert!(n.reload().is_empty());
    assert_eq!(n.want(&c, Kind::Image), State::Fetching);
    assert!(n.work_one());
    assert_eq!(n.held(&c, Kind::Image), Some(pic.clone()));
    let next = cid(&png(b"waiting"));
    assert_eq!(n.want(&next, Kind::Image), State::Fetching);
    std::fs::remove_file(&path).unwrap();
    assert!(n.reload().is_empty());
    assert_eq!(n.held(&c, Kind::Image), None);
    n.work_one();
    assert_eq!(g.asked().len(), 2, "only the list and the first picture");
    std::fs::write(&path, list).unwrap();
    assert!(n.reload().is_empty());
    assert_eq!(n.held(&c, Kind::Image), Some(pic));
    std::fs::write(&path, list_blocking(&c)).unwrap();
    assert!(n.reload().is_empty());
    assert_eq!(n.want(&c, Kind::Image), State::Blocked);
    assert!(!n.cache().holds(&c));
}

#[test]
fn the_list_and_map_are_fetched_part_by_part_and_written_whole() {
    let d = dir("follow");
    let blocked = cid(&png(b"a made-up blocked picture"));
    let list = list_blocking(&blocked);
    // two parts; made-up bytes, not a picture map (reading it is the
    // reload's, below)
    let map: Vec<u8> = (0..PART_BYTES + 10).map(|i| (i % 251) as u8).collect();
    let g = Gateways::default();
    serve(&g, &list);
    serve(&g, &map);
    let p = ContentPointers { pictures: Some(pointer_to(&map)), block_list: Some(pointer_to(&list)) };
    let n = content("follow-cache", &g, of_6529(&d)).with_pointers(pointers(Some(p)));
    assert_eq!(n.follow(), (true, Vec::new()));
    assert_eq!(std::fs::read(d.join("content").join("block-list")).unwrap(), list);
    assert_eq!(std::fs::read(d.join("content").join("pictures")).unwrap(), map);
    assert!(!d.join("content").join("block-list.tmp").exists() && !d.join("content").join("pictures.tmp").exists());
    assert_eq!(g.asked().len(), 3, "one part, then two");
    // read: the list is in force; the made-up map isn't one, and says so
    let problems = n.reload();
    assert!(n.blocked(&blocked) && n.pictures_shown());
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].starts_with("the list of copied pictures can't be read"), "{problems:?}");
    // the files are the ones named: nothing fetched again
    assert_eq!(n.follow(), (false, Vec::new()));
    assert_eq!(g.asked().len(), 3);
}

/// Must fail: a node that writes a part the gateway gave without checking
/// it against its CID, or a whole that isn't the list's size and sha256,
/// or follows a pointer that breaks its rules.
#[test]
fn a_part_or_a_whole_that_doesnt_check_leaves_the_file_as_it_was() {
    let d = dir("follow-bad");
    std::fs::create_dir_all(d.join("content")).unwrap();
    let path = d.join("content").join("block-list");
    let before = b"version: 1\n---\n".to_vec();
    std::fs::write(&path, &before).unwrap();
    let list = list_blocking(&cid(b"x"));
    let g = Gateways::default();
    g.answer(GW_A, &cid(&list), Ok(b"other bytes".to_vec()));
    g.answer(GW_B, &cid(&list), Ok(b"other bytes".to_vec()));
    let follow = |name: &str, p: ContentPointer| {
        let n = content(name, &g, of_6529(&d));
        n.with_pointers(pointers(Some(ContentPointers { pictures: None, block_list: Some(p) }))).follow()
    };
    let (changed, problems) = follow("follow-bad-a", pointer_to(&list));
    assert!(!changed && problems.len() == 1, "{problems:?}");
    assert!(problems[0].contains("bytes that aren't this CID's"), "{problems:?}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    // the parts check, the whole is another file's
    serve(&g, &list);
    let mut other = pointer_to(&list);
    other.sha256 = sha256_hex(b"another file");
    let (changed, problems) = follow("follow-bad-b", other);
    assert!(!changed && problems.len() == 1 && problems[0].contains("sha256"), "{problems:?}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    // a pointer that breaks its rules: nothing fetched
    let asked = g.asked().len();
    let mut broken = pointer_to(&list);
    broken.parts.push(cid_text(&cid(b"y")));
    let (changed, problems) = follow("follow-bad-c", broken);
    assert!(!changed && problems.len() == 1, "{problems:?}");
    assert_eq!(g.asked().len(), asked);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    // the same list, whole: written
    assert_eq!(follow("follow-bad-d", pointer_to(&list)), (true, Vec::new()));
    assert_eq!(std::fs::read(&path).unwrap(), list);
}

/// The operator's own list, no list, and a picture map whose entries
/// aren't used are never fetched or written.
#[test]
fn the_operators_own_list_and_an_unused_map_are_left_alone() {
    let d = dir("follow-own");
    let list = list_blocking(&cid(b"x"));
    let map = b"a made-up map".to_vec();
    let g = Gateways::default();
    serve(&g, &list);
    serve(&g, &map);
    let p = ContentPointers { pictures: Some(pointer_to(&map)), block_list: Some(pointer_to(&list)) };
    let own = d.join("my.deny");
    for (name, block_list) in [("follow-own-a", Some(own.clone())), ("follow-own-b", None)] {
        let files = Files { block_list, block_list_is_6529: false, copies: false, ..of_6529(&d) };
        let n = content(name, &g, files).with_pointers(pointers(Some(p.clone())));
        assert_eq!(n.follow(), (false, Vec::new()), "{name}");
    }
    assert!(g.asked().is_empty());
    assert!(!own.exists() && !d.join("content").exists());
}

/// Counts the warn lines logged on the thread it is the default of.
struct Warns(Arc<AtomicU64>);

impl tracing::Subscriber for Warns {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        if *e.metadata().level() == tracing::Level::WARN {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Must fail: a stop that lands while the release list is followed, and
/// the follow logs the request it ended as a problem. The node stops, and
/// nothing went wrong: no warn line.
#[test]
fn a_stop_during_a_follow_logs_no_warning() {
    let d = dir("follow-stop");
    let list = list_blocking(&cid(b"x"));
    let g = Gateways::default();
    serve(&g, &list);
    // the content, for the made-up gateway to stop while it is asked
    let me: Arc<std::sync::OnceLock<std::sync::Weak<Content>>> = Arc::default();
    let hook = Arc::clone(&me);
    let inner = g.fetch();
    let stopping: Fetch = Box::new(move |url: &str, most: u64| {
        if let Some(n) = hook.get().and_then(std::sync::Weak::upgrade) {
            n.stop();
        }
        let _ = inner(url, most);
        Err("HTTP status 521".into())
    });
    let cache = Cache::open(dir("follow-stop-cache"), CACHE_BYTES).unwrap();
    let gateways = vec![GW_A.to_string(), GW_B.to_string()];
    let p = ContentPointers { pictures: None, block_list: Some(pointer_to(&list)) };
    let n = Arc::new(Content::new(cache, gateways, Some(stopping), of_6529(&d)).with_pointers(pointers(Some(p))));
    me.set(Arc::downgrade(&n)).unwrap();
    let warns = Arc::new(AtomicU64::new(0));
    // the follow thread's loop, run here: it ends with the stop
    tracing::subscriber::with_default(Warns(Arc::clone(&warns)), || n.follow_loop());
    assert!(n.stopping());
    assert_eq!(g.asked().len(), 1, "the stop ended the follow: {:?}", g.asked());
    assert_eq!(warns.load(Ordering::SeqCst), 0, "no warn line");
    assert!(!d.join("content").join("block-list").exists());
    // a warn line logged here is counted
    tracing::subscriber::with_default(Warns(Arc::clone(&warns)), || tracing::warn!("a made-up line"));
    assert_eq!(warns.load(Ordering::SeqCst), 1);
}

/// Must fail: a stop that returns while the threads still run. The run's
/// end stops the content, and the next chain's run opens the same folder:
/// once `stop` returns, both threads have ended, the item one was on is
/// finished or dropped, and no gateway is asked again.
#[test]
fn stop_waits_until_both_threads_have_ended() {
    let g = Gateways::default();
    let (first, second) = (doc("first"), doc("second"));
    for d in [&first, &second] {
        g.answer(GW_A, &cid(d), Ok(d.clone()));
        g.answer(GW_B, &cid(d), Ok(d.clone()));
    }
    let inner = g.fetch();
    // each request is seen at once, and its answer is held until the test
    // lets it go
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let held: Fetch = Box::new(move |url: &str, most: u64| {
        let a = inner(url, most);
        let _ = gate.lock().unwrap().recv();
        a
    });
    let cache = Cache::open(dir("stop"), CACHE_BYTES).unwrap();
    let gateways = vec![GW_A.to_string(), GW_B.to_string()];
    let n = Arc::new(Content::new(cache, gateways.clone(), Some(held), no_list()).with_pointers(pointers(None)));
    n.spawn().unwrap();
    assert_eq!(Arc::strong_count(&n), 3, "each thread holds the content");
    assert_eq!(n.want(&cid(&first), Kind::Document), State::Fetching);
    assert_eq!(n.want(&cid(&second), Kind::Document), State::Fetching);
    let start = Instant::now();
    while g.asked().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(5), "the fetch thread started");
        std::thread::sleep(Duration::from_millis(5));
    }
    // the stop begins while the first item's answer is held
    let stopper = {
        let n = Arc::clone(&n);
        std::thread::spawn(move || n.stop())
    };
    while !n.stopping() {
        assert!(start.elapsed() < Duration::from_secs(5), "the stop began");
        std::thread::sleep(Duration::from_millis(1));
    }
    // a stop that waits can't return while the answer is held, however
    // long this takes; one that doesn't returns within the pause
    std::thread::sleep(Duration::from_millis(200));
    assert!(!stopper.is_finished(), "the stop returned while a fetch ran");
    release.send(()).unwrap();
    drop(release);
    stopper.join().unwrap();
    assert_eq!(Arc::strong_count(&n), 1, "both threads have ended");
    // nothing can ask any more: the item it was on, from one gateway
    assert_eq!(g.asked().len(), 1, "{:?}", g.asked());
    // the next run's content opens the same folder, and nothing of the
    // first writes to it
    let next = Content::new(Cache::open(n.cache().dir(), CACHE_BYTES).unwrap(), gateways, Some(g.fetch()), no_list());
    assert_eq!(next.cache().len(), 1);
    assert_eq!(next.held(&cid(&first), Kind::Document), Some(first));
    assert_eq!(next.want(&cid(&second), Kind::Document), State::Fetching);
    assert!(next.work_one());
    assert_eq!(next.held(&cid(&second), Kind::Document), Some(second));
    assert_eq!(std::fs::read_dir(n.cache().dir()).unwrap().count(), 2);
}

/// A picture map put in place by hand isn't read while its entries are
/// off: a read would say these bytes aren't a map.
#[test]
fn a_map_isnt_read_while_its_entries_are_off() {
    let d = dir("map-off");
    std::fs::create_dir_all(d.join("content")).unwrap();
    std::fs::write(d.join("content").join("pictures"), b"not a made-up map").unwrap();
    let g = Gateways::default();
    let used = Files { block_list: None, block_list_is_6529: false, ..of_6529(&d) };
    assert_eq!(content("map-off-used", &g, used.clone()).reload().len(), 1, "read while its entries are used");
    let off = Files { copies: false, ..used };
    assert_eq!(content("map-off-off", &g, off).reload(), Vec::<String>::new());
}
