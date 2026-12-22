//! An identity's profile document and its pictures from IPFS: what the
//! node fetches, checks, keeps and gives its own page.
//!
//! The chain holds one CID per identity, its profile document's
//! (`Profile[p]`, set by PROFILE_REPLACE). The document (ProfileDoc.v1)
//! holds the About text, the website, the statements, the banner's colours
//! and the CIDs of its pictures. Documents and pictures live on IPFS, and
//! this module is the node's side of them. It does no network I/O itself:
//! the validator hands it a [`Fetch`] over the node's outbound policy, so a
//! fetch goes through Tor when `tor.fetches` is on. A gateway sees the CID
//! asked for, which the chain ties to one identity, so which identity's
//! document this node reads; with `tor.fetches` off it sees this machine's
//! IP address too.
//!
//! - **What is fetched.** Only what the caller asks for ([`Content::want`]):
//!   chain-api's document routes ask for a document the chain names for an
//!   identity, and for the pictures that document names. Nothing is fetched
//!   from or given to another node.
//! - **Pictures.** A document's picture and banner wait for the configured
//!   block list. Until it arrives, the page draws the identity's colours.
//! - **How.** IPFS's trustless gateway form, `GET
//!   {gateway}/ipfs/{cid}?format=raw` ([`gateway_url`]), from the
//!   configured gateways, starting at the next one each time: at most
//!   [`GATEWAY_TIMEOUT`] a gateway and [`ITEM_TIMEOUT`] an item. An item no
//!   gateway gave waits [`RETRY_AFTER`] before it is asked for again. The
//!   built-in gateways ([`DEFAULT_GATEWAYS`]) are public ones, none of them
//!   6529's.
//! - **The check.** Every CID is CIDv1, raw codec, sha2-256 (0x01551220
//!   and the digest): the bytes' sha256 must be the CID's digest. A
//!   document is at most [`MAX_DOCUMENT_BYTES`] and reads in full as a
//!   ProfileDoc.v1 ([`ProfileDoc::parse`]); a picture is at most
//!   [`MAX_IMAGE_BYTES`] and a PNG, JPEG, WebP or GIF by its first bytes
//!   ([`ImageType`]). Bytes that fail are dropped before anything is
//!   written, never kept or served.
//! - **The cache** ([`Cache`]): `<data>/docs/ipfs/`, one file a CID, at
//!   most [`CACHE_BYTES`], the least recently used out first. A read checks
//!   the bytes against their CID again.
//! - **The block list** ([`BlockList`]): a CID whose digest is on the
//!   list in force is never fetched, kept or served, and a copy held is
//!   deleted when the list arrives. The list is a setting: 6529's by
//!   default, the operator's own file, or none. While the setting names a
//!   list and none is held, no picture is fetched or shown; documents are.
//! - **Pictures copied from 6529.io** ([`Pictures`]): a release carries a
//!   picture map from a move document's CID to the CID of the picture that
//!   document's `avatar` address showed, and may name a refreshed document.
//!   An entry counts only while the identity's document on the chain is
//!   the one it names; the holder's next document ends it.
//!
//! The block list and the picture map are files ([`Files`]), in the forms
//! `releases::content` reads, read at the start and every
//! [`RELOAD_EVERY`]. The release check's newest list says where they are
//! on IPFS (its `content` field), part by part: [`Content::follow`] fetches
//! the parts, checks each against its CID and the whole against the list's
//! size and sha256, and writes the file whole. Either may be absent, from
//! the list or from the disk: then no list applies, no picture is copied,
//! and nothing is wrong.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use releases::content::{ContentPointer, ContentPointers, MAX_BLOCK_LIST_BYTES, MAX_MAP_BYTES, PART_BYTES};

use crate::docs::{cid, ProfileDoc, CID_LEN, CID_PREFIX};

/// A CIDv1 of the raw codec over sha2-256: `0x01 0x55 0x12 0x20` and the
/// digest.
pub type Cid = [u8; CID_LEN];

/// The largest picture or banner image, 1 MiB: one IPFS block.
pub const MAX_IMAGE_BYTES: usize = 1_048_576;

/// The largest profile document, 512 KiB (P37 4.2).
pub const MAX_DOCUMENT_BYTES: usize = 524_288;

/// The cache's size on disk, 256 MiB.
pub const CACHE_BYTES: u64 = 256 * 1024 * 1024;

/// Public IPFS gateways that answer a raw block ([`gateway_url`]). None is
/// run by 6529: the validator never reads 6529.io. An operator's own list
/// (`[content] gateways`) replaces these, and can name any gateway, 6529's
/// included. On 2026-12-12 dweb.link sent a raw read on to the first
/// gateway and ipfs.io redirected it too, so one server down stopped all
/// three; ipfs.filebase.io answered from its own. It is second, after the
/// first gateway, and [`ITEM_TIMEOUT`] gives every gateway here its whole
/// [`GATEWAY_TIMEOUT`], whichever one an item starts at.
pub const DEFAULT_GATEWAYS: [&str; 4] =
    ["https://trustless-gateway.link", "https://ipfs.filebase.io", "https://ipfs.io", "https://dweb.link"];

/// The most time one gateway gets for one item.
pub const GATEWAY_TIMEOUT: Duration = Duration::from_secs(15);

/// The most time one item gets across the gateways: no gateway is asked
/// after it. It holds each built-in gateway's [`GATEWAY_TIMEOUT`], so
/// three that stall still leave the fourth its whole time.
pub const ITEM_TIMEOUT: Duration = Duration::from_secs(60);

/// How long an item no gateway gave waits before it is asked for again.
pub const RETRY_AFTER: Duration = Duration::from_secs(600);

/// The most items waiting to be fetched; past it an item is asked for
/// again on the page's next read.
pub const MOST_WAITING: usize = 64;

/// How often the block list and the mapping are read again.
pub const RELOAD_EVERY: Duration = Duration::from_secs(600);

/// Allow a document's pictures once the configured block list is held.
/// The map of pictures copied from another source has its own switch.
pub const PICTURES_FETCH: bool = true;

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// A CID as IPFS writes it: multibase base32, `b` and lowercase RFC 4648
/// without padding (`bafkrei...` for this form).
pub fn cid_text(c: &Cid) -> String {
    let mut out = String::with_capacity(1 + (CID_LEN * 8).div_ceil(5));
    out.push('b');
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in c {
        acc = ((acc << 8) | u32::from(b)) & 0xffff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(B32[((acc >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(B32[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

/// The CID `s` writes in [`cid_text`]'s form, when it is one of this
/// module's form (CIDv1, raw, sha2-256). A web address, upper case or any
/// other CID is `None`.
pub fn parse_cid_text(s: &str) -> Option<Cid> {
    let t = s.strip_prefix('b')?;
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut out = Vec::with_capacity(CID_LEN);
    for ch in t.bytes() {
        let v = B32.iter().position(|&x| x == ch)? as u32;
        acc = ((acc << 5) | v) & 0xffff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // What is left over is padding: fewer than 5 bits, all zero.
    if bits >= 5 || acc & ((1u32 << bits) - 1) != 0 {
        return None;
    }
    let c: Cid = out.try_into().ok()?;
    (c[..4] == CID_PREFIX).then_some(c)
}

/// The CID `s` writes as `0x01551220` and 64 hex digits, either case.
pub fn parse_cid_hex(s: &str) -> Option<Cid> {
    let h = s.strip_prefix("0x")?;
    if h.len() != 2 * CID_LEN || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let b: Vec<u8> =
        (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).ok()).collect::<Option<_>>()?;
    let c: Cid = b.try_into().ok()?;
    (c[..4] == CID_PREFIX).then_some(c)
}

/// The trustless gateway request for `c` at `gateway` (an `https://` base
/// address): its raw block.
pub fn gateway_url(gateway: &str, c: &Cid) -> String {
    format!("{}/ipfs/{}?format=raw", gateway.trim_end_matches('/'), cid_text(c))
}

/// Whether `bytes` are the block `c` names.
pub fn checks(c: &Cid, bytes: &[u8]) -> bool {
    cid(bytes) == *c
}

/// A picture's type, by its first bytes. Nothing else is shown: no SVG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageType {
    /// PNG.
    Png,
    /// JPEG.
    Jpeg,
    /// WebP.
    Webp,
    /// GIF.
    Gif,
}

impl ImageType {
    /// The type `b` starts as, or `None`.
    pub fn of(b: &[u8]) -> Option<ImageType> {
        if b.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
            Some(ImageType::Png)
        } else if b.starts_with(&[0xff, 0xd8, 0xff]) {
            Some(ImageType::Jpeg)
        } else if b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" {
            Some(ImageType::Webp)
        } else if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
            Some(ImageType::Gif)
        } else {
            None
        }
    }

    /// Its media type, as the page's route sends it.
    pub fn mime(self) -> &'static str {
        match self {
            ImageType::Png => "image/png",
            ImageType::Jpeg => "image/jpeg",
            ImageType::Webp => "image/webp",
            ImageType::Gif => "image/gif",
        }
    }
}

/// What an item is: it decides the item's size limit and its check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A profile document, at most [`MAX_DOCUMENT_BYTES`], that reads in
    /// full as a ProfileDoc.v1 ([`ProfileDoc::parse`]).
    Document,
    /// A picture or a banner image, at most [`MAX_IMAGE_BYTES`], of an
    /// [`ImageType`].
    Image,
}

impl Kind {
    /// The most bytes an item of this kind has.
    pub fn most(self) -> usize {
        match self {
            Kind::Document => MAX_DOCUMENT_BYTES,
            Kind::Image => MAX_IMAGE_BYTES,
        }
    }

    /// Whether `b` may be an item of this kind: within the size, a document
    /// that reads in full as a ProfileDoc.v1, an image of a type shown.
    /// Other bytes are dropped before anything is written, so bytes the
    /// chain names as a document are kept only if they are one.
    pub fn takes(self, b: &[u8]) -> bool {
        if b.len() > self.most() {
            return false;
        }
        match self {
            Kind::Document => ProfileDoc::parse(b).is_ok(),
            Kind::Image => ImageType::of(b).is_some(),
        }
    }

    fn what(self) -> &'static str {
        match self {
            Kind::Document => "document",
            Kind::Image => "picture",
        }
    }
}

/// The block list in force: a list file's rules (`releases::content`), a
/// CID blocked by a plain rule naming its sha2-256 digest, whatever its
/// codec, or by a double hash (the IPFS denylist's rules), or digests a
/// test gives.
#[derive(Clone, Debug, Default)]
pub struct BlockList {
    digests: BTreeSet<[u8; 32]>,
    file: Option<releases::content::BlockList>,
}

impl BlockList {
    /// The list of `digests`.
    pub fn new(digests: impl IntoIterator<Item = [u8; 32]>) -> BlockList {
        BlockList { digests: digests.into_iter().collect(), file: None }
    }

    /// The list a file holds.
    pub fn of_file(list: releases::content::BlockList) -> BlockList {
        BlockList { digests: BTreeSet::new(), file: Some(list) }
    }

    /// Whether it blocks `c`: each CID asked of the file's list itself, so
    /// its double hashes count too.
    pub fn contains(&self, c: &Cid) -> bool {
        self.digests.contains(&digest(c)) || self.file.as_ref().is_some_and(|l| l.is_blocked_cid(c))
    }

    /// How many rules it holds.
    pub fn len(&self) -> usize {
        self.digests.len() + self.file.as_ref().map_or(0, releases::content::BlockList::len)
    }

    /// Whether it blocks nothing.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A CID's sha2-256 digest: its last 32 bytes.
pub fn digest(c: &Cid) -> [u8; 32] {
    let mut d = [0u8; 32];
    d.copy_from_slice(&c[4..]);
    d
}

/// One entry of the picture map: what a move document's identity showed
/// on 6529.io.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Copied {
    /// The picture's address as the move document's `avatar` holds it. The
    /// entry's picture counts only for a document whose `avatar` is exactly
    /// this.
    pub avatar: Option<String>,
    /// The CID of that picture's bytes.
    pub picture: Option<Cid>,
    /// A refreshed document, read in place of the move document while the
    /// chain still names the move document.
    pub refreshed: Option<Cid>,
}

/// The picture map a release delivers, by the move document's CID: the
/// file's own (`releases::content::PictureMap`), or entries a test gives.
#[derive(Default)]
pub struct Pictures {
    map: Option<releases::content::PictureMap>,
    entries: BTreeMap<Cid, Copied>,
}

impl fmt::Debug for Pictures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pictures").field("entries", &self.len()).finish()
    }
}

impl Pictures {
    /// A map of `entries`, each by its move document's CID.
    pub fn new(entries: impl IntoIterator<Item = (Cid, Copied)>) -> Pictures {
        Pictures { map: None, entries: entries.into_iter().collect() }
    }

    /// The map a file holds.
    pub fn of_file(map: releases::content::PictureMap) -> Pictures {
        Pictures { map: Some(map), entries: BTreeMap::new() }
    }

    /// The entry for the document `doc`, the one the chain names now.
    pub fn entry(&self, doc: &Cid) -> Option<Copied> {
        if let Some(m) = &self.map {
            return m.get(doc).map(|e| Copied { avatar: e.avatar.clone(), picture: e.picture, refreshed: e.refreshed });
        }
        self.entries.get(doc).cloned()
    }

    /// How many entries it has.
    pub fn len(&self) -> usize {
        self.map.as_ref().map_or(self.entries.len(), releases::content::PictureMap::len)
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The picture a document shows, by the picture map's rule: its own
/// `avatar` when that is a CID; else the entry's picture when the entry's
/// `avatar` is the document's, byte for byte; else none.
pub fn picture_of(avatar: Option<&str>, entry: Option<&Copied>) -> Option<Cid> {
    if let Some(c) = avatar.and_then(parse_cid_text) {
        return Some(c);
    }
    let e = entry?;
    match (e.avatar.as_deref(), avatar) {
        (Some(want), Some(got)) if want == got => e.picture,
        _ => None,
    }
}

/// A block list file's bytes (the IPFS compact denylist form), by
/// `releases::content`.
///
/// # Errors
///
/// A file refused whole, in words.
pub fn parse_block_list(b: &[u8]) -> Result<BlockList, String> {
    let l = releases::content::BlockList::parse(b)?;
    if l.skipped() > 0 {
        tracing::info!("the block list holds {} lines this computer doesn't apply; it applies the rest", l.skipped());
    }
    Ok(BlockList::of_file(l))
}

/// A picture map file's bytes, by `releases::content`: `None` for a map of
/// another chain than `network_id`.
///
/// # Errors
///
/// A file refused whole, in words.
pub fn parse_pictures(b: &[u8], network_id: &[u8; 32]) -> Result<Option<Pictures>, String> {
    Ok(releases::content::PictureMap::parse(b, network_id)?.map(Pictures::of_file))
}

/// The cache: a folder of blocks, each in a file named by its CID, and
/// the CIDs it holds with their sizes and when each was last used, under
/// one lock.
#[derive(Debug)]
pub struct Cache {
    dir: PathBuf,
    most_bytes: u64,
    index: Mutex<CacheIndex>,
}

#[derive(Debug, Default)]
struct CacheIndex {
    items: BTreeMap<Cid, Entry>,
    bytes: u64,
    tick: u64,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    size: u64,
    used: u64,
}

/// A block's file name ends so; a write in progress adds [`TMP`].
const SUFFIX: &str = ".blk";
const TMP: &str = ".tmp";

fn file_name(c: &Cid) -> String {
    let h = crate::hex::h(c);
    format!("{}{SUFFIX}", &h[2..])
}

/// The CID a file name holds: its lowercase hex, as written.
fn cid_of_file_name(name: &str) -> Option<Cid> {
    let h = name.strip_suffix(SUFFIX)?;
    if h.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    parse_cid_hex(&format!("0x{h}"))
}

impl Cache {
    /// The cache in `dir`, made if absent, holding at most `most_bytes`. A
    /// write a crash cut short is removed; the blocks written before are
    /// held again, the oldest counted least recently used.
    ///
    /// # Errors
    ///
    /// The folder can't be made or listed.
    pub fn open(dir: impl Into<PathBuf>, most_bytes: u64) -> io::Result<Cache> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        let mut found: Vec<(std::time::SystemTime, Cid, u64)> = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.ends_with(TMP) {
                let _ = std::fs::remove_file(entry.path());
                continue;
            }
            let Some(c) = cid_of_file_name(name) else { continue };
            let meta = entry.metadata()?;
            found.push((meta.modified().unwrap_or(std::time::UNIX_EPOCH), c, meta.len()));
        }
        found.sort();
        let mut index = CacheIndex::default();
        for (_, c, size) in found {
            index.tick += 1;
            index.bytes += size;
            index.items.insert(c, Entry { size, used: index.tick });
        }
        let cache = Cache { dir, most_bytes, index: Mutex::new(index) };
        {
            let mut ix = cache.lock();
            cache.trim(&mut ix);
        }
        Ok(cache)
    }

    fn lock(&self) -> MutexGuard<'_, CacheIndex> {
        self.index.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The cache's folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether it holds `c`.
    pub fn holds(&self, c: &Cid) -> bool {
        self.lock().items.contains_key(c)
    }

    /// How many blocks it holds.
    pub fn len(&self) -> usize {
        self.lock().items.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The bytes it holds.
    pub fn bytes(&self) -> u64 {
        self.lock().bytes
    }

    /// The bytes held for `c`, checked against it again, and `c` marked as
    /// just used. A file whose bytes no longer give `c` is removed.
    pub fn get(&self, c: &Cid) -> Option<Vec<u8>> {
        let mut ix = self.lock();
        if !ix.items.contains_key(c) {
            return None;
        }
        match std::fs::read(self.dir.join(file_name(c))) {
            Ok(b) if checks(c, &b) => {
                ix.tick += 1;
                let t = ix.tick;
                if let Some(e) = ix.items.get_mut(c) {
                    e.used = t;
                }
                Some(b)
            }
            _ => {
                self.forget(&mut ix, c);
                None
            }
        }
    }

    /// Keeps `bytes` as `c`'s, refused unless they give `c`; then the least
    /// recently used go until the cache is within its size.
    ///
    /// # Errors
    ///
    /// Bytes of another CID, bytes larger than the whole cache, or the
    /// disk's refusal.
    pub fn put(&self, c: &Cid, bytes: &[u8]) -> io::Result<()> {
        if !checks(c, bytes) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "the bytes aren't that CID's"));
        }
        let size = bytes.len() as u64;
        if size > self.most_bytes {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the block is larger than the whole cache"));
        }
        let mut ix = self.lock();
        if ix.items.contains_key(c) {
            return Ok(());
        }
        let path = self.dir.join(file_name(c));
        let tmp = self.dir.join(format!("{}{TMP}", file_name(c)));
        if let Err(e) = write_whole(&tmp, &path, bytes) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        ix.tick += 1;
        let t = ix.tick;
        ix.items.insert(*c, Entry { size, used: t });
        ix.bytes += size;
        self.trim(&mut ix);
        Ok(())
    }

    /// Deletes the block `c`: true when the cache held it.
    pub fn remove(&self, c: &Cid) -> bool {
        let mut ix = self.lock();
        self.forget(&mut ix, c)
    }

    /// Deletes every block `list` blocks: how many.
    pub fn remove_blocked(&self, list: &BlockList) -> usize {
        let mut ix = self.lock();
        let gone: Vec<Cid> = ix.items.keys().filter(|c| list.contains(c)).copied().collect();
        for c in &gone {
            self.forget(&mut ix, c);
        }
        gone.len()
    }

    fn forget(&self, ix: &mut CacheIndex, c: &Cid) -> bool {
        let Some(e) = ix.items.remove(c) else { return false };
        ix.bytes = ix.bytes.saturating_sub(e.size);
        let _ = std::fs::remove_file(self.dir.join(file_name(c)));
        true
    }

    /// The least recently used blocks out until the cache is within its
    /// size.
    fn trim(&self, ix: &mut CacheIndex) {
        while ix.bytes > self.most_bytes {
            let Some(oldest) = ix.items.iter().min_by_key(|(_, e)| e.used).map(|(c, _)| *c) else { break };
            self.forget(ix, &oldest);
        }
    }
}

/// Writes `bytes` to `tmp`, to the disk, then renames it `path`: a reader
/// sees the whole file or none.
fn write_whole(tmp: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = std::fs::File::create(tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(tmp, path)
}

/// Where an item the caller asked for stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Checked and held: [`Content::held`] gives its bytes.
    Held,
    /// Waiting to be fetched, or being fetched now.
    Fetching,
    /// No gateway gave bytes that check on its last turn, or too many items
    /// wait: asked for again later.
    NotYet,
    /// On the block list in force: never fetched, kept or served.
    Blocked,
    /// A picture, while the block list the setting names isn't held yet:
    /// not fetched or shown until it is.
    NoList,
    /// This node fetches nothing of its kind: no gateway, fetching turned
    /// off, or a picture while this release fetches none
    /// ([`PICTURES_FETCH`]).
    Off,
}

impl State {
    /// Its name in the local API's JSON.
    pub fn name(self) -> &'static str {
        match self {
            State::Held => "ready",
            State::Fetching => "fetching",
            State::NotYet => "not_yet",
            State::Blocked => "blocked",
            State::NoList => "no_list",
            State::Off => "off",
        }
    }
}

/// The fetch the validator hands over: the body at a URL, at most so many
/// bytes, within the fetch's own time ([`GATEWAY_TIMEOUT`]), or why not in
/// words.
pub type Fetch = Box<dyn Fn(&str, u64) -> Result<Vec<u8>, String> + Send + Sync>;

/// Where the release check's newest list says the block list and the
/// picture map are (its `content` field): `None` with no list held, or a
/// list without the field.
pub type Pointers = Box<dyn Fn() -> Option<ContentPointers> + Send + Sync>;

/// The files the block list and the picture map are read from, and what
/// the setting asks of them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Files {
    /// The block list in force; `None` when the operator turned it off.
    /// While a list is named and none is held, no picture is fetched or
    /// shown.
    pub block_list: Option<PathBuf>,
    /// Whether that list is 6529's, the default: while its file is absent
    /// the node says once that it has no list yet.
    pub block_list_is_6529: bool,
    /// The picture map of pictures copied from 6529.io.
    pub pictures: Option<PathBuf>,
    /// The chain the node follows: a picture map of another is left out.
    pub network_id: [u8; 32],
    /// Whether a map entry's refreshed document is read in place of the
    /// move document (on by default).
    pub refreshed: bool,
    /// Whether the picture map's entries are used at all: its pictures
    /// and its refreshed documents. Off, the map is neither fetched nor
    /// read, and only the documents the chain names and the pictures they
    /// name are shown.
    pub copies: bool,
}

/// The node's IPFS content: the cache, the gateways, the fetch, the block
/// list and the mapping, the one thread that fetches, and the one that
/// follows the release list.
pub struct Content {
    cache: Cache,
    gateways: Vec<String>,
    fetch: Option<Fetch>,
    files: Files,
    /// The release's picture setting. Tests also cover releases without it.
    pictures_fetch: bool,
    pointers: Option<Pointers>,
    block: RwLock<BlockList>,
    pictures: RwLock<Pictures>,
    jobs: Mutex<Jobs>,
    ready: Condvar,
    /// Wakes the thread that follows the release list, to stop.
    follow_wake: Condvar,
    /// The threads [`Content::spawn`] started, for [`Content::stop`] to
    /// wait for.
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
    turn: AtomicU64,
    said_no_list: AtomicBool,
    /// Whether the block list the setting names has been read.
    list_held: AtomicBool,
}

#[derive(Default)]
struct Jobs {
    queue: VecDeque<(Cid, Kind)>,
    busy: Option<Cid>,
    failed: BTreeMap<Cid, Instant>,
    stop: bool,
}

impl fmt::Debug for Content {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Content")
            .field("cache", &self.cache.dir)
            .field("gateways", &self.gateways)
            .field("fetches", &self.fetch.is_some())
            .field("pictures_fetch", &self.pictures_fetch)
            .field("files", &self.files)
            .finish_non_exhaustive()
    }
}

impl Content {
    /// Over `cache`, fetching from `gateways` through `fetch` (`None`:
    /// nothing is fetched), the block list and mapping read from `files`
    /// ([`Content::reload`] reads them; [`Content::spawn`] reads them
    /// first). Pictures are fetched only as [`PICTURES_FETCH`] says.
    pub fn new(cache: Cache, gateways: Vec<String>, fetch: Option<Fetch>, files: Files) -> Content {
        Content {
            cache,
            gateways,
            fetch,
            files,
            pictures_fetch: PICTURES_FETCH,
            pointers: None,
            block: RwLock::new(BlockList::default()),
            pictures: RwLock::new(Pictures::default()),
            jobs: Mutex::new(Jobs::default()),
            ready: Condvar::new(),
            follow_wake: Condvar::new(),
            threads: Mutex::new(Vec::new()),
            turn: AtomicU64::new(0),
            said_no_list: AtomicBool::new(false),
            list_held: AtomicBool::new(false),
        }
    }

    /// The same, following the release list's `pointers`
    /// ([`Content::follow`]).
    #[must_use]
    pub fn with_pointers(mut self, pointers: Pointers) -> Content {
        self.pointers = Some(pointers);
        self
    }

    /// Model an older release with pictures off. Only used in tests.
    #[cfg(any(test, feature = "test-pictures"))]
    #[must_use]
    pub fn without_pictures(mut self) -> Content {
        self.pictures_fetch = false;
        self
    }

    /// Whether pictures are fetched and shown at all ([`PICTURES_FETCH`]).
    pub fn pictures_fetched(&self) -> bool {
        self.pictures_fetch
    }

    fn jobs(&self) -> MutexGuard<'_, Jobs> {
        self.jobs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The cache.
    pub fn cache(&self) -> &Cache {
        &self.cache
    }

    /// The gateways asked, in their configured order.
    pub fn gateways(&self) -> &[String] {
        &self.gateways
    }

    /// Puts `list` in force, and deletes every copy it blocks. A list put
    /// in force counts as held, even if it has no entries.
    pub fn set_block_list(&self, list: BlockList) {
        let mut current = self.block.write().unwrap_or_else(PoisonError::into_inner);
        self.cache.remove_blocked(&list);
        *current = list;
        self.list_held.store(true, Ordering::Relaxed);
    }

    /// Puts `p` in force as the picture map.
    pub fn set_pictures(&self, p: Pictures) {
        *self.pictures.write().unwrap_or_else(PoisonError::into_inner) = p;
    }

    /// Whether the block list in force blocks `c`.
    pub fn blocked(&self, c: &Cid) -> bool {
        self.block.read().unwrap_or_else(PoisonError::into_inner).contains(c)
    }

    /// Whether pictures may be fetched and shown: this release fetches
    /// them ([`PICTURES_FETCH`]), and the setting names no block list or
    /// the one it names is held.
    pub fn pictures_shown(&self) -> bool {
        self.pictures_fetch && (self.files.block_list.is_none() || self.list_held.load(Ordering::Relaxed))
    }

    /// The picture map's entry for the document `doc`. The caller has
    /// checked that the chain's finalized state names `doc` for the
    /// identity now: an entry counts only then.
    pub fn entry(&self, doc: &Cid) -> Option<Copied> {
        self.pictures.read().unwrap_or_else(PoisonError::into_inner).entry(doc)
    }

    /// Whether an entry's refreshed document is read in place of the move
    /// document.
    pub fn refreshed_on(&self) -> bool {
        self.files.refreshed
    }

    /// Whether the picture map's entries are used ([`Files::copies`]).
    pub fn copies(&self) -> bool {
        self.files.copies
    }

    /// The checked bytes held for `c` as an item of `kind`: never a blocked
    /// CID's, never a picture's while [`Content::pictures_shown`] is false,
    /// never bytes over the kind's size or, for an image, of a type not
    /// shown.
    pub fn held(&self, c: &Cid, kind: Kind) -> Option<Vec<u8>> {
        if self.blocked(c) || (kind == Kind::Image && !self.pictures_shown()) {
            return None;
        }
        let b = self.cache.get(c)?;
        if kind.takes(&b) {
            Some(b)
        } else {
            self.cache.remove(c);
            None
        }
    }

    /// Forgets the copy of `c`, held or not, and waits [`RETRY_AFTER`]
    /// before fetching it again: for a document whose bytes check but which
    /// isn't the identity's (another identity's, or another version).
    pub fn refuse(&self, c: &Cid) {
        self.cache.remove(c);
        self.jobs().failed.insert(*c, Instant::now());
    }

    /// Where `c` stands, and when it is neither held nor blocked, a fetch
    /// asked for: queued unless it is already, failed less than
    /// [`RETRY_AFTER`] ago, or [`MOST_WAITING`] items wait.
    pub fn want(&self, c: &Cid, kind: Kind) -> State {
        if self.blocked(c) {
            return State::Blocked;
        }
        if kind == Kind::Image && !self.pictures_fetch {
            return State::Off;
        }
        if kind == Kind::Image && !self.pictures_shown() {
            return State::NoList;
        }
        if self.cache.holds(c) {
            return State::Held;
        }
        if self.fetch.is_none() || self.gateways.is_empty() {
            return State::Off;
        }
        let mut j = self.jobs();
        if j.busy == Some(*c) || j.queue.iter().any(|(q, _)| q == c) {
            return State::Fetching;
        }
        if j.failed.get(c).is_some_and(|at| at.elapsed() < RETRY_AFTER) {
            return State::NotYet;
        }
        if j.queue.len() >= MOST_WAITING {
            return State::NotYet;
        }
        j.failed.remove(c);
        j.queue.push_back((*c, kind));
        self.ready.notify_one();
        State::Fetching
    }

    /// Asks the gateways for `c`, starting at the next one each time; the
    /// first bytes that check are kept.
    ///
    /// # Errors
    ///
    /// Nothing fetched or kept, with each gateway's answer, in words.
    pub fn fetch_one(&self, c: &Cid, kind: Kind) -> Result<(), String> {
        if kind == Kind::Image && !self.pictures_fetch {
            return Err("this release fetches no pictures".into());
        }
        // The list can change while the request waits in the queue, or
        // while a gateway answers. Check before each request and keep the
        // last check and cache write together with respect to list changes.
        let refusal = |list: &BlockList| {
            if list.contains(c) {
                Some("it is on the block list".to_string())
            } else if kind == Kind::Image && !self.pictures_shown() {
                Some("the block list isn't here yet".to_string())
            } else {
                None
            }
        };
        let blocked = || refusal(&self.block.read().unwrap_or_else(PoisonError::into_inner));
        let b = self.ask_gateways(c, kind.most(), |b| kind.takes(b), kind.what(), blocked)?;
        let list = self.block.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(why) = refusal(&list) {
            return Err(why);
        }
        self.cache.put(c, &b).map_err(|e| format!("it couldn't be kept: {e}"))
    }

    /// The first bytes a gateway gives for `c` that are the block `c`
    /// names, at most `most` long and taken by `takes` (else not a `what`
    /// this computer shows), asking the gateways in turn within
    /// [`ITEM_TIMEOUT`]. `stop`, asked before each gateway, gives up with
    /// its reason.
    fn ask_gateways(
        &self,
        c: &Cid,
        most: usize,
        takes: impl Fn(&[u8]) -> bool,
        what: &str,
        stop: impl Fn() -> Option<String>,
    ) -> Result<Vec<u8>, String> {
        let Some(fetch) = self.fetch.as_ref() else {
            return Err("this computer fetches nothing from IPFS".into());
        };
        let n = self.gateways.len();
        if n == 0 {
            return Err("no IPFS gateway is set".into());
        }
        let first = (self.turn.fetch_add(1, Ordering::Relaxed) % n as u64) as usize;
        let start = Instant::now();
        let mut why = Vec::new();
        for i in 0..n {
            if self.stopping() {
                return Err("this computer's node is stopping".into());
            }
            if let Some(s) = stop() {
                return Err(s);
            }
            if start.elapsed() >= ITEM_TIMEOUT {
                why.push("no time left for the other gateways".to_string());
                break;
            }
            let g = &self.gateways[(first + i) % n];
            match fetch(&gateway_url(g, c), most as u64) {
                Ok(b) if !checks(c, &b) => why.push(format!("{g}: bytes that aren't this CID's")),
                Ok(b) if !takes(&b) => why.push(format!("{g}: not a {what} this computer shows")),
                Ok(b) => return Ok(b),
                Err(e) => why.push(format!("{g}: {e}")),
            }
        }
        Err(why.join("; "))
    }

    /// Takes the next waiting item, fetches it and records how it went:
    /// false when none waits.
    pub fn work_one(&self) -> bool {
        let job = {
            let mut j = self.jobs();
            let job = j.queue.pop_front();
            j.busy = job.map(|(c, _)| c);
            job
        };
        let Some((c, kind)) = job else { return false };
        let ok = self.fetch_one(&c, kind).is_ok();
        self.done(&c, ok);
        true
    }

    fn done(&self, c: &Cid, ok: bool) {
        let mut j = self.jobs();
        j.busy = None;
        j.failed.retain(|_, at| at.elapsed() < RETRY_AFTER);
        if ok {
            j.failed.remove(c);
        } else {
            j.failed.insert(*c, Instant::now());
        }
    }

    /// Reads the block list and the mapping from their files again, the
    /// mapping only while its entries are used ([`Files::copies`]): an
    /// absent file is no list or no mapping, and no problem; a file that
    /// can't be read leaves what was in force before. The problems, in
    /// words.
    pub fn reload(&self) -> Vec<String> {
        let mut problems = Vec::new();
        match self.files.block_list.as_deref().map(read_file) {
            None => self.set_block_list(BlockList::default()),
            Some(Ok(None)) => {
                // No list held: none applies, and no picture is fetched or
                // shown until one is.
                let mut current = self.block.write().unwrap_or_else(PoisonError::into_inner);
                self.list_held.store(false, Ordering::Relaxed);
                *current = BlockList::default();
                if self.files.block_list_is_6529 && !self.said_no_list.swap(true, Ordering::Relaxed) {
                    tracing::info!(
                        "no block list yet: 6529's list comes with the release check, and until it does this computer \
                         shows identities' details without their pictures"
                    );
                }
            }
            Some(Ok(Some(b))) => match parse_block_list(&b) {
                Ok(l) => self.set_block_list(l),
                Err(e) => problems.push(format!("the block list can't be read, so the one before stays: {e}")),
            },
            Some(Err(e)) => problems.push(format!("the block list can't be read, so the one before stays: {e}")),
        }
        // the map is read only while its entries are used
        let map = if self.files.copies { self.files.pictures.as_deref() } else { None };
        match map.map(read_file) {
            None | Some(Ok(None)) => self.set_pictures(Pictures::default()),
            Some(Ok(Some(b))) => match parse_pictures(&b, &self.files.network_id) {
                Ok(Some(p)) => self.set_pictures(p),
                // A map of another chain names none of this chain's
                // documents.
                Ok(None) => self.set_pictures(Pictures::default()),
                Err(e) => {
                    problems.push(format!("the list of copied pictures can't be read, so the one before stays: {e}"))
                }
            },
            Some(Err(e)) => {
                problems.push(format!("the list of copied pictures can't be read, so the one before stays: {e}"))
            }
        }
        problems
    }

    /// Fetches the block list and the picture map the release check's
    /// newest list points to ([`Content::with_pointers`]), part by part,
    /// each part checked against its CID and the whole against the list's
    /// size and sha256, and writes each whole in place of its file. A file
    /// that already is the one named is left as it is. Only 6529's block
    /// list is written, never the operator's own; the picture map only
    /// while its entries are used ([`Files::copies`]). No pointers, or none
    /// for a file: nothing fetched, and nothing wrong. Whether a file
    /// changed, and the problems in words; a file that fails stays as it
    /// was.
    pub fn follow(&self) -> (bool, Vec<String>) {
        let Some(p) = self.pointers.as_ref().and_then(|f| f()) else {
            return (false, Vec::new());
        };
        let list = if self.files.block_list_is_6529 { self.files.block_list.as_deref() } else { None };
        let map = if self.files.copies { self.files.pictures.as_deref() } else { None };
        let mut changed = false;
        let mut problems = Vec::new();
        for (what, pointer, path, most) in [
            ("the block list", p.block_list.as_ref(), list, MAX_BLOCK_LIST_BYTES),
            ("the list of copied pictures", p.pictures.as_ref(), map, MAX_MAP_BYTES),
        ] {
            let (Some(pointer), Some(path)) = (pointer, path) else { continue };
            match self.follow_one(pointer, path, most) {
                Ok(c) => changed |= c,
                Err(e) => {
                    problems.push(format!("{what} the release list names wasn't fetched; the one before stays: {e}"))
                }
            }
        }
        (changed, problems)
    }

    fn follow_one(&self, p: &ContentPointer, path: &Path, most: usize) -> Result<bool, String> {
        p.check(most)?;
        if read_file(path).ok().flatten().is_some_and(|b| sha256_hex(&b) == p.sha256) {
            return Ok(false);
        }
        let mut parts = Vec::with_capacity(p.parts.len());
        for c in p.part_cids() {
            parts.push(self.ask_gateways(&c, PART_BYTES, |_| true, "part", || None)?);
        }
        let whole = p.assemble(most, &parts)?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("it couldn't be written: {e}"))?;
        }
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(TMP);
        write_whole(Path::new(&tmp), path, &whole).map_err(|e| format!("it couldn't be written: {e}"))?;
        Ok(true)
    }

    /// Whether the node has said that it has no block list yet.
    pub fn said_no_list(&self) -> bool {
        self.said_no_list.load(Ordering::Relaxed)
    }

    /// Reads the files ([`Content::reload`]), then starts the one thread
    /// that fetches what [`Content::want`] queues and reads the files again
    /// every [`RELOAD_EVERY`], and with pointers the one that follows the
    /// release list.
    ///
    /// # Errors
    ///
    /// A thread couldn't start.
    pub fn spawn(self: &Arc<Self>) -> io::Result<()> {
        for why in self.reload() {
            tracing::warn!("{why}");
        }
        if self.pointers.is_some() {
            let me = Arc::clone(self);
            let t = std::thread::Builder::new().name("ipfs-follow".into()).spawn(move || me.follow_loop())?;
            self.threads().push(t);
        }
        let me = Arc::clone(self);
        let t = std::thread::Builder::new().name("ipfs-content".into()).spawn(move || me.run())?;
        self.threads().push(t);
        Ok(())
    }

    fn threads(&self) -> MutexGuard<'_, Vec<std::thread::JoinHandle<()>>> {
        self.threads.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether [`Content::stop`] has been called.
    fn stopping(&self) -> bool {
        self.jobs().stop
    }

    /// Ends the threads [`Content::spawn`] started and waits until they
    /// have: each ends after the gateway request it is on, and asks no
    /// other. Once it returns, nothing of this content writes to its
    /// folder, so the next run may open the same one.
    pub fn stop(&self) {
        self.jobs().stop = true;
        self.ready.notify_all();
        self.follow_wake.notify_all();
        let threads = std::mem::take(&mut *self.threads());
        let me = std::thread::current().id();
        for t in threads {
            if t.thread().id() != me {
                let _ = t.join();
            }
        }
    }

    /// Follows the release list ([`Content::follow`]) at the start and
    /// every [`RELOAD_EVERY`], and reads the files again when one changed.
    /// A problem is said once, until it changes, and never once the content
    /// is stopping: a stop ends the request it lands on.
    fn follow_loop(&self) {
        let mut said = Vec::new();
        loop {
            let (changed, problems) = self.follow();
            // stopped during the follow: nothing went wrong
            if self.stopping() {
                return;
            }
            if problems != said {
                for why in &problems {
                    tracing::warn!("{why}");
                }
                said = problems;
            }
            if changed {
                for why in self.reload() {
                    tracing::warn!("{why}");
                }
            }
            let until = Instant::now() + RELOAD_EVERY;
            let mut j = self.jobs();
            loop {
                if j.stop {
                    return;
                }
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                j = match self.follow_wake.wait_timeout(j, left) {
                    Ok((g, _)) => g,
                    Err(e) => e.into_inner().0,
                };
            }
        }
    }

    fn run(&self) {
        let mut read_at = Instant::now();
        loop {
            let waiting = {
                let mut j = self.jobs();
                loop {
                    if j.stop {
                        return;
                    }
                    if !j.queue.is_empty() {
                        break true;
                    }
                    let wait = RELOAD_EVERY.saturating_sub(read_at.elapsed());
                    if wait.is_zero() {
                        break false;
                    }
                    j = match self.ready.wait_timeout(j, wait) {
                        Ok((g, _)) => g,
                        Err(e) => e.into_inner().0,
                    };
                }
            };
            if waiting {
                self.work_one();
            } else {
                for why in self.reload() {
                    tracing::warn!("{why}");
                }
                read_at = Instant::now();
            }
        }
    }
}

/// The sha256 of `b`, as 64 lowercase hex digits.
fn sha256_hex(b: &[u8]) -> String {
    digest(&cid(b)).iter().map(|x| format!("{x:02x}")).collect()
}

/// A file's bytes; `None` when it is absent.
fn read_file(p: &Path) -> io::Result<Option<Vec<u8>>> {
    match std::fs::read(p) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests;
