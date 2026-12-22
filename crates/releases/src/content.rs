//! What a node shows beside the chain and receives outside it: the picture
//! map, the block list, and the pointers to both that `releases.json` may
//! carry (`docs/releases-feed.md` section 2.8).
//!
//! **CIDs.** A [`Cid`] is the 36 bytes the node's document store holds:
//! CIDv1, codec raw (0x55), sha2-256, so [`CID_PREFIX`] and the sha256 of
//! the bytes it names. As text ([`cid_text`]) it is multibase `b`, then RFC
//! 4648 base32 in lowercase without padding: `bafkrei` and 52 more letters.
//!
//! **The picture map** ([`PictureMap`], the node's `content/pictures`) is
//! JSON:
//!
//! ```text
//! { "format": 1, "chain": "0x<networkId>", "built": "YYYY-MM-DDTHH:MM:SSZ",
//!   "entries": [ { "doc": CID, "avatar": text, "picture": CID, "refreshed": CID }, ... ] }
//! ```
//!
//! It maps an identity's profile document `doc`, the one its `Profile`
//! record names, to:
//! - `picture`, the picture its `avatar` value (a web address) pointed at,
//!   as its own CID, with that `avatar` value byte for byte;
//! - `refreshed`, a refreshed document: `doc`'s fields with the public ones
//!   brought up to date. Its `principal` and `version` are the identity's,
//!   its `prev` is `doc`'s CID and its `sig` is empty.
//!
//! An entry applies only while the identity's `Profile` record still names
//! `doc`. Once the holder signs a document of their own it never applies
//! again. The node checks every byte it fetches against its CID.
//!
//! Its rules ([`PictureMap::parse`]):
//! - `format` is 1;
//! - entries are strictly ascending by `doc` as text, at most
//!   [`MAX_MAP_ENTRIES`];
//! - each entry has `avatar` and `picture` together, `refreshed`, or both,
//!   and neither CID is `doc`;
//! - an `avatar` is 1 to [`MAX_AVATAR_BYTES`] bytes with no control
//!   characters.
//!
//! A map of another chain is not this node's. One that breaks a rule is
//! refused whole. Fields it doesn't know are ignored.
//!
//! **The block list** ([`BlockList`], the node's `content/block-list`) is a
//! strict subset of the IPFS compact denylist format, version 1 (IPIP-383,
//! a `.deny` file), so the same file serves an IPFS node too:
//!
//! ```text
//! version: 1
//! name: a list
//! sequence: 3
//! published: 2026-12-12T12:00:00Z
//! ---
//! # a comment
//! /ipfs/<CID> reason:copyright
//! !/ipfs/<CID>
//! //<double hash> reason:abuse
//! ```
//!
//! - **Header.** Optional: the lines before the first line `---` in the
//!   first MiB. Of its global `hints:`, one is read: `double_hash_fn`.
//!   When it names a function other than sha2-256 (`sha2-256` or
//!   `sha256`), legacy double hashes are skipped.
//! - **Items.** `/ipfs/<CID>` (or `/ipfs/<CID>/*`) blocks the CID's sha2-256
//!   digest, whatever its codec, as IPIP-383 blocks by multihash.
//!   `!/ipfs/<CID>` unblocks it, and the last line that names a digest
//!   wins.
//! - **CID forms.** A CIDv1 in base32 `b` or a CIDv0 `Qm...`.
//! - **Double hashes** (IPIP-383 `//`), which block content without naming
//!   it:
//!   - `//<multihash>`: a base58btc sha2-256 multihash of the content's own
//!     multihash written in base58btc (`Qm...`, its CIDv0). It blocks that
//!     content whatever its codec.
//!   - `//<64 lowercase hex digits>` (legacy): the sha256 of a CIDv1 in
//!     base32 and `/`. It names one CID, codec included; a node holds raw
//!     CIDs only, so it blocks the content only when that CID is raw.
//!
//!   `!//...` unblocks a double hash. An unblock cancels a rule of its own
//!   form only: a content blocked both plainly and by a double hash stays
//!   blocked until both are unblocked. A double hash made of a path is
//!   held and never matches: a node blocks CIDs, not paths.
//! - **Skipped, never an error.** Every other rule (a path, `/ipns/`, a
//!   double hash by another hash function) is skipped and counted
//!   ([`BlockList::skipped`]), as IPIP-383 allows.
//! - **Reasons.** The `reason` hint is one of [`REASONS`]; any other reads
//!   as `other`.
//!
//! **The pointers** ([`ContentPointers`], `releases.json`'s `content`): each
//! file is cut into parts of [`PART_BYTES`], the last one shorter, each a
//! raw block named by its CID. A node fetches the parts through its own IPFS
//! gateways and joins them with [`ContentPointer::assemble`], which checks
//! each part against its CID and the whole against `sha256` and `bytes`.
//!
//! Everything here is pure: the node hands it bytes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::time;

/// A raw sha2-256 CIDv1: [`CID_PREFIX`] and a sha256 digest.
pub type Cid = [u8; 36];

/// CIDv1, codec raw (0x55), multihash sha2-256 (0x12) of 32 bytes (0x20).
pub const CID_PREFIX: [u8; 4] = [0x01, 0x55, 0x12, 0x20];

/// The picture map's format this crate reads.
pub const MAP_FORMAT: u64 = 1;

/// The largest picture map read.
pub const MAX_MAP_BYTES: usize = 64 << 20;

/// Entries in one picture map, at most.
pub const MAX_MAP_ENTRIES: usize = 262_144;

/// The longest `avatar` value: a profile document's longest value.
pub const MAX_AVATAR_BYTES: usize = 65_536;

/// The largest block list read.
pub const MAX_BLOCK_LIST_BYTES: usize = 8 << 20;

/// Rule lines in one block list, at most.
pub const MAX_BLOCK_RULES: usize = 1 << 20;

/// A rule line longer than this is skipped.
pub const MAX_RULE_BYTES: usize = 4096;

/// How far into a block list its header may end (IPIP-383: 1 MiB).
pub const MAX_HEADER_BYTES: usize = 1 << 20;

/// The reasons a block list's `reason` hint may give; any other reads as
/// the last, `other`. A reason never changes what is blocked.
pub const REASONS: [&str; 8] =
    ["copyright", "privacy", "impersonation", "abuse", "illegal", "malware", "spam", "other"];

/// The size of every part of a file a pointer names but the last: IPFS's
/// usual largest block, so each part is one raw block.
pub const PART_BYTES: usize = 1 << 20;

/// Parts of one file, at most.
pub const MAX_PARTS: usize = 64;

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// The CID of `bytes`.
pub fn cid_of(bytes: &[u8]) -> Cid {
    let mut c = [0u8; 36];
    c[..4].copy_from_slice(&CID_PREFIX);
    c[4..].copy_from_slice(&Sha256::digest(bytes));
    c
}

/// The sha256 digest a CID names.
pub fn digest_of(cid: &Cid) -> [u8; 32] {
    let mut d = [0u8; 32];
    d.copy_from_slice(&cid[4..]);
    d
}

/// Whether `bytes` are the bytes `cid` names.
pub fn names(cid: &Cid, bytes: &[u8]) -> bool {
    Sha256::digest(bytes)[..] == cid[4..]
}

fn base32(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 8 / 5 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            s.push(char::from(B32[((acc >> bits) & 31) as usize]));
        }
        acc &= (1u32 << bits) - 1;
    }
    if bits > 0 {
        s.push(char::from(B32[((acc << (5 - bits)) & 31) as usize]));
    }
    s
}

/// RFC 4648 base32, lowercase, no padding. `None` for any other character,
/// a dangling character or tail bits that aren't zero, so each byte string
/// has one text.
fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1u32 << bits) - 1;
        }
    }
    (acc == 0 && bits < 5).then_some(out)
}

/// Bitcoin's base58 of `bytes`, as a CIDv0 is written.
fn base58(bytes: &[u8]) -> String {
    // Little-endian base-58 digits while they are built.
    let mut digits: Vec<u8> = Vec::new();
    for &b in bytes {
        let mut carry = u32::from(b);
        for d in &mut digits {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    std::iter::repeat_n('1', zeros).chain(digits.iter().rev().map(|&d| char::from(B58[usize::from(d)]))).collect()
}

/// Bitcoin's base58, as a CIDv0 is written. `None` for any other character.
fn base58_decode(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() > 128 {
        return None;
    }
    // Little-endian while it is built.
    let mut out: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let mut carry = u32::try_from(B58.iter().position(|&x| x == c)?).ok()?;
        for byte in &mut out {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            out.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    out.extend(std::iter::repeat_n(0, s.bytes().take_while(|&c| c == b'1').count()));
    out.reverse();
    Some(out)
}

/// An unsigned LEB128 number, as multiformats write them.
fn varint(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..9u32 {
        let x = *b.get(*at)?;
        *at += 1;
        v |= u64::from(x & 0x7f) << (7 * i);
        if x & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// A CID as text: `b` and base32.
pub fn cid_text(cid: &Cid) -> String {
    format!("b{}", base32(cid))
}

/// A raw sha2-256 CID from its text. `None` for any other text, CID form,
/// codec or hash.
pub fn cid_from_text(s: &str) -> Option<Cid> {
    let c: Cid = base32_decode(s.strip_prefix('b')?)?.try_into().ok()?;
    (c[..4] == CID_PREFIX).then_some(c)
}

/// The sha2-256 digest a CID's multihash holds, whatever its codec: a CIDv1
/// in base32 (`b`) or a CIDv0 (`Qm`). `None` for another form or hash
/// function. A block list blocks by this digest.
pub fn sha256_of_any_cid(s: &str) -> Option<[u8; 32]> {
    let multihash = if let Some(rest) = s.strip_prefix('b') {
        let b = base32_decode(rest)?;
        let mut at = 0;
        if varint(&b, &mut at)? != 1 {
            return None;
        }
        // The codec: a block list blocks by multihash, whatever it is.
        varint(&b, &mut at)?;
        b.get(at..)?.to_vec()
    } else if s.len() == 46 && s.starts_with("Qm") {
        base58_decode(s)?
    } else {
        return None;
    };
    if multihash.len() != 34 || multihash[..2] != [0x12, 0x20] {
        return None;
    }
    let mut d = [0u8; 32];
    d.copy_from_slice(&multihash[2..]);
    Some(d)
}

fn hex_bytes32(s: &str) -> Option<[u8; 32]> {
    if !crate::feed::is_hex(s, 64) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

// ------------------------------------------------------------ the picture map

/// One entry of the picture map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapEntry {
    /// The profile document an identity's `Profile` record names.
    pub doc: Cid,
    /// The `avatar` value that document holds, byte for byte: present
    /// exactly when `picture` is.
    pub avatar: Option<String>,
    /// The picture `avatar` pointed at, as its own CID.
    pub picture: Option<Cid>,
    /// A refreshed document for the identity.
    pub refreshed: Option<Cid>,
}

/// The picture map.
#[derive(Clone, Debug)]
pub struct PictureMap {
    built: String,
    /// In the file's order: by `doc` as text.
    entries: Vec<MapEntry>,
    /// Each entry's `doc` and place in `entries`, by `doc`'s bytes.
    by_doc: Vec<(Cid, usize)>,
}

/// The format alone: the other fields are skipped as they are read.
#[derive(Deserialize)]
struct MapHead {
    #[serde(default)]
    format: Option<u64>,
}

#[derive(Deserialize)]
struct MapFile {
    chain: String,
    built: String,
    #[serde(deserialize_with = "capped_entries")]
    entries: Vec<MapLine>,
}

/// `entries`, refused at the first entry past [`MAX_MAP_ENTRIES`], before
/// any more are read.
fn capped_entries<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<MapLine>, D::Error> {
    struct Capped;
    impl<'de> serde::de::Visitor<'de> for Capped {
        type Value = Vec<MapLine>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "a list of at most {MAX_MAP_ENTRIES} entries")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(line) = seq.next_element::<MapLine>()? {
                if out.len() == MAX_MAP_ENTRIES {
                    return Err(serde::de::Error::custom(format!("more than {MAX_MAP_ENTRIES} entries")));
                }
                out.push(line);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Capped)
}

#[derive(Deserialize)]
struct MapLine {
    doc: String,
    #[serde(default)]
    avatar: Option<String>,
    #[serde(default)]
    picture: Option<String>,
    #[serde(default)]
    refreshed: Option<String>,
}

impl PictureMap {
    /// Reads a picture map for the chain `network_id`. `Ok(None)` when the
    /// map is another chain's.
    ///
    /// # Errors
    ///
    /// The first rule the file breaks: the node keeps the map it held.
    pub fn parse(bytes: &[u8], network_id: &[u8; 32]) -> Result<Option<PictureMap>, String> {
        if bytes.len() > MAX_MAP_BYTES {
            return Err(format!("{} bytes, more than {MAX_MAP_BYTES}", bytes.len()));
        }
        // The format first, so a later map reads as "a later format", not
        // as malformed. Neither read builds the file as a tree: fields not
        // read are skipped, and the entries stop at the cap.
        let head: MapHead = serde_json::from_slice(bytes).map_err(|e| format!("not a picture map: {e}"))?;
        match head.format {
            Some(MAP_FORMAT) => {}
            Some(f) => return Err(format!("format {f}: a later release reads it")),
            None => return Err("no format".into()),
        }
        let file: MapFile = serde_json::from_slice(bytes).map_err(|e| format!("not a picture map: {e}"))?;
        let chain = file.chain.strip_prefix("0x").and_then(hex_bytes32);
        let Some(chain) = chain else {
            return Err(format!("chain {:?} is 0x and 64 lowercase hex digits", file.chain));
        };
        if &chain != network_id {
            return Ok(None);
        }
        if time::parse_utc(&file.built).is_none() {
            return Err(format!("built {:?} is not YYYY-MM-DDTHH:MM:SSZ", file.built));
        }
        let mut entries = Vec::with_capacity(file.entries.len());
        for (i, l) in file.entries.iter().enumerate() {
            entries.push(map_entry(i, l)?);
            if i > 0 && file.entries[i - 1].doc >= l.doc {
                return Err(format!("entry {i}: entries go strictly up by doc"));
            }
        }
        let mut by_doc: Vec<(Cid, usize)> = entries.iter().enumerate().map(|(i, e)| (e.doc, i)).collect();
        by_doc.sort_unstable();
        Ok(Some(PictureMap { built: file.built, entries, by_doc }))
    }

    /// The entry for the profile document `doc`.
    pub fn get(&self, doc: &Cid) -> Option<&MapEntry> {
        let k = self.by_doc.binary_search_by(|(c, _)| c.cmp(doc)).ok()?;
        self.entries.get(self.by_doc[k].1)
    }

    /// Every entry, in the file's order (by `doc` as text).
    pub fn entries(&self) -> &[MapEntry] {
        &self.entries
    }

    /// The number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the map has no entry.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// When the map was built, `YYYY-MM-DDTHH:MM:SSZ`.
    pub fn built(&self) -> &str {
        &self.built
    }
}

fn map_entry(i: usize, l: &MapLine) -> Result<MapEntry, String> {
    let cid = |what: &str, s: &str| {
        cid_from_text(s).ok_or_else(|| format!("entry {i}: {what} is not a raw sha2-256 CID in base32"))
    };
    let doc = cid("doc", &l.doc)?;
    let picture = l.picture.as_deref().map(|p| cid("picture", p)).transpose()?;
    let refreshed = l.refreshed.as_deref().map(|r| cid("refreshed", r)).transpose()?;
    if l.avatar.is_some() != picture.is_some() {
        return Err(format!("entry {i}: avatar and picture come together"));
    }
    if picture.is_none() && refreshed.is_none() {
        return Err(format!("entry {i}: no picture and no refreshed document"));
    }
    if picture == Some(doc) || refreshed == Some(doc) {
        return Err(format!("entry {i}: a CID that is the document's own"));
    }
    if let Some(a) = &l.avatar {
        if a.is_empty() || a.len() > MAX_AVATAR_BYTES || a.chars().any(char::is_control) {
            return Err(format!("entry {i}: avatar is 1 to {MAX_AVATAR_BYTES} bytes with no control characters"));
        }
    }
    Ok(MapEntry { doc, avatar: l.avatar.clone(), picture, refreshed })
}

// ------------------------------------------------------------- the block list

/// The block list: the content a node never fetches, keeps or serves,
/// each with its reason, by sha2-256 digest or by double hash.
#[derive(Clone, Debug, Default)]
pub struct BlockList {
    /// Plain rules: the digest a CID names.
    blocked: BTreeMap<[u8; 32], &'static str>,
    /// Double hashes: the sha256 of a content's multihash in base58btc.
    hashed: BTreeMap<[u8; 32], &'static str>,
    /// Legacy double hashes: the sha256 of `CIDV1BASE32/`.
    legacy: BTreeMap<[u8; 32], &'static str>,
    /// The header's `double_hash_fn` hint names a function other than
    /// sha2-256, so legacy double hashes are skipped.
    legacy_unread: bool,
    skipped: usize,
    name: Option<String>,
    sequence: Option<u64>,
}

/// A rule's form, and so the map it goes in.
#[derive(Clone, Copy)]
enum Form {
    Plain,
    Hashed,
    Legacy,
}

/// The form and key of a rule's target: `/ipfs/<CID>`, `//<multihash>` or
/// `//<hex>`. `None` for a rule it doesn't take.
fn rule_key(target: &str) -> Option<(Form, [u8; 32])> {
    if let Some(h) = target.strip_prefix("//") {
        if let Some(k) = hex_bytes32(h) {
            return Some((Form::Legacy, k));
        }
        let multihash = base58_decode(h)?;
        if multihash.len() != 34 || multihash[..2] != [0x12, 0x20] {
            return None;
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&multihash[2..]);
        return Some((Form::Hashed, k));
    }
    let cid = target.strip_prefix("/ipfs/")?;
    Some((Form::Plain, sha256_of_any_cid(cid.strip_suffix("/*").unwrap_or(cid))?))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut d = [0u8; 32];
    d.copy_from_slice(&Sha256::digest(bytes));
    d
}

fn reason_word(w: &str) -> &'static str {
    REASONS.iter().copied().find(|r| *r == w).unwrap_or("other")
}

impl BlockList {
    /// Reads a block list.
    ///
    /// # Errors
    ///
    /// When the file is too large, isn't UTF-8, has more than
    /// [`MAX_BLOCK_RULES`] rules, or has a header that doesn't read (IPIP-383:
    /// abort): a line that isn't `key: value`, a `version` other than 1 or a
    /// `sequence` that isn't a whole number. The node keeps the list it held.
    /// A rule it doesn't take is skipped, never an error.
    pub fn parse(bytes: &[u8]) -> Result<BlockList, String> {
        if bytes.len() > MAX_BLOCK_LIST_BYTES {
            return Err(format!("{} bytes, more than {MAX_BLOCK_LIST_BYTES}", bytes.len()));
        }
        let text = std::str::from_utf8(bytes).map_err(|e| format!("not UTF-8: {e}"))?;
        let mut list = BlockList::default();
        // The header: the lines before the first `---` that starts in the
        // first MiB. Without one, every line is an item.
        let mut items = text;
        let mut offset = 0;
        for l in text.split('\n') {
            if offset >= MAX_HEADER_BYTES {
                break;
            }
            if l.strip_suffix('\r').unwrap_or(l) == "---" {
                list.header(&text[..offset])?;
                items = text.get(offset + l.len() + 1..).unwrap_or("");
                break;
            }
            offset += l.len() + 1;
        }
        let legacy_read = !list.legacy_unread;
        let mut rules = 0;
        for line in items.split('\n') {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            rules += 1;
            if rules > MAX_BLOCK_RULES {
                return Err(format!("more than {MAX_BLOCK_RULES} rules"));
            }
            if line.len() > MAX_RULE_BYTES {
                list.skipped += 1;
                continue;
            }
            let (unblock, rule) = match line.strip_prefix('!') {
                Some(r) => (true, r),
                None => (false, line),
            };
            let mut words = rule.split_whitespace();
            let key = rule_key(words.next().unwrap_or(""));
            let Some((form, key)) = key.filter(|&(f, _)| legacy_read || !matches!(f, Form::Legacy)) else {
                list.skipped += 1;
                continue;
            };
            let map = match form {
                Form::Plain => &mut list.blocked,
                Form::Hashed => &mut list.hashed,
                Form::Legacy => &mut list.legacy,
            };
            if unblock {
                map.remove(&key);
            } else {
                let reason = words.find_map(|h| h.strip_prefix("reason:")).map_or("other", reason_word);
                map.insert(key, reason);
            }
        }
        Ok(list)
    }

    fn header(&mut self, text: &str) -> Result<(), String> {
        // Whether the indented lines are the `hints:` map's.
        let mut in_hints = false;
        for (n, l) in text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).enumerate() {
            if l.trim().is_empty() || l.trim_start().starts_with('#') {
                continue;
            }
            // A map's indented lines: of `hints:`, only `double_hash_fn`.
            if l.starts_with([' ', '\t']) {
                if let Some((hint, value)) = l.split_once(':').filter(|_| in_hints) {
                    let value = value.trim().trim_matches(|c| c == '"' || c == '\'');
                    if hint.trim() == "double_hash_fn" {
                        self.legacy_unread = !matches!(value.to_ascii_lowercase().as_str(), "sha2-256" | "sha256");
                    }
                }
                continue;
            }
            let Some((key, value)) = l.split_once(':') else {
                return Err(format!("header line {}: not `key: value`", n + 1));
            };
            let value = value.trim().trim_matches(|c| c == '"' || c == '\'');
            in_hints = key.trim() == "hints";
            match key.trim() {
                "version" if value != "1" => return Err(format!("version {value:?}: a later release reads it")),
                "name" => self.name = Some(value.to_string()),
                "sequence" => {
                    let s = value.parse().map_err(|_| format!("sequence {value:?} is not a whole number"))?;
                    self.sequence = Some(s);
                }
                // `published` and other keys: for people, never read.
                _ => {}
            }
        }
        Ok(())
    }

    /// Whether the list blocks the content whose sha2-256 digest is
    /// `digest` ([`BlockList::reason`]).
    pub fn is_blocked(&self, digest: &[u8; 32]) -> bool {
        self.reason(digest).is_some()
    }

    /// Whether the list blocks `cid`. A node asks this of each CID it
    /// would fetch, keep or serve: the list holds no set of blocked CIDs to
    /// compare against, as a double hash names none.
    pub fn is_blocked_cid(&self, cid: &Cid) -> bool {
        self.is_blocked(&digest_of(cid))
    }

    /// Why the list blocks the content whose sha2-256 digest is `digest`,
    /// one of [`REASONS`]: a plain rule that names a CID of that digest, a
    /// double hash of its multihash, or a legacy double hash of its raw CID,
    /// in that order.
    pub fn reason(&self, digest: &[u8; 32]) -> Option<&'static str> {
        if let Some(r) = self.blocked.get(digest) {
            return Some(*r);
        }
        if !self.hashed.is_empty() {
            let mut multihash = [0u8; 34];
            multihash[..2].copy_from_slice(&[0x12, 0x20]);
            multihash[2..].copy_from_slice(digest);
            if let Some(r) = self.hashed.get(&sha256(base58(&multihash).as_bytes())) {
                return Some(*r);
            }
        }
        if !self.legacy.is_empty() {
            let mut cid = [0u8; 36];
            cid[..4].copy_from_slice(&CID_PREFIX);
            cid[4..].copy_from_slice(digest);
            if let Some(r) = self.legacy.get(&sha256(format!("{}/", cid_text(&cid)).as_bytes())) {
                return Some(*r);
            }
        }
        None
    }

    /// The rules skipped: paths, IPNS names, double hashes by other hash
    /// functions and lines that don't read.
    pub fn skipped(&self) -> usize {
        self.skipped
    }

    /// The rules in effect: digests blocked by plain rules, and double
    /// hashes.
    pub fn len(&self) -> usize {
        self.blocked.len() + self.hashed.len() + self.legacy.len()
    }

    /// Whether the list blocks nothing.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The header's `name`.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The header's `sequence`.
    pub fn sequence(&self) -> Option<u64> {
        self.sequence
    }
}

// ---------------------------------------------------------------- the pointers

/// `releases.json`'s `content`: where the picture map and the block list
/// are.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentPointers {
    /// The picture map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pictures: Option<ContentPointer>,
    /// The block list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_list: Option<ContentPointer>,
}

/// One file, as its parts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentPointer {
    /// The whole file's size.
    pub bytes: u64,
    /// The whole file's SHA-256, 64 lowercase hex digits.
    pub sha256: String,
    /// The CIDs of its parts in order, as text: every part but the last
    /// [`PART_BYTES`] long.
    pub parts: Vec<String>,
}

impl ContentPointers {
    /// The rules of `docs/releases-feed.md` 2.8. [`crate::Feed::parse`] reads
    /// a `content` that breaks one as absent; the list's makers refuse it
    /// ([`crate::feed::content_error`]).
    ///
    /// # Errors
    ///
    /// The first rule broken.
    pub fn check(&self) -> Result<(), String> {
        if let Some(p) = &self.pictures {
            p.check(MAX_MAP_BYTES).map_err(|e| format!("pictures: {e}"))?;
        }
        if let Some(b) = &self.block_list {
            b.check(MAX_BLOCK_LIST_BYTES).map_err(|e| format!("block_list: {e}"))?;
        }
        Ok(())
    }
}

impl ContentPointer {
    /// The rules for a file of at most `max` bytes.
    ///
    /// # Errors
    ///
    /// The first rule broken.
    pub fn check(&self, max: usize) -> Result<(), String> {
        if self.bytes == 0 || self.bytes > max as u64 {
            return Err(format!("bytes {} is 1 to {max}", self.bytes));
        }
        if !crate::feed::is_hex(&self.sha256, 64) {
            return Err("sha256 is 64 lowercase hex digits".into());
        }
        let parts = self.bytes.div_ceil(PART_BYTES as u64);
        if self.parts.len() as u64 != parts || self.parts.len() > MAX_PARTS {
            return Err(format!("{} parts for {} bytes, not {parts}", self.parts.len(), self.bytes));
        }
        if let Some(p) = self.parts.iter().find(|p| cid_from_text(p).is_none()) {
            return Err(format!("part {p:?} is not a raw sha2-256 CID in base32"));
        }
        Ok(())
    }

    /// The parts' CIDs, in order (after [`ContentPointer::check`]).
    pub fn part_cids(&self) -> Vec<Cid> {
        self.parts.iter().filter_map(|p| cid_from_text(p)).collect()
    }

    /// The whole file, of at most `max` bytes ([`MAX_MAP_BYTES`] or
    /// [`MAX_BLOCK_LIST_BYTES`]), from its parts' bytes, in order. It checks
    /// parts already fetched: whoever fetches them stops each at
    /// [`PART_BYTES`].
    ///
    /// # Errors
    ///
    /// When the pointer breaks a rule, a part is missing, has the wrong size
    /// or isn't the bytes its CID names, or the whole isn't `bytes` long
    /// with `sha256`.
    pub fn assemble<P: AsRef<[u8]>>(&self, max: usize, parts: &[P]) -> Result<Vec<u8>, String> {
        self.check(max)?;
        let cids = self.part_cids();
        if parts.len() != cids.len() {
            return Err(format!("{} parts, not {}", parts.len(), cids.len()));
        }
        let mut whole = Vec::with_capacity(usize::try_from(self.bytes).unwrap_or(0));
        for (i, (part, cid)) in parts.iter().zip(&cids).enumerate() {
            let part = part.as_ref();
            let last = i + 1 == cids.len();
            if part.is_empty() || part.len() > PART_BYTES || (!last && part.len() != PART_BYTES) {
                return Err(format!("part {i}: {} bytes", part.len()));
            }
            if !names(cid, part) {
                return Err(format!("part {i}: not the bytes its CID names"));
            }
            whole.extend_from_slice(part);
        }
        if whole.len() as u64 != self.bytes {
            return Err(format!("{} bytes, not {}", whole.len(), self.bytes));
        }
        if crate::hex(&Sha256::digest(&whole)) != self.sha256 {
            return Err("the whole file's sha256 differs".into());
        }
        Ok(whole)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: [u8; 32] = [7; 32];

    fn chain_hex(n: u8) -> String {
        format!("0x{}", crate::hex(&[n; 32]))
    }

    /// Three made-up entries, in the file's order.
    fn sample_entries() -> Vec<(Cid, serde_json::Value)> {
        let mut e: Vec<(Cid, serde_json::Value)> = (0..3u8)
            .map(|n| {
                let doc = cid_of(&[b'd', n]);
                let v = serde_json::json!({
                    "doc": cid_text(&doc),
                    "avatar": format!("https://pictures.example.org/{n}.webp?d=1"),
                    "picture": cid_text(&cid_of(&[b'p', n])),
                    "refreshed": cid_text(&cid_of(&[b'r', n])),
                });
                (doc, v)
            })
            .collect();
        e.sort_by_key(|x| cid_text(&x.0));
        e
    }

    fn map_json(entries: Vec<serde_json::Value>) -> serde_json::Value {
        serde_json::json!({
            "format": 1,
            "chain": chain_hex(7),
            "built": "2026-12-12T15:00:00Z",
            "entries": entries,
        })
    }

    fn map_bytes(v: &serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(v).unwrap()
    }

    #[test]
    fn cid_text_vectors() {
        // sha256("") as a raw CIDv1, and RFC 4648's base32 vectors.
        assert_eq!(cid_text(&cid_of(b"")), "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku");
        let published = cid_from_text("bafkreie5cyyazg2mwjwk7foh6qhhev4ize3dkpz5656e6ty6sjn4zyfzjq");
        assert_eq!(published, Some(cid_of(b"example publication")));
        for (raw, text) in [("", ""), ("f", "my"), ("fo", "mzxq"), ("foo", "mzxw6"), ("foobar", "mzxw6ytboi")] {
            assert_eq!(base32(raw.as_bytes()), text);
            assert_eq!(base32_decode(text).unwrap(), raw.as_bytes());
        }
        assert!(base32_decode("mY").is_none(), "uppercase");
        assert!(base32_decode("mz").is_none(), "tail bits not zero");
        assert!(base32_decode("mzxw6y").is_none(), "a dangling character");
    }

    #[test]
    fn cid_from_text_takes_raw_sha256_only() {
        let c = cid_of(b"x");
        assert_eq!(cid_from_text(&cid_text(&c)), Some(c));
        assert!(names(&c, b"x"));
        assert!(!names(&c, b"y"));
        assert_eq!(digest_of(&c)[..], Sha256::digest(b"x")[..]);
        let mut dag = c;
        dag[1] = 0x71;
        assert_eq!(cid_from_text(&cid_text(&dag)), None, "raw codec only");
        assert_eq!(cid_from_text(&cid_text(&c)[1..]), None, "no multibase prefix");
        assert_eq!(cid_from_text(&cid_text(&c).to_uppercase()), None);
        assert_eq!(cid_from_text(&format!("b{}", base32(&c[..35]))), None, "35 bytes");
    }

    #[test]
    fn any_cid_gives_its_multihash() {
        // IPIP-383's example: a CIDv0 and the CIDv1 (dag-pb) of the same
        // multihash.
        let v0 = sha256_of_any_cid("QmVTF1yEejXd9iMgoRTFDxBv7HAz9kuZcQNBzHrceuK9HR").unwrap();
        let v1 = sha256_of_any_cid("bafybeidjwik6im54nrpfg7osdvmx7zojl5oaxqel5cmsz46iuelwf5acja").unwrap();
        assert_eq!(v0, v1);
        let c = cid_of(b"x");
        assert_eq!(sha256_of_any_cid(&cid_text(&c)), Some(digest_of(&c)));
        assert_eq!(sha256_of_any_cid("QmVTF1yEejXd9iMgoRTFDxBv7HAz9kuZcQNBzHrceuK9H0"), None, "0 isn't base58");
        assert_eq!(sha256_of_any_cid("zQmVTF1yEejXd9iMgoRTFDxBv7HAz9kuZcQNBzHrceuK9HR"), None, "base58 CIDv1");
        let mut blake = c.to_vec();
        blake[2] = 0x1e;
        assert_eq!(sha256_of_any_cid(&format!("b{}", base32(&blake))), None, "another hash function");
    }

    #[test]
    fn a_map_reads_and_finds_its_entries() {
        let e = sample_entries();
        let v = map_json(e.iter().map(|x| x.1.clone()).collect());
        let m = PictureMap::parse(&map_bytes(&v), &CHAIN).unwrap().unwrap();
        assert_eq!(m.len(), 3);
        assert!(!m.is_empty());
        assert_eq!(m.built(), "2026-12-12T15:00:00Z");
        for (i, (doc, x)) in e.iter().enumerate() {
            let got = m.get(doc).unwrap();
            assert_eq!(&m.entries()[i], got, "the file's order");
            assert_eq!(cid_text(&got.doc), x["doc"].as_str().unwrap());
            assert_eq!(got.avatar.as_deref(), x["avatar"].as_str());
            assert_eq!(got.picture.map(|p| cid_text(&p)).as_deref(), x["picture"].as_str());
            assert_eq!(got.refreshed.map(|r| cid_text(&r)).as_deref(), x["refreshed"].as_str());
        }
        assert!(m.get(&cid_of(b"no such document")).is_none());
    }

    #[test]
    fn a_map_of_another_chain_is_not_this_nodes() {
        let e = sample_entries();
        let mut v = map_json(e.into_iter().map(|x| x.1).collect());
        v["chain"] = chain_hex(8).into();
        assert!(PictureMap::parse(&map_bytes(&v), &CHAIN).unwrap().is_none());
    }

    #[test]
    fn a_map_ignores_fields_it_does_not_know() {
        let e = sample_entries();
        let mut v = map_json(e.into_iter().map(|x| x.1).collect());
        v["later"] = serde_json::json!({"x": 1});
        v["entries"][0]["later"] = "y".into();
        assert_eq!(PictureMap::parse(&map_bytes(&v), &CHAIN).unwrap().unwrap().len(), 3);
    }

    #[test]
    fn an_entry_may_have_only_a_picture_or_only_a_refreshed_document() {
        let e = sample_entries();
        let mut v = map_json(e.into_iter().map(|x| x.1).collect());
        v["entries"][0].as_object_mut().unwrap().remove("refreshed");
        v["entries"][1].as_object_mut().unwrap().remove("picture");
        v["entries"][1].as_object_mut().unwrap().remove("avatar");
        let m = PictureMap::parse(&map_bytes(&v), &CHAIN).unwrap().unwrap();
        assert!(m.entries()[0].refreshed.is_none() && m.entries()[0].picture.is_some());
        assert!(m.entries()[1].picture.is_none() && m.entries()[1].avatar.is_none());
        assert!(m.entries()[1].refreshed.is_some());
    }

    #[test]
    fn a_map_that_breaks_a_rule_is_refused_whole() {
        let e = sample_entries();
        let good = map_json(e.into_iter().map(|x| x.1).collect());
        let doc0 = good["entries"][0]["doc"].clone();
        let mut reversed = good["entries"].clone();
        reversed.as_array_mut().unwrap().reverse();
        let mut dag = cid_of(b"d");
        dag[1] = 0x71;
        let v0 = "QmVTF1yEejXd9iMgoRTFDxBv7HAz9kuZcQNBzHrceuK9HR";
        // Each case sets the value at a JSON pointer, or removes it (None).
        let cases: Vec<(&str, &str, Option<serde_json::Value>)> = vec![
            ("format 2", "/format", Some(2.into())),
            ("no format", "/format", None),
            ("no chain", "/chain", None),
            ("uppercase chain", "/chain", Some(format!("0x{}", "AB".repeat(32)).into())),
            ("bad built", "/built", Some("2026-12-12".into())),
            ("not sorted", "/entries", Some(reversed)),
            ("a doc twice", "/entries/1/doc", Some(doc0.clone())),
            ("avatar alone", "/entries/0/picture", None),
            ("picture alone", "/entries/0/avatar", None),
            ("neither", "/entries/0", Some(serde_json::json!({ "doc": doc0 }))),
            ("picture is the doc", "/entries/0/picture", Some(doc0.clone())),
            ("refreshed is the doc", "/entries/0/refreshed", Some(doc0.clone())),
            ("a dag-pb doc", "/entries/0/doc", Some(cid_text(&dag).into())),
            ("a CIDv0 picture", "/entries/0/picture", Some(v0.into())),
            ("empty avatar", "/entries/0/avatar", Some("".into())),
            ("a control character", "/entries/0/avatar", Some("https://a.example/\n".into())),
            ("a long avatar", "/entries/0/avatar", Some("a".repeat(MAX_AVATAR_BYTES + 1).into())),
            ("entries not a list", "/entries", Some(1.into())),
        ];
        assert!(PictureMap::parse(&map_bytes(&good), &CHAIN).unwrap().is_some());
        for (name, path, value) in cases {
            let mut v = good.clone();
            match value {
                Some(x) => *v.pointer_mut(path).unwrap() = x,
                None => {
                    let (parent, key) = path.rsplit_once('/').unwrap();
                    v.pointer_mut(parent).unwrap().as_object_mut().unwrap().remove(key);
                }
            }
            assert!(PictureMap::parse(&map_bytes(&v), &CHAIN).is_err(), "{name}");
        }
        assert!(PictureMap::parse(b"not json", &CHAIN).is_err());
        assert!(PictureMap::parse(&vec![b' '; MAX_MAP_BYTES + 1], &CHAIN).is_err());
    }

    fn line(cid: &Cid) -> String {
        format!("/ipfs/{}", cid_text(cid))
    }

    #[test]
    fn a_block_list_reads_its_header_and_items() {
        let (a, b, c) = (cid_of(b"a"), cid_of(b"b"), cid_of(b"c"));
        let text = format!(
            "version: 1\nname: A list\nsequence: 3\npublished: 2026-12-12T12:00:00Z\nhints:\n  status: 410\n---\n\
             # a comment\n\n{} reason:copyright\r\n{} reason:privacy\n{}/* reason:somethingelse\n",
            line(&a),
            line(&b),
            line(&c)
        );
        let l = BlockList::parse(text.as_bytes()).unwrap();
        assert_eq!((l.len(), l.skipped(), l.name(), l.sequence()), (3, 0, Some("A list"), Some(3)));
        assert_eq!(l.reason(&digest_of(&a)), Some("copyright"));
        assert_eq!(l.reason(&digest_of(&b)), Some("privacy"));
        assert_eq!(l.reason(&digest_of(&c)), Some("other"), "an unknown reason");
        assert!(l.is_blocked_cid(&a) && l.is_blocked(&digest_of(&c)));
        assert!(!l.is_blocked_cid(&cid_of(b"d")));
        let mut want = vec![digest_of(&a), digest_of(&b), digest_of(&c)];
        want.sort_unstable();
        assert_eq!(l.blocked.keys().copied().collect::<Vec<_>>(), want);
    }

    #[test]
    fn the_last_line_that_names_a_digest_wins() {
        let (a, b) = (cid_of(b"a"), cid_of(b"b"));
        let text = format!("{}\n{}\n!{}\n!{}\n{} reason:spam\n", line(&a), line(&b), line(&a), line(&b), line(&b));
        let l = BlockList::parse(text.as_bytes()).unwrap();
        assert!(!l.is_blocked_cid(&a), "unblocked after it was blocked");
        assert_eq!(l.reason(&digest_of(&b)), Some("spam"), "blocked again after it was unblocked");
        assert_eq!(l.len(), 1);
    }

    #[test]
    fn a_block_list_blocks_by_multihash_whatever_the_codec() {
        let text = "/ipfs/QmVTF1yEejXd9iMgoRTFDxBv7HAz9kuZcQNBzHrceuK9HR\n";
        let l = BlockList::parse(text.as_bytes()).unwrap();
        let v1 = sha256_of_any_cid("bafybeidjwik6im54nrpfg7osdvmx7zojl5oaxqel5cmsz46iuelwf5acja").unwrap();
        assert!(l.is_blocked(&v1));
        let mut raw = [0u8; 36];
        raw[..4].copy_from_slice(&CID_PREFIX);
        raw[4..].copy_from_slice(&v1);
        assert!(l.is_blocked_cid(&raw), "the raw block of the same digest");
    }

    #[test]
    fn rules_it_does_not_take_are_skipped_not_refused() {
        let a = cid_of(b"a");
        let text = format!(
            "/ipfs/{}/path\n/ipns/name.example\n//gW813G35CnLsy7gRYYHuf63hrz71U1xoLFDVeV7actx6oX\n\
             /ipfs/not-a-cid\n/ipfs/zQmVTF1yEejXd9iMgoRTFDxBv7HAz9kuZcQNBzHrceuK9HR\n/ipfs/{}{}\n{}\n",
            cid_text(&a),
            cid_text(&a),
            "x".repeat(MAX_RULE_BYTES),
            line(&a)
        );
        let l = BlockList::parse(text.as_bytes()).unwrap();
        assert_eq!((l.len(), l.skipped()), (1, 6));
        assert!(l.is_blocked_cid(&a));
    }

    /// IPIP-383's own example: `//QmX9dh...` is the base58btc sha2-256
    /// multihash of `QmVTF1...`, so it blocks that content, as raw or dag-pb,
    /// without naming it. A list of only double hashes blocks.
    #[test]
    fn a_double_hash_blocks_without_naming_the_content() {
        let named = sha256_of_any_cid("QmVTF1yEejXd9iMgoRTFDxBv7HAz9kuZcQNBzHrceuK9HR").unwrap();
        let rule = "//QmX9dhRcQcKUw3Ws8485T5a9dtjrSCQaUAHnG4iK9i4ceM";
        let l = BlockList::parse(format!("{rule} reason:abuse\n").as_bytes()).unwrap();
        assert_eq!((l.len(), l.skipped(), l.blocked.len()), (1, 0, 0));
        assert_eq!(l.reason(&named), Some("abuse"));
        let mut raw = [0u8; 36];
        raw[..4].copy_from_slice(&CID_PREFIX);
        raw[4..].copy_from_slice(&named);
        assert!(l.is_blocked_cid(&raw));
        assert!(!l.is_blocked(&digest_of(&cid_of(b"a"))));
        let l = BlockList::parse(format!("{rule}\n!{rule}\n").as_bytes()).unwrap();
        assert!(!l.is_blocked(&named) && l.is_empty(), "unblocked");
    }

    /// A legacy double hash is the sha256 of `CIDV1BASE32/`: it names one
    /// CID, codec included. IPIP-383's example names a dag-pb CID, so it
    /// doesn't block the raw CID of the same digest, the only kind a node
    /// holds; one made of the raw CID does.
    #[test]
    fn a_legacy_double_hash_blocks_the_raw_cid_it_names() {
        let ipip = "//d9d295bde21f422d471a90f2a37ec53049fdf3e5fa3ee2e8f20e10003da429e7";
        let pb_text = "bafybeiefwqslmf6zyyrxodaxx4vwqircuxpza5ri45ws3y5a62ypxti42e";
        assert_eq!(format!("//{}", crate::hex(&sha256(format!("{pb_text}/").as_bytes()))), ipip, "IPIP's construction");
        let pb = sha256_of_any_cid(pb_text).unwrap();
        let l = BlockList::parse(format!("{ipip}\n").as_bytes()).unwrap();
        assert_eq!((l.len(), l.skipped()), (1, 0));
        assert!(!l.is_blocked(&pb));
        let a = cid_of(b"a");
        let legacy = format!("//{}", crate::hex(&sha256(format!("{}/", cid_text(&a)).as_bytes())));
        let l = BlockList::parse(format!("{legacy} reason:illegal\n").as_bytes()).unwrap();
        assert_eq!(l.reason(&digest_of(&a)), Some("illegal"));
        assert!(!l.is_blocked_cid(&cid_of(b"b")));
        let l = BlockList::parse(format!("{legacy}\n!{legacy}\n").as_bytes()).unwrap();
        assert!(!l.is_blocked_cid(&a), "unblocked");
    }

    /// An unblock cancels its own form only; a plain rule's reason comes
    /// first; double hashes that don't read are skipped.
    #[test]
    fn double_hashes_and_plain_rules_are_held_apart() {
        let v0 = "QmVTF1yEejXd9iMgoRTFDxBv7HAz9kuZcQNBzHrceuK9HR";
        let named = sha256_of_any_cid(v0).unwrap();
        let hashed = "//QmX9dhRcQcKUw3Ws8485T5a9dtjrSCQaUAHnG4iK9i4ceM";
        let text = format!("{hashed} reason:abuse\n/ipfs/{v0} reason:spam\n");
        let l = BlockList::parse(text.as_bytes()).unwrap();
        assert_eq!((l.len(), l.reason(&named)), (2, Some("spam")));
        let l = BlockList::parse(format!("{text}!/ipfs/{v0}\n").as_bytes()).unwrap();
        assert_eq!(l.reason(&named), Some("abuse"), "still blocked by its double hash");
        let skipped = [
            "//gW813G35CnLsy7gRYYHuf63hrz71U1xoLFDVeV7actx6oX",
            "//D9D295BDE21F422D471A90F2A37EC53049FDF3E5FA3EE2E8F20E10003DA429E7",
            "//d9d295bde21f422d471a90f2a37ec53049fdf3e5fa3ee2e8f20e10003da429e",
            "//QmX9dhRcQcKUw3Ws8485T5a9dtjrSCQaUAHnG4iK9i4ce",
            "//QmX9dhRcQcKUw3Ws8485T5a9dtjrSCQaUAHnG4iK9i4ceM/path",
            "//",
        ];
        let l = BlockList::parse(format!("{}\n", skipped.join("\n")).as_bytes()).unwrap();
        assert_eq!((l.len(), l.skipped()), (0, skipped.len()));
    }

    /// The header hint `double_hash_fn` says what hashed the legacy double
    /// hashes: another function than sha2-256 and they are skipped.
    #[test]
    fn the_double_hash_fn_hint_rules_the_legacy_double_hashes() {
        let a = cid_of(b"a");
        let legacy = format!("//{}", crate::hex(&sha256(format!("{}/", cid_text(&a)).as_bytes())));
        let modern = "//QmX9dhRcQcKUw3Ws8485T5a9dtjrSCQaUAHnG4iK9i4ceM";
        let with = |hints: &str| BlockList::parse(format!("version: 1\n{hints}---\n{legacy}\n").as_bytes()).unwrap();
        let l = with("hints:\n  double_hash_fn: blake3\n");
        assert_eq!((l.len(), l.skipped()), (0, 1), "a legacy rule by another function");
        assert!(!l.is_blocked_cid(&a));
        let text = format!("hints:\n  double_hash_fn: blake3\n---\n{legacy}\n{modern}\n");
        let l = BlockList::parse(text.as_bytes()).unwrap();
        assert_eq!((l.len(), l.skipped()), (1, 1), "a modern rule names its own function");
        for hints in [
            "hints:\n  gateway_status: 410\n  double_hash_fn: sha256\n  double_hash_enc: hex\n",
            "hints:\r\n  double_hash_fn: \"sha2-256\"\r\n",
            "hints:\n  double_hash_fn: blake3\n  double_hash_fn: sha256\n",
            "",
            "other:\n  double_hash_fn: blake3\n",
            "hints:\n  status: 410\nname: x\n  double_hash_fn: blake3\n",
            "double_hash_fn: blake3\n",
        ] {
            let l = with(hints);
            assert_eq!((l.len(), l.skipped()), (1, 0), "{hints:?}");
            assert!(l.is_blocked_cid(&a), "{hints:?}");
        }
    }

    #[test]
    fn base58_round_trips() {
        let v0 = "QmVTF1yEejXd9iMgoRTFDxBv7HAz9kuZcQNBzHrceuK9HR";
        assert_eq!(base58(&base58_decode(v0).unwrap()), v0);
        assert_eq!(base58(&[0, 0, 1]), "112");
        assert_eq!(base58(&[]), "");
    }

    #[test]
    fn a_list_without_a_header_is_all_items() {
        let a = cid_of(b"a");
        let l = BlockList::parse(format!("{}\n", line(&a)).as_bytes()).unwrap();
        assert_eq!((l.len(), l.name(), l.sequence()), (1, None, None));
        assert!(BlockList::parse(b"").unwrap().is_empty());
        // A `---` past the first MiB ends no header: the lines before it are
        // items, skipped here.
        let late = format!("{}\n---\n{}\n", "# x\n".repeat(MAX_HEADER_BYTES / 4 + 1), line(&a));
        let l = BlockList::parse(late.as_bytes()).unwrap();
        assert_eq!((l.len(), l.skipped()), (1, 1));
        // The boundary: a `---` that starts at the MiB is an item; one that
        // starts just before it ends the header.
        let at = format!("{}---\n{}\n", "# x\n".repeat(MAX_HEADER_BYTES / 4), line(&a));
        let l = BlockList::parse(at.as_bytes()).unwrap();
        assert_eq!((l.len(), l.skipped()), (1, 1));
        let before = format!("{}---\n{}\n", "# x\n".repeat(MAX_HEADER_BYTES / 4 - 1), line(&a));
        let l = BlockList::parse(before.as_bytes()).unwrap();
        assert_eq!((l.len(), l.skipped()), (1, 0));
    }

    /// The rule cap refuses the list whole, and counts rules (comments and
    /// blank lines aside), not blocked digests.
    #[test]
    fn a_block_list_past_its_rule_cap_is_refused() {
        let over = BlockList::parse("x\n".repeat(MAX_BLOCK_RULES + 1).as_bytes()).unwrap_err();
        assert_eq!(over, format!("more than {MAX_BLOCK_RULES} rules"));
        let at = BlockList::parse("x\n# c\n\n".repeat(MAX_BLOCK_RULES).as_bytes()).unwrap();
        assert_eq!((at.len(), at.skipped()), (0, MAX_BLOCK_RULES));
    }

    /// The entry cap refuses the map as its entries are read, before any is
    /// checked; at the cap the entries are read, and the first is refused for
    /// itself.
    #[test]
    fn a_map_past_its_entry_cap_is_refused() {
        let map = |n: usize| {
            let entries = r#",{"doc":""}"#.repeat(n);
            format!(
                r#"{{"format":1,"chain":"{}","built":"2026-12-12T15:00:00Z","entries":[{}]}}"#,
                chain_hex(7),
                &entries[1..]
            )
        };
        let over = PictureMap::parse(map(MAX_MAP_ENTRIES + 1).as_bytes(), &CHAIN).unwrap_err();
        assert!(over.contains(&format!("more than {MAX_MAP_ENTRIES} entries")), "{over}");
        let at = PictureMap::parse(map(MAX_MAP_ENTRIES).as_bytes(), &CHAIN).unwrap_err();
        assert!(at.starts_with("entry 0: doc"), "{at}");
    }

    #[test]
    fn a_header_that_does_not_read_refuses_the_list() {
        let item = line(&cid_of(b"a"));
        for header in ["version: 2", "sequence: three", "just words"] {
            assert!(BlockList::parse(format!("{header}\n---\n{item}\n").as_bytes()).is_err(), "{header}");
        }
        // `published` is for people: another date form reads.
        let l = BlockList::parse(format!("published: today\r\n---\r\n{item}\r\n").as_bytes()).unwrap();
        assert_eq!((l.len(), l.skipped()), (1, 0));
        assert!(BlockList::parse(b"\xff\xfe").is_err(), "not UTF-8");
        assert!(BlockList::parse(&vec![b'#'; MAX_BLOCK_LIST_BYTES + 1]).is_err());
    }

    fn pointer(file: &[u8]) -> (ContentPointer, Vec<Vec<u8>>) {
        let parts: Vec<Vec<u8>> = file.chunks(PART_BYTES).map(<[u8]>::to_vec).collect();
        let p = ContentPointer {
            bytes: file.len() as u64,
            sha256: crate::hex(&Sha256::digest(file)),
            parts: parts.iter().map(|b| cid_text(&cid_of(b))).collect(),
        };
        (p, parts)
    }

    #[test]
    fn a_file_is_joined_from_its_checked_parts() {
        let file: Vec<u8> = (0..PART_BYTES + 10).map(|i| (i % 251) as u8).collect();
        let (p, parts) = pointer(&file);
        assert_eq!(p.parts.len(), 2);
        p.check(MAX_MAP_BYTES).unwrap();
        assert_eq!(p.assemble(MAX_MAP_BYTES, &parts).unwrap(), file);
        let swapped = vec![parts[1].clone(), parts[0].clone()];
        assert!(p.assemble(MAX_MAP_BYTES, &swapped).is_err(), "out of order");
        assert!(p.assemble(MAX_MAP_BYTES, &parts[..1]).is_err(), "a part missing");
        let mut changed = parts.clone();
        changed[1][0] ^= 1;
        assert!(p.assemble(MAX_MAP_BYTES, &changed).is_err(), "a part that isn't its CID's bytes");
        let mut whole = p.clone();
        whole.sha256 = crate::hex(&Sha256::digest(b"another file"));
        assert!(whole.assemble(MAX_MAP_BYTES, &parts).is_err(), "the whole file's sha256");
    }

    /// Each file is held to its own cap: a pointer the map's cap allows is
    /// refused at the block list's, before any part is looked at.
    #[test]
    fn a_file_is_joined_only_within_its_own_cap() {
        let bytes = MAX_BLOCK_LIST_BYTES as u64 + 1;
        let p = ContentPointer {
            bytes,
            sha256: "0".repeat(64),
            parts: vec![cid_text(&cid_of(b"a part")); bytes.div_ceil(PART_BYTES as u64) as usize],
        };
        let none: &[Vec<u8>] = &[];
        let at_list = p.assemble(MAX_BLOCK_LIST_BYTES, none).unwrap_err();
        assert!(at_list.starts_with(&format!("bytes {bytes} is 1 to")), "{at_list}");
        let at_map = p.assemble(MAX_MAP_BYTES, none).unwrap_err();
        assert!(at_map.starts_with("0 parts, not 9"), "{at_map}");
    }

    #[test]
    fn a_pointer_that_breaks_a_rule_is_refused() {
        let (good, _) = pointer(b"a small list\n");
        type Change = Box<dyn Fn(&mut ContentPointer)>;
        let cases: Vec<(&str, Change)> = vec![
            ("no bytes", Box::new(|p| p.bytes = 0)),
            ("too large", Box::new(|p| p.bytes = MAX_BLOCK_LIST_BYTES as u64 + 1)),
            ("uppercase sha256", Box::new(|p| p.sha256 = p.sha256.to_uppercase())),
            ("short sha256", Box::new(|p| p.sha256.truncate(63))),
            ("two parts for one", Box::new(|p| p.parts.push(p.parts[0].clone()))),
            ("no parts", Box::new(|p| p.parts.clear())),
            ("a part that isn't a CID", Box::new(|p| p.parts[0] = "bafy".into())),
        ];
        good.check(MAX_BLOCK_LIST_BYTES).unwrap();
        for (name, change) in cases {
            let mut p = good.clone();
            change(&mut p);
            assert!(p.check(MAX_BLOCK_LIST_BYTES).is_err(), "{name}");
        }
        let both = ContentPointers { pictures: Some(good.clone()), block_list: Some(good.clone()) };
        both.check().unwrap();
        let mut bad = both.clone();
        bad.block_list.as_mut().unwrap().bytes = 0;
        assert!(bad.check().unwrap_err().starts_with("block_list: "));
    }
}
