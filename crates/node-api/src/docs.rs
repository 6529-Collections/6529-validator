//! The node's document store (`<data>/docs/`): the off-chain documents of
//! this node's own holder, beside the node's other local data. One store
//! for both kinds the chain commits to and never holds (P37 DR1, DR3):
//!
//! - **A profile statement's document** (D192), held by its commitment,
//!   the `contentHash` PROFILE_STATEMENT_SET carries:
//!   `H("6529.OffchainDoc.v1", uint8 2, bytes32 nonce, bytes32
//!   keccak256(docBytes))` ([`statement_commitment`], P40 5.2, docClass
//!   2), with the nonce the commitment needs (P37 DR2).
//! - **An identity's profile document** (P37 4.2, ProfileDoc.v1), held by
//!   its CID, the `docCid` PROFILE_REPLACE carries: `0x01 0x55 0x12 0x20
//!   || sha256(docBytes)` ([`cid`]).
//!
//! The store derives each document's id from its bytes, so it never holds
//! a document under another's id; a read checks the bytes against the id
//! again. It takes a document of at most [`MAX_DOC_BYTES`] and holds at
//! most [`MAX_DOCS`]; past either it refuses the write ([`DocError`]). One
//! file a document, `<id>.doc`, written whole and renamed into place, so a
//! restart keeps every document written before it and none half written.
//!
//! The node serves only what it holds: the documents its own holder wrote
//! through its own app (the local API's document routes,
//! [`crate::chain::docs_route_open`], behind the page's session or the
//! admin token). It fetches nothing from other nodes and gives nothing to
//! them: replication is not this store's.
//!
//! ```text
//! <id>.doc = "6529DOC1" || uint8 kind (1 statement, 2 profile) || bytes32 identity
//!            || uint8 slot (a statement's 1-64, else 0) || bytes32 nonce (a statement's, else zero)
//!            || the document's bytes
//! ```

use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use crate::B32;

/// The largest document the store takes, 2 MiB (P37 4.2: the document
/// store takes files of up to 2 MiB).
pub const MAX_DOC_BYTES: usize = 2 * 1024 * 1024;

/// The most documents one node holds. A holder's 64 statement slots and
/// their past versions, and the profile's versions, fit many times over;
/// at 2 MiB each the folder stays within 2 GiB.
pub const MAX_DOCS: usize = 1_024;

/// The largest statement document the store takes, 64 KiB: the app's own
/// are a few kilobytes at most (an About text of 2,000 characters). A
/// profile document keeps P37's limits ([`MAX_DOC_BYTES`] here, and the
/// document routes' own).
pub const MAX_STATEMENT_DOC_BYTES: usize = 64 * 1024;

/// How long a statement document no record on the chain uses any more is
/// kept before the sweep deletes it ([`DocStore::sweep`]): a day, so a
/// change on its way to a block, or one the holder may make again, keeps
/// its words.
pub const SWEEP_AFTER: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// The docClass of a profile statement's document (P40 5.2, D192).
pub const STATEMENT_DOC_CLASS: u8 = 2;

/// A CIDv1 of the raw codec over sha2-256 (P40 5.2): the four bytes before
/// the digest.
pub const CID_PREFIX: [u8; 4] = [0x01, 0x55, 0x12, 0x20];

/// A CID's length: [`CID_PREFIX`] and the 32-byte digest.
pub const CID_LEN: usize = 36;

/// ProfileDoc.v1's schema string, a profile document's first field, which
/// [`ProfileDoc::parse`] checks.
pub const PROFILE_DOC_SCHEMA: &str = "6529.ProfileDoc.v1";

/// The bytes every ProfileDoc.v1 starts with: [`PROFILE_DOC_SCHEMA`] as CE
/// writes a string, its length as a big-endian uint32 and then its bytes.
pub const PROFILE_DOC_START: [u8; 4 + PROFILE_DOC_SCHEMA.len()] = {
    let s = PROFILE_DOC_SCHEMA.as_bytes();
    let n = (s.len() as u32).to_be_bytes();
    let mut b = [0u8; 4 + PROFILE_DOC_SCHEMA.len()];
    let mut i = 0;
    while i < 4 {
        b[i] = n[i];
        i += 1;
    }
    while i < b.len() {
        b[i] = s[i - 4];
        i += 1;
    }
    b
};

/// A ProfileDoc.v1 as read from its exact bytes, in CE:
///
/// ```text
/// ProfileDoc.v1 = string schema "6529.ProfileDoc.v1" || bytes32 principal || uint32 version
///              || bytes prev (<= 64) || bytes32 nonce
///              || list<(string key (<= 128), string value (<= 65,536))> fields (<= 256), keys strictly ascending
///              || bytes sig (<= 1,024)
/// ```
///
/// The parser of tools/identity-snapshot's `doc.rs`, which writes the
/// import's documents, ported: that tool is a program, not a library.
/// chain-api reads and checks documents with it, and the content fetch
/// keeps as a document only bytes it reads in full.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileDoc {
    /// The identity whose document it is.
    pub principal: B32,
    /// The document's version, which the chain's `Profile[p].version`
    /// names.
    pub version: u32,
    /// The CID of the document it was made from; empty for none.
    pub prev: Vec<u8>,
    /// 32 bytes the writer picked.
    pub nonce: B32,
    /// Strictly ascending by key bytes, no empty value.
    pub fields: Vec<(String, String)>,
    /// The signature: a key type, a key ID and the signature's bytes; empty
    /// for an unsigned document.
    pub sig: Vec<u8>,
    /// Where `sig`'s length starts: the bytes before it are what docHash
    /// covers.
    pub sig_at: usize,
}

const MAX_KEY: usize = 128;
const MAX_VALUE: usize = 65_536;
const MAX_FIELDS: usize = 256;
const MAX_PREV: usize = 64;
const MAX_SIG: usize = 1_024;

/// A CE reader over exact bytes.
struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        if self.b.len() - self.at < n {
            return Err(format!("it ends early, at byte {}", self.at));
        }
        let s = &self.b[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32, String> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| "a length".to_string())?;
        Ok(u32::from_be_bytes(b))
    }
    fn b32(&mut self) -> Result<B32, String> {
        self.take(32)?.try_into().map_err(|_| "32 bytes".to_string())
    }
    fn bytes(&mut self, max: usize) -> Result<Vec<u8>, String> {
        let at = self.at;
        let n = self.u32()? as usize;
        if n > max {
            return Err(format!("a length of {n} at byte {at}, past its most, {max}"));
        }
        Ok(self.take(n)?.to_vec())
    }
    fn text(&mut self, max: usize) -> Result<String, String> {
        let at = self.at;
        let s = String::from_utf8(self.bytes(max)?).map_err(|_| format!("text that isn't UTF-8 at byte {at}"))?;
        if !is_valid_text(&s) {
            return Err(format!("text with a character it may not hold at byte {at}"));
        }
        Ok(s)
    }
}

impl ProfileDoc {
    /// The document `b` is, or why not, in words.
    ///
    /// # Errors
    ///
    /// Anything but a whole ProfileDoc.v1 that keeps its rules.
    pub fn parse(b: &[u8]) -> Result<ProfileDoc, String> {
        let mut r = Reader { b, at: 0 };
        if r.text(64)? != PROFILE_DOC_SCHEMA {
            return Err("it doesn't start as a 6529 identity document does".into());
        }
        let principal = r.b32()?;
        let version = r.u32()?;
        let prev = r.bytes(MAX_PREV)?;
        let nonce = r.b32()?;
        let n = r.u32()? as usize;
        if n > MAX_FIELDS {
            return Err(format!("{n} fields, more than {MAX_FIELDS}"));
        }
        let mut fields: Vec<(String, String)> = Vec::with_capacity(n);
        for _ in 0..n {
            let k = r.text(MAX_KEY)?;
            let v = r.text(MAX_VALUE)?;
            if k.is_empty() || v.is_empty() {
                return Err(format!("the field {k:?} has an empty key or value"));
            }
            if fields.last().is_some_and(|(last, _)| last.as_bytes() >= k.as_bytes()) {
                return Err(format!("the field {k:?} is out of order: keys go strictly ascending"));
            }
            fields.push((k, v));
        }
        let sig_at = r.at;
        let sig = r.bytes(MAX_SIG)?;
        if r.at != b.len() {
            return Err(format!("bytes follow its end, from byte {}", r.at));
        }
        Ok(ProfileDoc { principal, version, prev, nonce, fields, sig, sig_at })
    }
}

/// Whether `s` keeps CE's rule for every string, a document's included:
/// UTF-8 in shortest form (a `str` is), no byte-order mark, no NUL and no
/// noncharacter (U+FDD0-U+FDEF, and the last two code points of every
/// plane). chain-tx's rule for a transaction's strings, copied, since
/// node-api doesn't build chain-tx; chain-api's tests hold the two equal on
/// every character.
pub fn is_valid_text(s: &str) -> bool {
    s.chars().all(|c| {
        let u = c as u32;
        c != '\u{feff}' && c != '\0' && !(0xFDD0..=0xFDEF).contains(&u) && (u & 0xFFFE) != 0xFFFE
    })
}

/// A stored file's first bytes.
const MAGIC: &[u8; 8] = b"6529DOC1";
/// The magic, kind, identity, slot and nonce before the document.
const HEADER: usize = 8 + 1 + 32 + 1 + 32;
/// A document's file name ends so; a write in progress adds [`TMP`].
const SUFFIX: &str = ".doc";
const TMP: &str = ".tmp";

/// What a stored document is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocKind {
    /// A profile statement's document, held by its commitment.
    Statement,
    /// An identity's ProfileDoc.v1, held by its CID.
    Profile,
}

impl DocKind {
    /// Its name in the local API's JSON: `statement` or `profile`.
    pub fn name(self) -> &'static str {
        match self {
            DocKind::Statement => "statement",
            DocKind::Profile => "profile",
        }
    }

    fn byte(self) -> u8 {
        match self {
            DocKind::Statement => 1,
            DocKind::Profile => 2,
        }
    }

    fn of_byte(b: u8) -> Option<DocKind> {
        match b {
            1 => Some(DocKind::Statement),
            2 => Some(DocKind::Profile),
            _ => None,
        }
    }
}

/// A document's id: a statement's 32-byte commitment, or a profile
/// document's 36-byte CID. Written `0x` and 64 or 72 lowercase hex digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DocId {
    /// A statement document's commitment ([`statement_commitment`]).
    Commitment(B32),
    /// A profile document's CID ([`cid`]).
    Cid([u8; CID_LEN]),
}

impl DocId {
    /// `0x` and 64 hex digits (a commitment) or 72 (a CID that starts
    /// `01551220`, raw codec and sha2-256), either case.
    ///
    /// # Errors
    ///
    /// Anything else, in words.
    pub fn parse(s: &str) -> Result<DocId, String> {
        let form = "a document's ID is 0x and 64 hex digits, or 0x01551220 and 64 more";
        let Some(h) = s.strip_prefix("0x") else { return Err(form.into()) };
        let Some(b) = unhex(h) else { return Err(form.into()) };
        match b.len() {
            32 => Ok(DocId::Commitment(b.try_into().map_err(|_| form.to_string())?)),
            CID_LEN if b[..4] == CID_PREFIX => Ok(DocId::Cid(b.try_into().map_err(|_| form.to_string())?)),
            CID_LEN => Err("that CID isn't a raw sha2-256 one (0x01551220 and 64 hex digits)".into()),
            _ => Err(form.into()),
        }
    }

    /// The id's bytes.
    pub fn bytes(&self) -> &[u8] {
        match self {
            DocId::Commitment(c) => c,
            DocId::Cid(c) => c,
        }
    }

    /// `0x` and lowercase hex.
    pub fn hex(&self) -> String {
        crate::hex::h(self.bytes())
    }

    /// The kind of document an id of this form names.
    pub fn kind(&self) -> DocKind {
        match self {
            DocId::Commitment(_) => DocKind::Statement,
            DocId::Cid(_) => DocKind::Profile,
        }
    }

    fn file_name(&self) -> String {
        let h = self.hex();
        format!("{}{SUFFIX}", &h[2..])
    }

    /// The id a file name holds: its hex in lower case, as written.
    fn of_file_name(name: &str) -> Option<DocId> {
        let h = name.strip_suffix(SUFFIX)?;
        if h.bytes().any(|b| b.is_ascii_uppercase()) {
            return None;
        }
        DocId::parse(&format!("0x{h}")).ok()
    }
}

impl fmt::Display for DocId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

/// A statement document's commitment (P40 5.2, docClass 2, D192):
/// `H("6529.OffchainDoc.v1", uint8 2, bytes32 nonce, bytes32
/// keccak256(doc))`, P28's H, keccak256 over the tag's keccak256 and each
/// field as a 32-byte ABI word.
pub fn statement_commitment(nonce: &B32, doc: &[u8]) -> B32 {
    use compare::hash::keccak256;
    let mut class = [0u8; 32];
    class[31] = STATEMENT_DOC_CLASS;
    let mut words = Vec::with_capacity(4 * 32);
    words.extend_from_slice(&keccak256(b"6529.OffchainDoc.v1"));
    words.extend_from_slice(&class);
    words.extend_from_slice(nonce);
    words.extend_from_slice(&keccak256(doc));
    keccak256(&words)
}

/// A document's CID (P40 5.2): CIDv1, raw codec, sha2-256.
pub fn cid(doc: &[u8]) -> [u8; CID_LEN] {
    let mut c = [0u8; CID_LEN];
    c[..4].copy_from_slice(&CID_PREFIX);
    c[4..].copy_from_slice(&compare::hash::sha256(doc));
    c
}

/// A document as the store holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDoc {
    /// What it is.
    pub kind: DocKind,
    /// The identity it is about: a statement's as its write named it, a
    /// profile document's own `principal` field.
    pub identity: B32,
    /// A statement's slot, 1 to 64; 0 for a profile document.
    pub slot: u8,
    /// A statement's nonce; zero for a profile document, whose nonce is
    /// inside its bytes.
    pub nonce: B32,
    /// The document's bytes, as written.
    pub doc: Vec<u8>,
}

impl StoredDoc {
    /// The id its bytes give it.
    pub fn id(&self) -> DocId {
        match self.kind {
            DocKind::Statement => DocId::Commitment(statement_commitment(&self.nonce, &self.doc)),
            DocKind::Profile => DocId::Cid(cid(&self.doc)),
        }
    }

    fn file_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + self.doc.len());
        out.extend_from_slice(MAGIC);
        out.push(self.kind.byte());
        out.extend_from_slice(&self.identity);
        out.push(self.slot);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.doc);
        out
    }

    fn of_file_bytes(b: &[u8]) -> Option<StoredDoc> {
        if b.len() < HEADER || &b[..8] != MAGIC {
            return None;
        }
        let kind = DocKind::of_byte(b[8])?;
        let identity: B32 = b[9..41].try_into().ok()?;
        let slot = b[41];
        let nonce: B32 = b[42..74].try_into().ok()?;
        Some(StoredDoc { kind, identity, slot, nonce, doc: b[HEADER..].to_vec() })
    }
}

/// Why the store didn't take or give a document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DocError {
    /// The document is empty, or over the store's limit (its size in
    /// bytes, and the limit).
    Size {
        /// The document's bytes.
        size: usize,
        /// The most the store takes.
        most: usize,
    },
    /// The store holds as many documents as it may (the limit).
    Full {
        /// The most it holds.
        most: usize,
    },
    /// A file in the store doesn't hold what its name says.
    Damaged(String),
    /// The disk refused.
    Io(String),
}

impl fmt::Display for DocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DocError::Size { size: 0, .. } => f.write_str("The document is empty."),
            DocError::Size { size, most } => {
                write!(f, "The document is {size} bytes; this computer keeps documents of at most {most} bytes.")
            }
            DocError::Full { most } => write!(
                f,
                "This computer already keeps {most} documents, the most it keeps. Delete one it no longer needs, \
                 then try again."
            ),
            DocError::Damaged(why) => write!(f, "A stored document is damaged: {why}"),
            DocError::Io(why) => write!(f, "The document couldn't be read or written on this computer: {why}"),
        }
    }
}

impl std::error::Error for DocError {}

fn io_error(e: &io::Error) -> DocError {
    DocError::Io(e.to_string())
}

/// The store: a folder of documents and the ids it holds, one lock over
/// both, so writes, reads and deletes of one id never interleave.
#[derive(Debug)]
pub struct DocStore {
    dir: PathBuf,
    max_docs: usize,
    max_bytes: usize,
    held: Mutex<BTreeSet<DocId>>,
}

impl DocStore {
    /// The store in `dir` (`DataDir::docs`), made if absent, with the
    /// shipped limits. A write a crash cut short (a `.tmp` file) is
    /// removed; every whole document written before is held again.
    ///
    /// # Errors
    ///
    /// The folder can't be made or listed.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<DocStore> {
        DocStore::open_with(dir, MAX_DOCS, MAX_DOC_BYTES)
    }

    /// [`DocStore::open`] with other limits (tests).
    ///
    /// # Errors
    ///
    /// As [`DocStore::open`].
    pub fn open_with(dir: impl Into<PathBuf>, max_docs: usize, max_bytes: usize) -> io::Result<DocStore> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        let mut held = BTreeSet::new();
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.ends_with(TMP) {
                let _ = std::fs::remove_file(entry.path());
            } else if let Some(id) = DocId::of_file_name(name) {
                held.insert(id);
            }
        }
        Ok(DocStore { dir, max_docs, max_bytes, held: Mutex::new(held) })
    }

    /// The store's folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// How many documents it holds.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The most bytes one document may have.
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Whether it holds `id`.
    pub fn holds(&self, id: &DocId) -> bool {
        self.lock().contains(id)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeSet<DocId>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes a statement's document for `identity`'s `slot` with its
    /// `nonce`: its commitment, and whether the store didn't hold it
    /// before. The caller has checked the slot and the nonce.
    ///
    /// # Errors
    ///
    /// [`DocError::Size`], [`DocError::Full`], [`DocError::Io`].
    pub fn put_statement(&self, identity: &B32, slot: u8, nonce: &B32, doc: &[u8]) -> Result<(B32, bool), DocError> {
        self.check_statement_size(doc.len())?;
        let d = StoredDoc { kind: DocKind::Statement, identity: *identity, slot, nonce: *nonce, doc: doc.to_vec() };
        let c = statement_commitment(nonce, doc);
        let new = self.put(&DocId::Commitment(c), &d)?;
        Ok((c, new))
    }

    /// Takes a profile document of `identity` (its own `principal`): its
    /// CID, and whether the store didn't hold it before. The caller has
    /// checked its form and its signature.
    ///
    /// # Errors
    ///
    /// As [`DocStore::put_statement`].
    pub fn put_profile(&self, identity: &B32, doc: &[u8]) -> Result<([u8; CID_LEN], bool), DocError> {
        let d = StoredDoc { kind: DocKind::Profile, identity: *identity, slot: 0, nonce: [0; 32], doc: doc.to_vec() };
        let c = cid(doc);
        let new = self.put(&DocId::Cid(c), &d)?;
        Ok((c, new))
    }

    /// Whether `doc`'s size is one the store takes.
    ///
    /// # Errors
    ///
    /// [`DocError::Size`].
    pub fn check_size(&self, size: usize) -> Result<(), DocError> {
        if size == 0 || size > self.max_bytes {
            return Err(DocError::Size { size, most: self.max_bytes });
        }
        Ok(())
    }

    /// Whether a statement document's size is one the store takes: at most
    /// [`MAX_STATEMENT_DOC_BYTES`], within the store's own limit.
    ///
    /// # Errors
    ///
    /// [`DocError::Size`].
    pub fn check_statement_size(&self, size: usize) -> Result<(), DocError> {
        let most = self.max_bytes.min(MAX_STATEMENT_DOC_BYTES);
        if size == 0 || size > most {
            return Err(DocError::Size { size, most });
        }
        Ok(())
    }

    /// Every statement document the store holds, with the time its file
    /// was written: what [`DocStore::sweep`] and a full store's refusal
    /// read. A file that can't be read is left out.
    pub fn statements(&self) -> Vec<(StoredDoc, std::time::SystemTime)> {
        let ids: Vec<DocId> = self.lock().iter().filter(|id| id.kind() == DocKind::Statement).copied().collect();
        ids.into_iter()
            .filter_map(|id| {
                let at = std::fs::metadata(self.dir.join(id.file_name())).and_then(|m| m.modified()).ok()?;
                Some((self.get(&id).ok()??, at))
            })
            .collect()
    }

    /// Deletes each statement document written at least `after` before
    /// `now` for which `unused` is true, the caller's test that no record
    /// on the chain names it any more (its identity's slot holds another
    /// commitment, or none): the ids deleted. A younger one stays, so a
    /// change on its way keeps its words. Profile documents are never
    /// swept.
    ///
    /// # Errors
    ///
    /// [`DocError::Io`] from a delete.
    pub fn sweep(
        &self,
        now: std::time::SystemTime,
        after: std::time::Duration,
        unused: impl Fn(&StoredDoc) -> bool,
    ) -> Result<Vec<DocId>, DocError> {
        let mut gone = Vec::new();
        for (d, at) in self.statements() {
            if aged(now, at, after) && unused(&d) {
                // Its age read again under the lock: a document posted
                // again since stays.
                let id = d.id();
                let mut held = self.lock();
                let path = self.dir.join(id.file_name());
                let at = std::fs::metadata(&path).and_then(|m| m.modified());
                if at.is_ok_and(|at| aged(now, at, after)) && self.remove(&mut held, &id)? {
                    gone.push(id);
                }
            }
        }
        Ok(gone)
    }

    fn put(&self, id: &DocId, d: &StoredDoc) -> Result<bool, DocError> {
        self.check_size(d.doc.len())?;
        let mut held = self.lock();
        if held.contains(id) {
            // The id is the bytes': the same document, held already. A
            // statement's posted again for the same identity and slot (its
            // SET on its way again) counts its day from now, so the sweep
            // doesn't take it while that SET can still land.
            let path = self.dir.join(id.file_name());
            if d.kind == DocKind::Statement && std::fs::read(&path).is_ok_and(|b| b == d.file_bytes()) {
                std::fs::File::options()
                    .write(true)
                    .open(&path)
                    .and_then(|f| f.set_modified(std::time::SystemTime::now()))
                    .map_err(|e| io_error(&e))?;
            }
            return Ok(false);
        }
        if held.len() >= self.max_docs {
            return Err(DocError::Full { most: self.max_docs });
        }
        let path = self.dir.join(id.file_name());
        let tmp = self.dir.join(format!("{}{TMP}", id.file_name()));
        if let Err(e) = write_whole(&tmp, &path, &d.file_bytes()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(io_error(&e));
        }
        held.insert(*id);
        Ok(true)
    }

    /// The document `id` names, checked against its id; `None` when the
    /// store doesn't hold it.
    ///
    /// # Errors
    ///
    /// [`DocError::Damaged`], [`DocError::Io`].
    pub fn get(&self, id: &DocId) -> Result<Option<StoredDoc>, DocError> {
        let held = self.lock();
        if !held.contains(id) {
            return Ok(None);
        }
        let b = match std::fs::read(self.dir.join(id.file_name())) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_error(&e)),
        };
        drop(held);
        let d = StoredDoc::of_file_bytes(&b).ok_or_else(|| DocError::Damaged(format!("{id}: not a document file")))?;
        if d.kind != id.kind() || d.id() != *id {
            return Err(DocError::Damaged(format!("{id}: its bytes give another ID")));
        }
        Ok(Some(d))
    }

    /// Deletes the document `id` names: true when the store held it. Its
    /// file is removed, not kept aside: erasure (P37 DR4).
    ///
    /// # Errors
    ///
    /// [`DocError::Io`].
    pub fn delete(&self, id: &DocId) -> Result<bool, DocError> {
        let mut held = self.lock();
        self.remove(&mut held, id)
    }

    /// [`DocStore::delete`] under the lock `held` is.
    fn remove(&self, held: &mut BTreeSet<DocId>, id: &DocId) -> Result<bool, DocError> {
        if !held.contains(id) {
            return Ok(false);
        }
        match std::fs::remove_file(self.dir.join(id.file_name())) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_error(&e)),
        }
        held.remove(id);
        Ok(true)
    }
}

/// Whether a document written at `at` is at least `after` old at `now`.
fn aged(now: std::time::SystemTime, at: std::time::SystemTime, after: std::time::Duration) -> bool {
    now.duration_since(at).is_ok_and(|age| age >= after)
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

/// `h`'s bytes when it is hex digits, either case, of even length.
fn unhex(h: &str) -> Option<Vec<u8>> {
    if !h.len().is_multiple_of(2) || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).ok()).collect()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 with padding (RFC 4648 section 4), as a browser's `btoa` writes
/// it: the form the document routes take and give a document in.
pub fn base64_encode(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for chunk in b.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, &x)| n | (u32::from(x) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// [`base64_encode`]'s bytes back: the standard alphabet, padded to a
/// multiple of four, its one encoding only (no space, no line break, no
/// bits left over).
///
/// # Errors
///
/// Anything else, in words.
pub fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    let bad = || "the document isn't base64 (A-Z, a-z, 0-9, + and /, padded with =)".to_string();
    let b = s.as_bytes();
    if !b.len().is_multiple_of(4) {
        return Err(bad());
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for (k, quad) in b.chunks(4).enumerate() {
        let last = k + 1 == b.len() / 4;
        let pad = quad.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return Err(bad());
        }
        let mut n = 0u32;
        for (i, &c) in quad[..4 - pad].iter().enumerate() {
            let v = B64.iter().position(|&x| x == c).ok_or_else(bad)?;
            n |= (v as u32) << (18 - 6 * i);
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        let keep = 3 - pad;
        // The bits past the last byte must be zero: one encoding a document.
        if n & ((1u32 << (8 * (3 - keep))) - 1) != 0 {
            return Err(bad());
        }
        out.extend_from_slice(&bytes[..keep]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("node-api-docs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    const P: B32 = [0xa1; 32];
    const NONCE: B32 = [0x5c; 32];

    #[test]
    fn a_statement_and_a_profile_document_by_their_ids() {
        let d = dir("both");
        let s = DocStore::open(&d).unwrap();
        assert!(s.is_empty());
        let (c, new) = s.put_statement(&P, 3, &NONCE, b"a statement").unwrap();
        assert!(new);
        assert_eq!(c, statement_commitment(&NONCE, b"a statement"));
        let got = s.get(&DocId::Commitment(c)).unwrap().unwrap();
        assert_eq!(
            got,
            StoredDoc { kind: DocKind::Statement, identity: P, slot: 3, nonce: NONCE, doc: b"a statement".to_vec() }
        );
        let (cid_, new) = s.put_profile(&P, b"a profile document").unwrap();
        assert!(new);
        assert_eq!(cid_[..4], CID_PREFIX);
        let got = s.get(&DocId::Cid(cid_)).unwrap().unwrap();
        assert_eq!((got.kind, got.slot, got.nonce), (DocKind::Profile, 0, [0; 32]));
        assert_eq!(got.doc, b"a profile document");
        assert_eq!(s.len(), 2);
        // The same document again: held already, nothing new.
        assert_eq!(s.put_statement(&P, 3, &NONCE, b"a statement").unwrap(), (c, false));
        assert_eq!(s.len(), 2);
        // Another nonce is another commitment.
        let (c2, _) = s.put_statement(&P, 3, &[0x5d; 32], b"a statement").unwrap();
        assert_ne!(c2, c);
        // An id it doesn't hold.
        assert_eq!(s.get(&DocId::Commitment([9; 32])).unwrap(), None);
        let _ = std::fs::remove_dir_all(d);
    }

    /// The commitment is P28's H over the tag and three words; the CID is
    /// CIDv1 raw sha2-256 (sha256("") = e3b0c442...).
    #[test]
    fn the_ids_forms() {
        use compare::hash::keccak256;
        let mut w = keccak256(b"6529.OffchainDoc.v1").to_vec();
        w.extend_from_slice(&[0; 31]);
        w.push(2);
        w.extend_from_slice(&NONCE);
        w.extend_from_slice(&keccak256(b"x"));
        assert_eq!(statement_commitment(&NONCE, b"x"), keccak256(&w));
        let c = cid(b"");
        assert_eq!(crate::hex::h(&c), "0x01551220e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        let id = DocId::Cid(c);
        assert_eq!(DocId::parse(&id.hex()), Ok(id));
        assert_eq!(DocId::parse(&id.hex().to_uppercase().replace("0X", "0x")), Ok(id));
        let k = DocId::Commitment([0xab; 32]);
        assert_eq!(DocId::parse(&k.hex()), Ok(k));
        assert_eq!((k.kind(), id.kind()), (DocKind::Statement, DocKind::Profile));
        for bad in ["", "0x", "ab", "0x12", &format!("0x{}", "g".repeat(64)), &format!("0x{}", "0".repeat(70))] {
            assert!(DocId::parse(bad).is_err(), "{bad}");
        }
        // A 36-byte CID of another codec is no profile document's.
        let dag = format!("0x01711220{}", "00".repeat(32));
        assert!(DocId::parse(&dag).unwrap_err().contains("raw sha2-256"));
    }

    #[test]
    fn the_size_and_count_limits() {
        let d = dir("limits");
        let s = DocStore::open_with(&d, 2, 10).unwrap();
        assert_eq!(s.put_statement(&P, 1, &NONCE, b""), Err(DocError::Size { size: 0, most: 10 }));
        assert_eq!(s.put_profile(&P, &[1; 11]), Err(DocError::Size { size: 11, most: 10 }));
        s.put_profile(&P, &[1; 10]).unwrap();
        s.put_statement(&P, 1, &NONCE, b"one").unwrap();
        assert_eq!(s.put_statement(&P, 2, &NONCE, b"two"), Err(DocError::Full { most: 2 }));
        // Held already is no new document: no refusal.
        assert!(!s.put_statement(&P, 1, &NONCE, b"one").unwrap().1);
        let words = DocError::Full { most: 1_024 }.to_string();
        assert!(words.contains("1024 documents") && words.contains("Delete one"), "{words}");
        // The shipped limits.
        assert_eq!((MAX_DOC_BYTES, MAX_DOCS, MAX_STATEMENT_DOC_BYTES), (2_097_152, 1_024, 65_536));
        let _ = std::fs::remove_dir_all(d);
    }

    /// A statement document is at most 64 KiB; a profile document keeps
    /// the store's own limit.
    #[test]
    fn a_statement_document_is_at_most_64_kib() {
        let d = dir("statement-cap");
        let s = DocStore::open(&d).unwrap();
        let most = MAX_STATEMENT_DOC_BYTES;
        assert!(s.put_statement(&P, 1, &NONCE, &vec![b'a'; most]).is_ok());
        assert_eq!(s.put_statement(&P, 2, &NONCE, &vec![b'a'; most + 1]), Err(DocError::Size { size: most + 1, most }));
        assert!(s.put_profile(&P, &vec![b'a'; most + 1]).is_ok());
        // A store whose own limit is lower keeps it.
        let d2 = dir("statement-cap-small");
        let small = DocStore::open_with(&d2, 4, 10).unwrap();
        assert_eq!(small.check_statement_size(11), Err(DocError::Size { size: 11, most: 10 }));
        let _ = std::fs::remove_dir_all(d);
        let _ = std::fs::remove_dir_all(d2);
    }

    /// The sweep deletes a statement document no record uses once it is a
    /// day old: a younger one, one still used and a profile document stay.
    #[test]
    fn the_sweep_deletes_unused_statement_documents_a_day_old() {
        let d = dir("sweep");
        let s = DocStore::open(&d).unwrap();
        let (used, _) = s.put_statement(&P, 1, &NONCE, b"used").unwrap();
        let (old, _) = s.put_statement(&P, 2, &NONCE, b"no longer used").unwrap();
        let (p, _) = s.put_profile(&P, b"a profile document").unwrap();
        let unused = |doc: &StoredDoc| doc.id() != DocId::Commitment(used);
        let now = std::time::SystemTime::now();
        // Written just now: nothing is a day old.
        assert_eq!(s.sweep(now, SWEEP_AFTER, unused).unwrap(), Vec::<DocId>::new());
        assert_eq!(s.statements().len(), 2);
        // A day on: the unused one goes, the used one and the profile stay.
        let later = now + SWEEP_AFTER + std::time::Duration::from_secs(60);
        assert_eq!(s.sweep(later, SWEEP_AFTER, unused).unwrap(), vec![DocId::Commitment(old)]);
        assert!(s.holds(&DocId::Commitment(used)) && s.holds(&DocId::Cid(p)));
        assert!(!s.holds(&DocId::Commitment(old)));
        assert!(!d.join(DocId::Commitment(old).file_name()).exists(), "its file is erased");
        assert_eq!(s.sweep(later, SWEEP_AFTER, |_: &StoredDoc| true).unwrap(), vec![DocId::Commitment(used)]);
        assert!(s.holds(&DocId::Cid(p)), "never a profile document");
        assert_eq!(SWEEP_AFTER.as_secs(), 86_400);
        let _ = std::fs::remove_dir_all(d);
    }

    /// A statement document posted again for the same identity and slot
    /// (its SET sent again) counts its day from then, also when that
    /// happens while the sweep runs; posted for another slot, it doesn't.
    #[test]
    fn a_statement_document_posted_again_counts_its_day_from_then() {
        let d = dir("posted-again");
        let s = DocStore::open(&d).unwrap();
        let (c, new) = s.put_statement(&P, 1, &NONCE, b"words").unwrap();
        assert!(new);
        let id = DocId::Commitment(c);
        let file = d.join(id.file_name());
        let two_days_ago = |at: std::time::SystemTime| {
            std::fs::File::options().write(true).open(&file).unwrap().set_modified(at - 2 * SWEEP_AFTER).unwrap();
        };
        let fresh = |s: &DocStore| {
            let at = s.statements()[0].1;
            !std::time::SystemTime::now().duration_since(at).is_ok_and(|age| age >= SWEEP_AFTER)
        };
        two_days_ago(std::time::SystemTime::now());
        assert!(!fresh(&s));
        // The same words for another slot: the store keeps the first, as it was.
        assert_eq!(s.put_statement(&P, 2, &NONCE, b"words").unwrap(), (c, false));
        assert!(!fresh(&s));
        // For the same identity and slot: its day counts from now, and the sweep keeps it.
        assert_eq!(s.put_statement(&P, 1, &NONCE, b"words").unwrap(), (c, false));
        assert!(fresh(&s));
        let now = std::time::SystemTime::now();
        assert_eq!(s.sweep(now, SWEEP_AFTER, |_: &StoredDoc| true).unwrap(), Vec::<DocId>::new());
        // Posted again while the sweep runs, between its list and its delete: it stays.
        two_days_ago(now);
        let again = |_: &StoredDoc| s.put_statement(&P, 1, &NONCE, b"words").is_ok();
        assert_eq!(s.sweep(now, SWEEP_AFTER, again).unwrap(), Vec::<DocId>::new());
        assert!(s.holds(&id) && fresh(&s));
        // A day on, no record using it: it goes.
        let later = std::time::SystemTime::now() + SWEEP_AFTER + std::time::Duration::from_secs(60);
        assert_eq!(s.sweep(later, SWEEP_AFTER, |_: &StoredDoc| true).unwrap(), vec![id]);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_restart_keeps_every_document_and_a_delete_erases_one() {
        let d = dir("restart");
        let s = DocStore::open(&d).unwrap();
        let (c, _) = s.put_statement(&P, 7, &NONCE, b"kept").unwrap();
        let (p, _) = s.put_profile(&P, b"kept too").unwrap();
        drop(s);
        // A write a crash cut short is removed at the open, never held.
        std::fs::write(d.join(format!("{}.doc.tmp", "cd".repeat(32))), b"half").unwrap();
        std::fs::write(d.join("notes.txt"), b"not the store's").unwrap();
        let s = DocStore::open(&d).unwrap();
        assert_eq!(s.len(), 2);
        assert!(!d.join(format!("{}.doc.tmp", "cd".repeat(32))).exists());
        assert_eq!(s.get(&DocId::Commitment(c)).unwrap().unwrap().doc, b"kept");
        assert_eq!(s.get(&DocId::Cid(p)).unwrap().unwrap().doc, b"kept too");
        assert!(s.delete(&DocId::Commitment(c)).unwrap());
        assert!(!s.delete(&DocId::Commitment(c)).unwrap(), "gone");
        assert_eq!(s.get(&DocId::Commitment(c)).unwrap(), None);
        assert!(!d.join(DocId::Commitment(c).file_name()).exists(), "its file is removed");
        drop(s);
        let s = DocStore::open(&d).unwrap();
        assert_eq!((s.len(), s.holds(&DocId::Cid(p)), s.holds(&DocId::Commitment(c))), (1, true, false));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_damaged_file_is_said_so() {
        let d = dir("damaged");
        let s = DocStore::open(&d).unwrap();
        let (c, _) = s.put_statement(&P, 1, &NONCE, b"original").unwrap();
        let id = DocId::Commitment(c);
        let path = d.join(id.file_name());
        let mut b = std::fs::read(&path).unwrap();
        let n = b.len();
        b[n - 1] ^= 1;
        std::fs::write(&path, &b).unwrap();
        assert!(matches!(s.get(&id), Err(DocError::Damaged(_))));
        std::fs::write(&path, b"junk").unwrap();
        assert!(matches!(s.get(&id), Err(DocError::Damaged(_))));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn base64_both_ways_and_its_one_form() {
        for (b, t) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff, 0xbf], "+/+/"),
        ] {
            assert_eq!(base64_encode(b), t);
            assert_eq!(base64_decode(t).unwrap(), b);
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(base64_decode(&base64_encode(&all)).unwrap(), all);
        for bad in ["Zg", "Zg=", "Z===", "Zg==Zg==", "Zh==", "Zm9", "Zm 9v", "Zm9v\n", "Zm-_", "=Zg="] {
            assert!(base64_decode(bad).is_err(), "{bad}");
        }
    }
}
