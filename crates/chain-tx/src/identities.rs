//! The Identities v1 file (P61 4.7 and 1.14, rule version 6): 6529.io's
//! identities, reserved handles, NFTDelegation's live delegations and REP
//! and NIC ratings at the freeze, which a release carries beside its
//! schedule as `identities` and the identity import writes onto the chain.
//! Its keccak256 is the schedule key `importFileHash` (0x061B).
//!
//! ```text
//! Identities v1    = uint16 0x411B || uint16 1 || IdentitiesHeader
//!                    || list<IdentityEntry> (<= 1,048,576) || list<string> reserved (<= 65,536)
//!                    || list<DelegationEntry> (<= 1,048,576) || list<RatingEntry> (<= 4,194,304)
//! IdentitiesHeader = (uint32 tdhDay, uint64 freezeBlock, bytes32 freezeBlockHash,
//!                     uint64 freezeMs, bytes20 exporterRevision, bytes32 profileDocsRoot,
//!                     uint32 identityCount, uint32 reservedCount, uint32 delegationCount,
//!                     uint32 ratingCount)
//! IdentityEntry    = (bytes16 legacyId, string handle (<= 15), list<address> wallets (<= 16),
//!                     address primary, bytes profileDocCid (<= 64), uint64 xtdh)
//! DelegationEntry  = (address delegator, address collection, address delegate, uint16 useCase,
//!                     uint64 expiry, uint8 allTokens, bytes32 tokenId, uint64 ethBlock,
//!                     uint32 logIndex)
//! RatingEntry      = (bytes16 rater, uint8 matter, bytes16 target, string category (<= 100),
//!                     int64 value)
//! ```
//!
//! One module for both sides: the snapshot tooling builds an
//! [`IdentitiesFile`] and writes it with [`IdentitiesFile::encode`]; a node
//! reads it with [`IdentitiesFile::read`], which is [`IdentitiesFile::decode`]
//! (4.7's rule 1, exact CE) and [`IdentitiesFile::check`] (rules 2 to 6).
//! A node's start check refuses a file either refuses (0x2C27), so the
//! import never meets a malformed one. The tooling's own checks, the wallet
//! lists against a TDH day's clusters and the two exporters' agreement, are
//! not here.

use std::collections::{BTreeMap, BTreeSet};

use crate::codes;
use crate::hash::{keccak256, B32, ZERO32};
use crate::ids::{category_id, is_cid};
use crate::schema::Reader;
use crate::text::{is_category_name, is_handle};

/// The file's schema ID (P61 appendix B).
pub const IDENTITIES_SCHEMA: u16 = 0x411B;
/// Its version.
pub const VERSION: u16 = 1;

/// The lists' CE maxima.
pub const MAX_IDENTITIES: u32 = 1_048_576;
pub const MAX_RESERVED: u32 = 65_536;
pub const MAX_DELEGATIONS: u32 = 1_048_576;
pub const MAX_RATINGS: u32 = 4_194_304;
/// An identity's most wallets, `maxWalletsPerIdentity` in rule version 6.
pub const MAX_WALLETS: u32 = 16;
pub const MAX_HANDLE: u32 = 15;
pub const MAX_CID: u32 = 64;
pub const MAX_CATEGORY: u32 = 100;

/// NFTDelegation's collection for "every collection".
pub const ALL_COLLECTIONS: [u8; 20] = [0x88; 20];
/// The highest use case a delegation may carry: 999, consolidation, is
/// membership and never a record.
pub const MAX_USE_CASE: u16 = 998;
/// Matters.
pub const REP: u8 = 1;
pub const NIC: u8 = 2;
/// The most a rater's sizes of one matter may sum to: RATING_SET's bound on
/// `spent` (P61 5.5).
pub const MAX_SPENT: u64 = 1 << 59;

/// The header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    /// The TDH day whose clusters the wallet lists equal.
    pub tdh_day: u32,
    /// B_T: that day's cutoffNumber, and its hash.
    pub freeze_block: u64,
    pub freeze_block_hash: B32,
    /// T, when 6529.io stopped taking identity changes, protocol ms.
    pub freeze_ms: u64,
    pub exporter_revision: [u8; 20],
    /// The root of the profile documents that ship beside the file.
    pub profile_docs_root: B32,
    pub identity_count: u32,
    pub reserved_count: u32,
    pub delegation_count: u32,
    pub rating_count: u32,
}

/// One identity.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityEntry {
    /// 6529.io's profile UUID; zero for an identity with no profile.
    pub legacy_id: [u8; 16],
    /// Empty, or a handle (P40 5.3).
    pub handle: String,
    /// 1 to 16, strictly ascending, non-zero.
    pub wallets: Vec<[u8; 20]>,
    /// One of the wallets: `Principal.anchor`.
    pub primary: [u8; 20],
    /// Empty, or a CID (P40 5.2).
    pub profile_doc_cid: Vec<u8>,
    /// 0 in every file the chain accepts (rule 2); kept only for the file's
    /// layout and hash.
    pub xtdh: u64,
}

/// One live NFTDelegation record at B_T.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DelegationEntry {
    pub delegator: [u8; 20],
    pub collection: [u8; 20],
    pub delegate: [u8; 20],
    pub use_case: u16,
    /// Unix seconds, as NFTDelegation stores it.
    pub expiry: u64,
    pub all_tokens: u8,
    pub token_id: B32,
    pub eth_block: u64,
    pub log_index: u32,
}

impl DelegationEntry {
    /// The order the file holds delegations in, which is also the chain
    /// key's order after the scope and holder.
    pub fn sort_key(&self) -> ([u8; 20], [u8; 20], [u8; 20], u16, u8, B32) {
        (self.delegator, self.collection, self.delegate, self.use_case, self.all_tokens, self.token_id)
    }
}

/// One REP or NIC rating.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RatingEntry {
    pub rater: [u8; 16],
    /// 1 REP, 2 NIC.
    pub matter: u8,
    pub target: [u8; 16],
    /// A REP category name; empty for NIC.
    pub category: String,
    /// The absolute value, as exported.
    pub value: i64,
}

impl RatingEntry {
    /// `categoryId`: `H("6529.RepCategory.v1", keccak256(lowercase(name)))`
    /// for REP, zero for NIC.
    pub fn category_id(&self) -> B32 {
        match self.matter {
            REP => category_id(&self.category),
            _ => ZERO32,
        }
    }
}

/// A whole file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentitiesFile {
    pub header: Header,
    pub identities: Vec<IdentityEntry>,
    pub reserved: Vec<String>,
    pub delegations: Vec<DelegationEntry>,
    pub ratings: Vec<RatingEntry>,
}

/// Why a file is refused, by 4.7's rule (`rule`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileError {
    /// Rule 1: the bytes are not exact CE of the layout (the CE code, P28,
    /// and the byte it was found at).
    Decode { code: u16, at: usize },
    /// Rule 1: not schema 0x411B version 1.
    Schema { id: u16, version: u16 },
    /// Rule 1: a header count other than its list's length.
    Count { list: &'static str, header: u32, actual: usize },
    /// Rule 2: an identity breaks its own rules or the order.
    Identity { index: usize, why: &'static str },
    /// Rule 3: a wallet in two identities.
    WalletTwice { index: usize },
    /// Rule 3: a handle twice among the identities and the reserved handles.
    HandleTwice { handle: String },
    /// Rule 4: a reserved handle that is not a handle, or out of order.
    Reserved { index: usize, why: &'static str },
    /// Rule 5: a delegation breaks its rules or the order.
    Delegation { index: usize, why: &'static str },
    /// Rule 6: a rating breaks its rules or the order.
    Rating { index: usize, why: &'static str },
    /// Rule 7: the header's `freezeMs` is not `tdhDay` x 86,400,000, or the
    /// entry that sets `importFileHash` activates before the day after
    /// (`check_activation`).
    Freeze { why: &'static str },
}

impl FileError {
    /// The number of 4.7's rule it breaks, 1 to 6.
    pub fn rule(&self) -> u8 {
        match self {
            FileError::Decode { .. } | FileError::Schema { .. } | FileError::Count { .. } => 1,
            FileError::Identity { .. } => 2,
            FileError::WalletTwice { .. } | FileError::HandleTwice { .. } => 3,
            FileError::Reserved { .. } => 4,
            FileError::Delegation { .. } => 5,
            FileError::Rating { .. } => 6,
            FileError::Freeze { .. } => 7,
        }
    }
}

impl core::fmt::Display for FileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let r = self.rule();
        match self {
            FileError::Decode { code, at } => {
                write!(f, "rule {r}: not exact CE at byte {at} ({})", codes::name(*code))
            }
            FileError::Schema { id, version } => {
                write!(f, "rule {r}: schema 0x{id:04X} version {version}, not Identities v1")
            }
            FileError::Count { list, header, actual } => {
                write!(f, "rule {r}: the header counts {header} {list}, the list holds {actual}")
            }
            FileError::Identity { index, why } => write!(f, "rule {r}: identity {index}: {why}"),
            FileError::WalletTwice { index } => write!(f, "rule {r}: identity {index} holds a wallet another holds"),
            FileError::HandleTwice { handle } => write!(f, "rule {r}: the handle {handle:?} twice"),
            FileError::Reserved { index, why } => write!(f, "rule {r}: reserved handle {index}: {why}"),
            FileError::Delegation { index, why } => write!(f, "rule {r}: delegation {index}: {why}"),
            FileError::Rating { index, why } => write!(f, "rule {r}: rating {index}: {why}"),
            FileError::Freeze { why } => write!(f, "rule {r}: {why}"),
        }
    }
}

impl std::error::Error for FileError {}

/// A UTC day in protocol ms.
pub const DAY_MS: u64 = 86_400_000;

/// `importFileHash` of a file's bytes: their keccak256.
pub fn file_hash(bytes: &[u8]) -> B32 {
    keccak256(bytes)
}

/// The reader with the byte position of its first failure.
struct In<'a> {
    r: Reader<'a>,
}

impl<'a> In<'a> {
    fn fail(&self, code: u16) -> FileError {
        FileError::Decode { code, at: self.r.position() }
    }
    fn n<T>(&self, x: Result<T, u16>) -> Result<T, FileError> {
        x.map_err(|c| self.fail(c))
    }
    fn u8(&mut self) -> Result<u8, FileError> {
        let x = self.r.u8();
        self.n(x)
    }
    fn u16(&mut self) -> Result<u16, FileError> {
        let x = self.r.u16();
        self.n(x)
    }
    fn u32(&mut self) -> Result<u32, FileError> {
        let x = self.r.u32();
        self.n(x)
    }
    fn u64(&mut self) -> Result<u64, FileError> {
        let x = self.r.u64();
        self.n(x)
    }
    fn i64(&mut self) -> Result<i64, FileError> {
        let x = self.r.u64();
        self.n(x).map(|v| v as i64)
    }
    fn b32(&mut self) -> Result<B32, FileError> {
        let x = self.r.b32();
        self.n(x)
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], FileError> {
        let x = self.r.take(N);
        self.n(x).map(|b| b.try_into().expect("N bytes"))
    }
    fn count(&mut self, max: u32) -> Result<usize, FileError> {
        let x = self.r.len_prefix(max);
        self.n(x)
    }
    fn bytes(&mut self, max: u32) -> Result<Vec<u8>, FileError> {
        let n = self.count(max)?;
        let x = self.r.take(n);
        self.n(x).map(<[u8]>::to_vec)
    }
    /// A CE string: UTF-8 with no NUL (P28 2.6), else BAD_TEXT.
    fn string(&mut self, max: u32) -> Result<String, FileError> {
        let start = self.r.position();
        let b = self.bytes(max)?;
        match String::from_utf8(b) {
            Ok(s) if !s.contains('\0') => Ok(s),
            _ => Err(FileError::Decode { code: codes::BAD_TEXT, at: start }),
        }
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

impl IdentitiesFile {
    /// The header's four counts set to the lists' lengths.
    pub fn with_counts(mut self) -> IdentitiesFile {
        self.header.identity_count = self.identities.len() as u32;
        self.header.reserved_count = self.reserved.len() as u32;
        self.header.delegation_count = self.delegations.len() as u32;
        self.header.rating_count = self.ratings.len() as u32;
        self
    }

    /// The file's CE bytes, as given: it encodes what it holds, so a file
    /// that breaks a rule encodes too, and `read` refuses it.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&IDENTITIES_SCHEMA.to_be_bytes());
        out.extend_from_slice(&VERSION.to_be_bytes());
        let h = &self.header;
        out.extend_from_slice(&h.tdh_day.to_be_bytes());
        out.extend_from_slice(&h.freeze_block.to_be_bytes());
        out.extend_from_slice(&h.freeze_block_hash);
        out.extend_from_slice(&h.freeze_ms.to_be_bytes());
        out.extend_from_slice(&h.exporter_revision);
        out.extend_from_slice(&h.profile_docs_root);
        for c in [h.identity_count, h.reserved_count, h.delegation_count, h.rating_count] {
            out.extend_from_slice(&c.to_be_bytes());
        }
        out.extend_from_slice(&(self.identities.len() as u32).to_be_bytes());
        for e in &self.identities {
            out.extend_from_slice(&e.legacy_id);
            put_bytes(&mut out, e.handle.as_bytes());
            out.extend_from_slice(&(e.wallets.len() as u32).to_be_bytes());
            for w in &e.wallets {
                out.extend_from_slice(w);
            }
            out.extend_from_slice(&e.primary);
            put_bytes(&mut out, &e.profile_doc_cid);
            out.extend_from_slice(&e.xtdh.to_be_bytes());
        }
        out.extend_from_slice(&(self.reserved.len() as u32).to_be_bytes());
        for r in &self.reserved {
            put_bytes(&mut out, r.as_bytes());
        }
        out.extend_from_slice(&(self.delegations.len() as u32).to_be_bytes());
        for d in &self.delegations {
            out.extend_from_slice(&d.delegator);
            out.extend_from_slice(&d.collection);
            out.extend_from_slice(&d.delegate);
            out.extend_from_slice(&d.use_case.to_be_bytes());
            out.extend_from_slice(&d.expiry.to_be_bytes());
            out.push(d.all_tokens);
            out.extend_from_slice(&d.token_id);
            out.extend_from_slice(&d.eth_block.to_be_bytes());
            out.extend_from_slice(&d.log_index.to_be_bytes());
        }
        out.extend_from_slice(&(self.ratings.len() as u32).to_be_bytes());
        for r in &self.ratings {
            out.extend_from_slice(&r.rater);
            out.push(r.matter);
            out.extend_from_slice(&r.target);
            put_bytes(&mut out, r.category.as_bytes());
            out.extend_from_slice(&r.value.to_be_bytes());
        }
        out
    }

    /// 4.7's rule 1: exact CE of the layout, each header count its list's
    /// length. The other rules are `check`'s.
    pub fn decode(bytes: &[u8]) -> Result<IdentitiesFile, FileError> {
        let mut i = In { r: Reader::new(bytes) };
        let (id, version) = (i.u16()?, i.u16()?);
        if (id, version) != (IDENTITIES_SCHEMA, VERSION) {
            return Err(FileError::Schema { id, version });
        }
        let header = Header {
            tdh_day: i.u32()?,
            freeze_block: i.u64()?,
            freeze_block_hash: i.b32()?,
            freeze_ms: i.u64()?,
            exporter_revision: i.fixed()?,
            profile_docs_root: i.b32()?,
            identity_count: i.u32()?,
            reserved_count: i.u32()?,
            delegation_count: i.u32()?,
            rating_count: i.u32()?,
        };
        let n = i.count(MAX_IDENTITIES)?;
        let mut identities = Vec::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            let legacy_id = i.fixed()?;
            let handle = i.string(MAX_HANDLE)?;
            let w = i.count(MAX_WALLETS)?;
            let mut wallets = Vec::with_capacity(w);
            for _ in 0..w {
                wallets.push(i.fixed()?);
            }
            let primary = i.fixed()?;
            let profile_doc_cid = i.bytes(MAX_CID)?;
            let xtdh = i.u64()?;
            identities.push(IdentityEntry { legacy_id, handle, wallets, primary, profile_doc_cid, xtdh });
        }
        let n = i.count(MAX_RESERVED)?;
        let mut reserved = Vec::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            reserved.push(i.string(MAX_HANDLE)?);
        }
        let n = i.count(MAX_DELEGATIONS)?;
        let mut delegations = Vec::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            delegations.push(DelegationEntry {
                delegator: i.fixed()?,
                collection: i.fixed()?,
                delegate: i.fixed()?,
                use_case: i.u16()?,
                expiry: i.u64()?,
                all_tokens: i.u8()?,
                token_id: i.b32()?,
                eth_block: i.u64()?,
                log_index: i.u32()?,
            });
        }
        let n = i.count(MAX_RATINGS)?;
        let mut ratings = Vec::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            ratings.push(RatingEntry {
                rater: i.fixed()?,
                matter: i.u8()?,
                target: i.fixed()?,
                category: i.string(MAX_CATEGORY)?,
                value: i.i64()?,
            });
        }
        let end = i.r.finish();
        i.n(end)?;
        let f = IdentitiesFile { header, identities, reserved, delegations, ratings };
        let h = &f.header;
        for (list, header, actual) in [
            ("identities", h.identity_count, f.identities.len()),
            ("reserved handles", h.reserved_count, f.reserved.len()),
            ("delegations", h.delegation_count, f.delegations.len()),
            ("ratings", h.rating_count, f.ratings.len()),
        ] {
            if header as usize != actual {
                return Err(FileError::Count { list, header, actual });
            }
        }
        Ok(f)
    }

    /// 4.7's rules 2 to 6 on a decoded file, `max_vote_abs` and
    /// `max_wallets` the rule set's `maxVoteAbs` (0x0609) and
    /// `maxWalletsPerIdentity` (0x0613, 4 or 16 as the cut sets it) at the
    /// entry that sets `importFileHash`. The first rule broken, in rule
    /// order, then file order.
    pub fn check_with(&self, max_vote_abs: u64, max_wallets: u8) -> Result<(), FileError> {
        // Rule 2: each identity, and the order.
        let mut prev: Option<([u8; 16], [u8; 20])> = None;
        let mut ids: BTreeSet<[u8; 16]> = BTreeSet::new();
        for (index, e) in self.identities.iter().enumerate() {
            let bad = |why| Err(FileError::Identity { index, why });
            if e.wallets.is_empty() {
                return bad("no wallet");
            }
            if e.wallets.len() > usize::from(max_wallets) {
                return bad("more wallets than maxWalletsPerIdentity");
            }
            if e.wallets.contains(&[0; 20]) {
                return bad("a zero wallet");
            }
            if e.wallets.windows(2).any(|p| p[0] >= p[1]) {
                return bad("wallets not strictly ascending");
            }
            if !e.wallets.contains(&e.primary) {
                return bad("a primary that is not one of its wallets");
            }
            if !e.handle.is_empty() && !is_handle(&e.handle) {
                return bad("a handle outside P40 5.3");
            }
            if !e.profile_doc_cid.is_empty() && !is_cid(&e.profile_doc_cid) {
                return bad("a profile document CID that is not a CID");
            }
            if e.legacy_id == [0; 16] && (!e.handle.is_empty() || !e.profile_doc_cid.is_empty()) {
                return bad("no profile, and a handle or a CID");
            }
            // Kept only so the file is checked as it was: the column must be 0.
            if e.xtdh != 0 {
                return bad("an xTDH other than 0: rule version 6 imports none");
            }
            let key = (e.legacy_id, e.wallets[0]);
            if prev.is_some_and(|p| p >= key) {
                return bad("not strictly ascending by (legacyId, first wallet)");
            }
            prev = Some(key);
            if e.legacy_id != [0; 16] && !ids.insert(e.legacy_id) {
                return bad("a legacyId twice");
            }
        }
        // Rule 3: no wallet in two identities, no handle twice.
        let mut wallets: BTreeSet<[u8; 20]> = BTreeSet::new();
        for (index, e) in self.identities.iter().enumerate() {
            if e.wallets.iter().any(|w| !wallets.insert(*w)) {
                return Err(FileError::WalletTwice { index });
            }
        }
        let mut handles: BTreeSet<&str> = BTreeSet::new();
        for h in self
            .identities
            .iter()
            .map(|e| e.handle.as_str())
            .filter(|h| !h.is_empty())
            .chain(self.reserved.iter().map(String::as_str))
        {
            if !handles.insert(h) {
                return Err(FileError::HandleTwice { handle: h.to_string() });
            }
        }
        // Rule 4: the reserved handles.
        for (index, h) in self.reserved.iter().enumerate() {
            if !is_handle(h) {
                return Err(FileError::Reserved { index, why: "not a handle" });
            }
            if index > 0 && self.reserved[index - 1].as_bytes() >= h.as_bytes() {
                return Err(FileError::Reserved { index, why: "not strictly ascending" });
            }
        }
        // Rule 5: the delegations.
        for (index, d) in self.delegations.iter().enumerate() {
            let bad = |why| Err(FileError::Delegation { index, why });
            if d.delegator == [0; 20] || d.collection == [0; 20] || d.delegate == [0; 20] {
                return bad("a zero address");
            }
            if !(1..=MAX_USE_CASE).contains(&d.use_case) {
                return bad("a use case outside 1 to 998");
            }
            if d.all_tokens > 1 {
                return bad("allTokens neither 0 nor 1");
            }
            if d.all_tokens == 1 && d.token_id != ZERO32 {
                return bad("a token with allTokens 1");
            }
            if index > 0 && self.delegations[index - 1].sort_key() >= d.sort_key() {
                return bad("not strictly ascending");
            }
        }
        // Rule 6: the ratings.
        let mut prev: Option<([u8; 16], u8, [u8; 16], B32)> = None;
        let mut spent: Option<(([u8; 16], u8), u64)> = None;
        for (index, r) in self.ratings.iter().enumerate() {
            let bad = |why| Err(FileError::Rating { index, why });
            if r.matter != REP && r.matter != NIC {
                return bad("a matter neither REP nor NIC");
            }
            if r.rater == [0; 16] || r.target == [0; 16] {
                return bad("a zero rater or target");
            }
            if !ids.contains(&r.rater) || !ids.contains(&r.target) {
                return bad("a rater or target that is no identity's legacyId");
            }
            if r.rater == r.target {
                return bad("a rating of oneself");
            }
            match r.matter {
                REP if !is_category_name(&r.category) => return bad("a REP category outside P40 5.3"),
                NIC if !r.category.is_empty() => return bad("a NIC rating with a category"),
                _ => {}
            }
            if r.value == 0 {
                return bad("a value of 0");
            }
            if r.value.unsigned_abs() > max_vote_abs {
                return bad("a value past maxVoteAbs");
            }
            let key = (r.rater, r.matter, r.target, r.category_id());
            if prev.is_some_and(|p| p >= key) {
                return bad("not strictly ascending by (rater, matter, target, categoryId)");
            }
            prev = Some(key);
            let who = (r.rater, r.matter);
            let before = match spent {
                Some((w, s)) if w == who => s,
                _ => 0,
            };
            let sum = before.checked_add(r.value.unsigned_abs()).filter(|s| *s <= MAX_SPENT);
            let Some(sum) = sum else { return bad("a rater's sizes of one matter past 2^59") };
            spent = Some((who, sum));
        }
        // Rule 7, its part in the file: T is day tdhDay's start.
        if Some(self.header.freeze_ms) != u64::from(self.header.tdh_day).checked_mul(DAY_MS) {
            return Err(FileError::Freeze { why: "freezeMs is not tdhDay x 86,400,000" });
        }
        Ok(())
    }

    /// 4.7's rule 7, its part in the schedule: the entry that sets
    /// `importFileHash` activates at `activation_ms`, at least a day after
    /// `freezeMs`, so day C follows day tdhDay.
    pub fn check_activation(&self, activation_ms: u64) -> Result<(), FileError> {
        match self.header.freeze_ms.checked_add(DAY_MS) {
            Some(least) if activation_ms >= least => Ok(()),
            _ => {
                Err(FileError::Freeze { why: "the entry setting importFileHash activates before the day after tdhDay" })
            }
        }
    }

    /// `check_with` at maxWalletsPerIdentity's most, 16 (the CE bound).
    pub fn check(&self, max_vote_abs: u64) -> Result<(), FileError> {
        self.check_with(max_vote_abs, MAX_WALLETS as u8)
    }

    /// The file a node accepts: `decode`, then `check_with` under the rule
    /// set's `maxVoteAbs` and `maxWalletsPerIdentity`.
    pub fn read_with(bytes: &[u8], max_vote_abs: u64, max_wallets: u8) -> Result<IdentitiesFile, FileError> {
        let f = IdentitiesFile::decode(bytes)?;
        f.check_with(max_vote_abs, max_wallets)?;
        Ok(f)
    }

    /// `read_with` at maxWalletsPerIdentity's most, 16: what a tool that
    /// doesn't know the cut's value can check.
    pub fn read(bytes: &[u8], max_vote_abs: u64) -> Result<IdentitiesFile, FileError> {
        IdentitiesFile::read_with(bytes, max_vote_abs, MAX_WALLETS as u8)
    }

    /// Each identity's place by its legacyId, for the ratings, which name
    /// identities by it.
    pub fn by_legacy_id(&self) -> BTreeMap<[u8; 16], usize> {
        self.identities
            .iter()
            .enumerate()
            .filter(|(_, e)| e.legacy_id != [0; 16])
            .map(|(i, e)| (e.legacy_id, i))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX_VOTE: u64 = 9_007_199_254_740_991;

    /// A change to one part of a file, for a refusal case.
    type Change<T> = Box<dyn Fn(&mut T)>;

    fn w(n: u8) -> [u8; 20] {
        let mut a = [0u8; 20];
        a[0] = 0x10;
        a[19] = n;
        a
    }

    fn lid(n: u8) -> [u8; 16] {
        let mut l = [0u8; 16];
        l[0] = 0x40;
        l[15] = n;
        l
    }

    fn cid(n: u8) -> Vec<u8> {
        let mut c = vec![0x01, 0x55, 0x12, 0x20];
        c.extend_from_slice(&[n; 32]);
        c
    }

    /// A small valid file: a profile-less two-wallet identity, two with
    /// profiles, a reserved handle, two delegations and three ratings.
    pub(crate) fn sample() -> IdentitiesFile {
        IdentitiesFile {
            header: Header {
                tdh_day: 20_781,
                freeze_block: 23_000_000,
                freeze_block_hash: [0xbb; 32],
                freeze_ms: 1_795_478_400_000,
                exporter_revision: [0xee; 20],
                profile_docs_root: [0xdd; 32],
                ..Header::default()
            },
            identities: vec![
                IdentityEntry { wallets: vec![w(1), w(2)], primary: w(2), ..IdentityEntry::default() },
                IdentityEntry {
                    legacy_id: lid(1),
                    handle: "alpha_1".into(),
                    wallets: vec![w(3)],
                    primary: w(3),
                    profile_doc_cid: cid(7),
                    xtdh: 0,
                },
                IdentityEntry {
                    legacy_id: lid(2),
                    wallets: vec![w(4), w(5), w(6)],
                    primary: w(5),
                    ..IdentityEntry::default()
                },
            ],
            reserved: vec!["admin".into(), "zeta".into()],
            delegations: vec![
                DelegationEntry {
                    delegator: w(3),
                    collection: w(0x33),
                    delegate: w(9),
                    use_case: 2,
                    expiry: 1_900_000_000,
                    all_tokens: 0,
                    token_id: [7; 32],
                    eth_block: 17_000_001,
                    log_index: 0,
                },
                DelegationEntry {
                    delegator: w(3),
                    collection: ALL_COLLECTIONS,
                    delegate: w(9),
                    use_case: 1,
                    expiry: u64::MAX,
                    all_tokens: 1,
                    token_id: ZERO32,
                    eth_block: 17_000_000,
                    log_index: 4,
                },
            ],
            ratings: vec![
                RatingEntry { rater: lid(1), matter: REP, target: lid(2), category: "Art".into(), value: 50 },
                RatingEntry { rater: lid(1), matter: NIC, target: lid(2), category: String::new(), value: -20 },
                RatingEntry { rater: lid(2), matter: REP, target: lid(1), category: "art".into(), value: 7 },
            ],
        }
        .with_counts()
    }

    #[test]
    fn a_file_round_trips() {
        let f = sample();
        f.check(MAX_VOTE).unwrap();
        let b = f.encode();
        assert_eq!(IdentitiesFile::read(&b, MAX_VOTE).unwrap(), f);
        assert_eq!(file_hash(&b), keccak256(&b));
        assert_eq!(&b[..4], &[0x41, 0x1B, 0, 1]);
    }

    /// The start check reads a file it is handed: no prefix of a good
    /// file, and no change of one byte, panics; every prefix is refused.
    #[test]
    fn every_prefix_is_refused_and_no_byte_panics() {
        let b = sample().encode();
        for n in 0..b.len() {
            assert!(IdentitiesFile::read(&b[..n], MAX_VOTE).is_err(), "prefix {n}");
        }
        for i in 0..b.len() {
            for x in [0x00, 0x01, 0x80, 0xff] {
                let mut c = b.clone();
                c[i] ^= x;
                let _ = IdentitiesFile::read(&c, MAX_VOTE);
            }
        }
    }

    #[test]
    fn rule_1_exact_ce() {
        let b = sample().encode();
        let mut long = b.clone();
        long.push(0);
        assert_eq!(IdentitiesFile::decode(&long), Err(FileError::Decode { code: codes::TRAILING_BYTES, at: b.len() }));
        assert!(matches!(
            IdentitiesFile::decode(&b[..b.len() - 1]),
            Err(FileError::Decode { code: codes::MALFORMED, .. })
        ));
        let mut other = b.clone();
        other[1] = 0x1C;
        assert_eq!(IdentitiesFile::decode(&other), Err(FileError::Schema { id: 0x411C, version: 1 }));
        let mut f = sample();
        f.header.rating_count = 2;
        let e = IdentitiesFile::decode(&f.encode()).unwrap_err();
        assert_eq!(e, FileError::Count { list: "ratings", header: 2, actual: 3 });
        assert_eq!(e.rule(), 1);
        // A handle over 15 bytes, and 17 wallets: past the CE bound.
        let mut f = sample();
        f.identities[1].handle = "a".repeat(16);
        assert!(matches!(IdentitiesFile::decode(&f.encode()), Err(FileError::Decode { code: codes::FIELD_BOUND, .. })));
        let mut f = sample();
        f.identities[2].wallets = (1..=17).map(w).collect();
        assert!(matches!(IdentitiesFile::decode(&f.encode()), Err(FileError::Decode { code: codes::FIELD_BOUND, .. })));
        // A string that is not UTF-8.
        let mut f = sample();
        f.reserved[0] = "admin".into();
        let mut b = f.encode();
        let at = b.windows(5).position(|x| x == b"admin").unwrap();
        b[at] = 0xff;
        assert!(matches!(IdentitiesFile::decode(&b), Err(FileError::Decode { code: codes::BAD_TEXT, .. })));
    }

    fn refused(f: IdentitiesFile) -> FileError {
        let f = f.with_counts();
        let e = IdentitiesFile::read(&f.encode(), MAX_VOTE).unwrap_err();
        assert_eq!(f.check(MAX_VOTE), Err(e.clone()));
        e
    }

    #[test]
    fn rule_2_each_identity_and_their_order() {
        let cases: Vec<(&str, Change<IdentitiesFile>)> = vec![
            ("no wallet", Box::new(|f| f.identities[2].wallets.clear())),
            ("an xTDH other than 0: rule version 6 imports none", Box::new(|f| f.identities[1].xtdh = 1)),
            ("a zero wallet", Box::new(|f| f.identities[2].wallets[0] = [0; 20])),
            ("wallets not strictly ascending", Box::new(|f| f.identities[2].wallets.swap(0, 1))),
            ("a primary that is not one of its wallets", Box::new(|f| f.identities[2].primary = w(9))),
            ("a handle outside P40 5.3", Box::new(|f| f.identities[1].handle = "Alpha".into())),
            ("a profile document CID that is not a CID", Box::new(|f| f.identities[1].profile_doc_cid = vec![1, 2, 3])),
            ("no profile, and a handle or a CID", Box::new(|f| f.identities[0].handle = "nobody".into())),
            ("not strictly ascending by (legacyId, first wallet)", Box::new(|f| f.identities.swap(1, 2))),
            (
                "a legacyId twice",
                Box::new(|f| {
                    let mut e = f.identities[2].clone();
                    e.wallets = vec![w(7)];
                    e.primary = w(7);
                    f.identities.push(e);
                }),
            ),
        ];
        for (why, change) in cases {
            let mut f = sample();
            change(&mut f);
            let e = refused(f);
            assert!(matches!(e, FileError::Identity { why: w, .. } if w == why), "{why}: {e}");
            assert_eq!(e.rule(), 2);
        }
    }

    /// maxWalletsPerIdentity is the entry's value, 4 or 16 (the cut's): a
    /// file of five-wallet identities passes at 16 and is refused at 4.
    #[test]
    fn rule_2_wallets_up_to_the_entrys_max() {
        let mut f = sample();
        f.identities[2].wallets = (0x40..0x45).map(w).collect();
        f.identities[2].primary = w(0x40);
        let b = f.clone().with_counts().encode();
        assert!(IdentitiesFile::read(&b, MAX_VOTE).is_ok());
        assert!(IdentitiesFile::read_with(&b, MAX_VOTE, 5).is_ok());
        let e = IdentitiesFile::read_with(&b, MAX_VOTE, 4).unwrap_err();
        assert_eq!(e, FileError::Identity { index: 2, why: "more wallets than maxWalletsPerIdentity" });
        assert_eq!(e.rule(), 2);
    }

    /// Rule 7 (P61 4.7 at the reference): T is day tdhDay's start,
    /// and day C comes after it.
    #[test]
    fn rule_7_freeze_time_and_day_c() {
        let mut f = sample();
        f.header.freeze_ms += 1;
        let e = refused(f);
        assert_eq!(e, FileError::Freeze { why: "freezeMs is not tdhDay x 86,400,000" });
        assert_eq!(e.rule(), 7);
        let f = sample();
        let t = f.header.freeze_ms;
        assert_eq!(f.check_activation(t + DAY_MS), Ok(()));
        assert_eq!(f.check_activation(t + 3 * DAY_MS), Ok(()));
        assert_eq!(f.check_activation(t + DAY_MS - 1).unwrap_err().rule(), 7);
        assert_eq!(f.check_activation(t).unwrap_err().rule(), 7);
    }

    #[test]
    fn rule_3_one_identity_a_wallet_one_holder_a_handle() {
        let mut f = sample();
        f.identities[2].wallets = vec![w(3), w(4)];
        f.identities[2].primary = w(4);
        assert_eq!(refused(f), FileError::WalletTwice { index: 2 });
        let mut f = sample();
        f.reserved = vec!["alpha_1".into()];
        let e = refused(f);
        assert_eq!(e, FileError::HandleTwice { handle: "alpha_1".into() });
        assert_eq!(e.rule(), 3);
    }

    #[test]
    fn rule_4_reserved_handles() {
        let mut f = sample();
        f.reserved = vec!["zeta".into(), "admin".into()];
        assert_eq!(refused(f), FileError::Reserved { index: 1, why: "not strictly ascending" });
        let mut f = sample();
        f.reserved = vec!["ab".into()];
        assert_eq!(refused(f), FileError::Reserved { index: 0, why: "not a handle" });
    }

    #[test]
    fn rule_5_delegations() {
        let cases: Vec<(&str, Change<DelegationEntry>)> = vec![
            ("a zero address", Box::new(|d| d.delegate = [0; 20])),
            ("a use case outside 1 to 998", Box::new(|d| d.use_case = 999)),
            ("a use case outside 1 to 998", Box::new(|d| d.use_case = 0)),
            ("allTokens neither 0 nor 1", Box::new(|d| d.all_tokens = 2)),
            ("a token with allTokens 1", Box::new(|d| d.all_tokens = 1)),
        ];
        for (why, change) in cases {
            let mut f = sample();
            change(&mut f.delegations[0]);
            let e = refused(f);
            assert_eq!(e, FileError::Delegation { index: 0, why }, "{why}");
            assert_eq!(e.rule(), 5);
        }
        let mut f = sample();
        f.delegations.swap(0, 1);
        assert_eq!(refused(f), FileError::Delegation { index: 1, why: "not strictly ascending" });
        let mut f = sample();
        let d = f.delegations[1];
        f.delegations.push(d);
        assert_eq!(refused(f), FileError::Delegation { index: 2, why: "not strictly ascending" });
    }

    #[test]
    fn rule_6_ratings() {
        let cases: Vec<(&str, Change<RatingEntry>)> = vec![
            ("a matter neither REP nor NIC", Box::new(|r| r.matter = 3)),
            ("a zero rater or target", Box::new(|r| r.target = [0; 16])),
            ("a rater or target that is no identity's legacyId", Box::new(|r| r.target = lid(9))),
            ("a rating of oneself", Box::new(|r| r.target = r.rater)),
            ("a REP category outside P40 5.3", Box::new(|r| r.category = " Art".into())),
            ("a value of 0", Box::new(|r| r.value = 0)),
            ("a value past maxVoteAbs", Box::new(|r| r.value = -(MAX_VOTE as i64) - 1)),
        ];
        for (why, change) in cases {
            let mut f = sample();
            change(&mut f.ratings[0]);
            let e = refused(f);
            assert_eq!(e, FileError::Rating { index: 0, why }, "{why}");
            assert_eq!(e.rule(), 6);
        }
        let mut f = sample();
        f.ratings[1].category = "Art".into();
        assert_eq!(refused(f), FileError::Rating { index: 1, why: "a NIC rating with a category" });
        let mut f = sample();
        f.ratings.swap(0, 1);
        let e = refused(f);
        assert_eq!(
            e,
            FileError::Rating { index: 1, why: "not strictly ascending by (rater, matter, target, categoryId)" }
        );
        // "Art" and "art" are one category: the same key twice.
        let mut f = sample();
        f.ratings.insert(1, RatingEntry { category: "ART".into(), ..f.ratings[0].clone() });
        assert!(matches!(refused(f), FileError::Rating { index, .. } if index == 1 || index == 0));
        // A rater's sizes past 2^59, over two ratings each within maxVoteAbs.
        let mut f = sample();
        let big = (1i64 << 58) + 1;
        f.ratings = vec![
            RatingEntry { rater: lid(1), matter: REP, target: lid(2), category: "Art".into(), value: big },
            RatingEntry { rater: lid(1), matter: REP, target: lid(2), category: "Music".into(), value: -big },
        ];
        f.ratings.sort_by_key(RatingEntry::category_id);
        let e = IdentitiesFile::read(&f.clone().with_counts().encode(), u64::MAX).unwrap_err();
        assert_eq!(e, FileError::Rating { index: 1, why: "a rater's sizes of one matter past 2^59" });
    }
}
