//! The sync protocols' wire records (node-api's `sync` module documents
//! the layout): CE top-level records, `uint16 schemaId || uint16
//! schemaVersion (1) || body` (P28 §2.6). Decoders reject trailing bytes,
//! over-long lists and unknown schemas, and check lengths before
//! allocating.
//!
//! | Protocol | Request | Answer |
//! | --- | --- | --- |
//! | `sync/votes` | 0x5310 `VotesRequest { uint32 cycleDay; bool hasCursor; bytes32 afterKeyId }` | 0x5311 `VotesPage { uint32 cycleDay; list<bytes> votes; bool more; bytes32 nextAfter }` |
//! | `sync/grants` | 0x5312 `GrantsRequest { uint8 by; list<bytes32> hashes; address account; uint64 minAuthVersion }` | 0x5313 `GrantsAnswer { list<bytes> grants }` |
//! | `sync/objects` | 0x5314 `ObjectsRequest { uint8 what; uint32 cycleDay; bytes32 rosterRoot }` (`what` 6, peer keys, D156: day 0 and a zero root) | 0x5315 `ObjectsAnswer { list<bytes> objects }` |
//! | `sync/proofs` | 0x5316 `ProofsRequest { uint32 fromCycle; uint32 toCycle }` (this crate's, [`schema_ext`]) | 0x5317 `ProofsAnswer { list<bytes> proofs }` |
//! | `sync/history` | 0x5318 `HistoryRequest { bytes32 historyRoot; uint64 historyCount; uint64 fromLeaf; uint32 maxLeaves }` | 0x5319 `HistoryPage { bytes32 historyRoot; uint64 fromLeaf; bytes entries; bool more }` |
//! | any | | 0x531f `Refused { uint8 reason }` |
//!
//! Absent fields are zero, and a decoder refuses a record whose absent
//! field is not: a `VotesRequest` without a cursor has a zero
//! `afterKeyId`, a `GrantsRequest` by hash a zero account and floor, a
//! `VotesPage` without `more` a zero `nextAfter`. Every record re-encodes
//! to the bytes it was decoded from.
//!
//! **History pages.** `entries` are a slice of `eth::HistoryBundle`'s
//! encoding: the page that starts at leaf 0 begins with the bundle's
//! 104-byte header (magic, `start`, `start_parent_hash`, `through`,
//! `through_hash`, `through_timestamp`, the u64 count), then each page
//! holds whole leaves, each a u32 length and the log. The concatenation of
//! every page's entries, followed by its keccak256, is the bundle's
//! encoding. [`BundlePages`] cuts a bundle into pages for the server;
//! [`BundleAssembler`] puts them together for the joining node, which then
//! hands the bundle to the data source (`DataSource::import_agreed`), which
//! checks it against the agreed `historyRoot`.

use node_api::sync::{
    schema, GrantQuery, ObjectQuery, RefusedReason, SyncAnswer, SyncRequest, ANSWER_MAX_BYTES, GRANTS_MAX,
    HISTORY_HASH_LEN as BUNDLE_HASH_LEN, HISTORY_PAGE_LEAVES_MAX, VOTES_PAGE_MAX,
};
pub use node_api::sync::{HISTORY_ENTRIES_MAX, HISTORY_HEADER_LEN as BUNDLE_HEADER_LEN};
use node_api::{PortError, B32};
use protocol::ce::{CeError, Reader, Writer};

/// The schema version of every sync record.
pub const SYNC_SCHEMA_VERSION: u16 = 1;

/// Schema IDs this crate adds to node-api's `sync::schema` (P53 §7.1's
/// range 0x5310-0x531f): `sync/proofs` has no record of its own in the
/// protocol crate. Noted for the architect: they belong in `node_api::sync::schema`.
pub mod schema_ext {
    /// `ProofsRequest { uint32 fromCycle; uint32 toCycle }`.
    pub const PROOFS_REQUEST: u16 = 0x5316;
    /// `ProofsAnswer { list<bytes> proofs }`.
    pub const PROOFS_ANSWER: u16 = 0x5317;
}

/// The largest sync request this crate encodes or decodes (the p2p codec's
/// request limit).
pub const REQUEST_MAX_BYTES: usize = p2p::provisional::MAX_SYNC_REQUEST_BYTES;

/// Objects one `ObjectsAnswer` lists at most.
pub const OBJECTS_MAX: usize = 65_536;
/// Proofs one `ProofsAnswer` lists at most: two programs for each of 64
/// cycles.
pub const PROOFS_MAX: usize = 2 * protocol::schema::SYNC_PROOFS_CYCLES_MAX as usize;

/// The largest object an `ObjectsAnswer` carries: a Roster object.
const OBJECT_MAX_BYTES: usize = protocol::schema::ROSTER_MAX;

const BY_HASHES: u8 = 1;
const BY_ACCOUNT: u8 = 2;
/// rc.8: every grant after a cursor (`GrantQuery::After`): its one hash is
/// the cursor, none from the first.
const BY_AFTER: u8 = 3;
const WHAT_CERTIFICATES: u8 = 1;
const WHAT_ROSTER: u8 = 2;
const WHAT_CYCLE_REPORTS: u8 = 3;
const WHAT_COMPARE_REPORTS: u8 = 4;
const WHAT_EVIDENCE: u8 = 5;
const WHAT_PEER_KEYS: u8 = 6;

fn invalid(e: impl std::fmt::Display) -> PortError {
    PortError::Invalid(format!("sync record: {e}"))
}

fn header(w: &mut Writer, id: u16) {
    w.u16(id);
    w.u16(SYNC_SCHEMA_VERSION);
}

fn open(bytes: &[u8], max: usize) -> Result<(u16, Reader<'_>), CeError> {
    if bytes.len() > max {
        return Err(CeError::TooLarge { max, got: bytes.len() });
    }
    let mut r = Reader::new(bytes);
    let id = r.u16()?;
    let v = r.u16()?;
    if v != SYNC_SCHEMA_VERSION {
        return Err(CeError::UnknownVersion(v));
    }
    Ok((id, r))
}

fn b32(r: &mut Reader<'_>) -> Result<B32, CeError> {
    r.fixed::<32>()
}

fn zero_or(present: bool, v: &B32, what: &'static str) -> Result<Option<B32>, CeError> {
    match (present, *v == [0; 32]) {
        (true, false) => Ok(Some(*v)),
        (false, true) => Ok(None),
        (true, true) => Err(CeError::ZeroOptional(what)),
        (false, false) => Err(CeError::Invalid(what)),
    }
}

fn put_list(w: &mut Writer, items: &[Vec<u8>], max: usize, item_max: usize, what: &'static str) -> Result<(), CeError> {
    w.count(items.len(), max, what)?;
    for i in items {
        w.bytes(i, item_max, what)?;
    }
    Ok(())
}

fn get_list(r: &mut Reader<'_>, max: usize, item_max: usize, what: &'static str) -> Result<Vec<Vec<u8>>, CeError> {
    let n = r.count(max, 4, what)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(r.bytes(item_max, what)?.to_vec());
    }
    Ok(out)
}

// ---------------------------------------------------------------- requests

/// Encodes a request.
///
/// # Errors
///
/// A request out of the protocol's bounds ([`SyncRequest::in_bounds`]).
pub fn encode_request(req: &SyncRequest) -> Result<Vec<u8>, PortError> {
    if !req.in_bounds() {
        return Err(PortError::Invalid(format!("sync request out of bounds: {req:?}")));
    }
    encode_request_ce(req).map_err(invalid)
}

fn encode_request_ce(req: &SyncRequest) -> Result<Vec<u8>, CeError> {
    let mut w = Writer::new();
    match req {
        SyncRequest::Votes { cycle_day, after } => {
            header(&mut w, schema::VOTES_REQUEST);
            w.u32(*cycle_day);
            w.bool(after.is_some());
            if after == &Some([0; 32]) {
                return Err(CeError::ZeroOptional("afterKeyId"));
            }
            w.fixed(&after.unwrap_or([0; 32]));
        }
        SyncRequest::Grants(q) => {
            header(&mut w, schema::GRANTS_REQUEST);
            match q {
                GrantQuery::ByHash(hashes) => {
                    w.u8(BY_HASHES);
                    w.count(hashes.len(), GRANTS_MAX, "grant hashes")?;
                    for h in hashes {
                        w.fixed(h);
                    }
                    w.fixed(&[0; 20]);
                    w.u64(0);
                }
                GrantQuery::ByAccount { account, min_auth_version } => {
                    w.u8(BY_ACCOUNT);
                    w.count(0, GRANTS_MAX, "grant hashes")?;
                    w.fixed(&account.0);
                    w.u64(*min_auth_version);
                }
                GrantQuery::After(after) => {
                    w.u8(BY_AFTER);
                    w.count(usize::from(after.is_some()), GRANTS_MAX, "grant hashes")?;
                    if let Some(h) = after {
                        w.fixed(h);
                    }
                    w.fixed(&[0; 20]);
                    w.u64(0);
                }
            }
        }
        SyncRequest::Objects(q) => {
            header(&mut w, schema::OBJECTS_REQUEST);
            let (what, day, root) = match q {
                ObjectQuery::Certificates(d) => (WHAT_CERTIFICATES, *d, [0; 32]),
                ObjectQuery::Roster(r) => (WHAT_ROSTER, 0, *r),
                ObjectQuery::CycleReports(d) => (WHAT_CYCLE_REPORTS, *d, [0; 32]),
                ObjectQuery::CompareReports(d) => (WHAT_COMPARE_REPORTS, *d, [0; 32]),
                ObjectQuery::Evidence(d) => (WHAT_EVIDENCE, *d, [0; 32]),
                ObjectQuery::PeerKeys => (WHAT_PEER_KEYS, 0, [0; 32]),
            };
            w.u8(what);
            w.u32(day);
            w.fixed(&root);
        }
        SyncRequest::Proofs { from, to } => {
            header(&mut w, schema_ext::PROOFS_REQUEST);
            w.u32(*from);
            w.u32(*to);
        }
        SyncRequest::History { history_root, history_count, from_leaf, max_leaves } => {
            header(&mut w, schema::HISTORY_REQUEST);
            w.fixed(history_root);
            w.u64(*history_count);
            w.u64(*from_leaf);
            w.u32(*max_leaves);
        }
    }
    Ok(w.into_bytes())
}

/// Decodes a request.
///
/// # Errors
///
/// Anything but one well-formed request within the protocol's bounds.
pub fn decode_request(bytes: &[u8]) -> Result<SyncRequest, PortError> {
    let req = decode_request_ce(bytes).map_err(invalid)?;
    if !req.in_bounds() {
        return Err(PortError::Invalid(format!("sync request out of bounds: {req:?}")));
    }
    Ok(req)
}

fn decode_request_ce(bytes: &[u8]) -> Result<SyncRequest, CeError> {
    let (id, mut r) = open(bytes, REQUEST_MAX_BYTES)?;
    let req = match id {
        schema::VOTES_REQUEST => {
            let cycle_day = r.u32()?;
            let has = r.bool()?;
            let after = zero_or(has, &b32(&mut r)?, "afterKeyId")?;
            SyncRequest::Votes { cycle_day, after }
        }
        schema::GRANTS_REQUEST => {
            let by = r.u8()?;
            let n = r.count(GRANTS_MAX, 32, "grant hashes")?;
            let mut hashes = Vec::with_capacity(n);
            for _ in 0..n {
                hashes.push(b32(&mut r)?);
            }
            let account = keys::Address(r.fixed::<20>()?);
            let min_auth_version = r.u64()?;
            match by {
                BY_HASHES if account.0 == [0; 20] && min_auth_version == 0 => {
                    SyncRequest::Grants(GrantQuery::ByHash(hashes))
                }
                BY_ACCOUNT if hashes.is_empty() => {
                    SyncRequest::Grants(GrantQuery::ByAccount { account, min_auth_version })
                }
                BY_AFTER if hashes.len() <= 1 && account.0 == [0; 20] && min_auth_version == 0 => {
                    SyncRequest::Grants(GrantQuery::After(hashes.first().copied()))
                }
                BY_HASHES | BY_ACCOUNT | BY_AFTER => {
                    return Err(CeError::Invalid("grants request: a field of the other kind"))
                }
                _ => return Err(CeError::BadEnum("grants request by")),
            }
        }
        schema::OBJECTS_REQUEST => {
            let what = r.u8()?;
            let day = r.u32()?;
            let root = b32(&mut r)?;
            let zero_root = root == [0; 32];
            let q = match what {
                WHAT_ROSTER if day == 0 && !zero_root => ObjectQuery::Roster(root),
                WHAT_CERTIFICATES if zero_root => ObjectQuery::Certificates(day),
                WHAT_CYCLE_REPORTS if zero_root => ObjectQuery::CycleReports(day),
                WHAT_COMPARE_REPORTS if zero_root => ObjectQuery::CompareReports(day),
                WHAT_EVIDENCE if zero_root => ObjectQuery::Evidence(day),
                WHAT_PEER_KEYS if day == 0 && zero_root => ObjectQuery::PeerKeys,
                1..=6 => return Err(CeError::Invalid("objects request: a field of the other kind")),
                _ => return Err(CeError::BadEnum("objects request what")),
            };
            SyncRequest::Objects(q)
        }
        schema_ext::PROOFS_REQUEST => SyncRequest::Proofs { from: r.u32()?, to: r.u32()? },
        schema::HISTORY_REQUEST => SyncRequest::History {
            history_root: b32(&mut r)?,
            history_count: r.u64()?,
            from_leaf: r.u64()?,
            max_leaves: r.u32()?,
        },
        other => return Err(CeError::UnknownSchema(other)),
    };
    r.finish()?;
    Ok(req)
}

/// The sync protocol a request travels on.
pub fn protocol_of(req: &SyncRequest) -> p2p::SyncProtocol {
    match req {
        SyncRequest::Votes { .. } => p2p::SyncProtocol::Votes,
        SyncRequest::Grants(_) => p2p::SyncProtocol::Grants,
        SyncRequest::Objects(_) => p2p::SyncProtocol::Objects,
        SyncRequest::Proofs { .. } => p2p::SyncProtocol::Proofs,
        SyncRequest::History { .. } => p2p::SyncProtocol::History,
    }
}

// ----------------------------------------------------------------- answers

fn refused_code(r: RefusedReason) -> u8 {
    r as u8
}

fn refused_reason(c: u8) -> Result<RefusedReason, CeError> {
    match c {
        1 => Ok(RefusedReason::Busy),
        2 => Ok(RefusedReason::NotHeld),
        3 => Ok(RefusedReason::Invalid),
        _ => Err(CeError::BadEnum("refused reason")),
    }
}

/// Encodes an answer.
///
/// # Errors
///
/// An answer over its limits (list lengths, item sizes, the 4 MiB answer
/// limit), or a votes page whose cursor contradicts `more`.
pub fn encode_answer(a: &SyncAnswer) -> Result<Vec<u8>, PortError> {
    let bytes = encode_answer_ce(a).map_err(invalid)?;
    if bytes.len() > ANSWER_MAX_BYTES {
        return Err(PortError::Invalid(format!("sync answer of {} bytes over {ANSWER_MAX_BYTES}", bytes.len())));
    }
    Ok(bytes)
}

fn encode_answer_ce(a: &SyncAnswer) -> Result<Vec<u8>, CeError> {
    use protocol::schema::{GRANT_MAX, TPROOF_MAX, VOTE_MAX};
    let mut w = Writer::new();
    match a {
        SyncAnswer::Votes { cycle_day, votes, more, next_after } => {
            header(&mut w, schema::VOTES_PAGE);
            w.u32(*cycle_day);
            put_list(&mut w, votes, VOTES_PAGE_MAX, VOTE_MAX, "votes")?;
            w.bool(*more);
            match (more, next_after) {
                (true, Some(k)) if *k != [0; 32] => w.fixed(k),
                (false, None) => w.fixed(&[0; 32]),
                _ => return Err(CeError::Invalid("votes page: nextAfter is set exactly when more follow")),
            }
        }
        SyncAnswer::Grants(g) => {
            header(&mut w, schema::GRANTS_ANSWER);
            put_list(&mut w, g, GRANTS_MAX, GRANT_MAX, "grants")?;
        }
        SyncAnswer::Objects(o) => {
            header(&mut w, schema::OBJECTS_ANSWER);
            put_list(&mut w, o, OBJECTS_MAX, OBJECT_MAX_BYTES, "objects")?;
        }
        SyncAnswer::Proofs(p) => {
            header(&mut w, schema_ext::PROOFS_ANSWER);
            put_list(&mut w, p, PROOFS_MAX, TPROOF_MAX, "proofs")?;
        }
        SyncAnswer::History { .. } => {
            return Err(CeError::Invalid("a history page needs its request: use encode_history_page"));
        }
        SyncAnswer::Refused(reason) => {
            header(&mut w, schema::REFUSED);
            w.u8(refused_code(*reason));
        }
    }
    Ok(w.into_bytes())
}

/// Encodes the answer to `request`: as [`encode_answer`], and a history
/// page with the request's `historyRoot`.
///
/// # Errors
///
/// As [`encode_answer`]; a history page for another kind of request.
pub fn encode_answer_to(request: &SyncRequest, a: &SyncAnswer) -> Result<Vec<u8>, PortError> {
    match (request, a) {
        (SyncRequest::History { history_root, .. }, SyncAnswer::History { from_leaf, entries, more }) => {
            if entries.len() > HISTORY_ENTRIES_MAX {
                return Err(PortError::Invalid(format!("history page of {} bytes", entries.len())));
            }
            let mut w = Writer::new();
            header(&mut w, schema::HISTORY_PAGE);
            w.fixed(history_root);
            w.u64(*from_leaf);
            w.bytes(entries, HISTORY_ENTRIES_MAX, "history entries").map_err(invalid)?;
            w.bool(*more);
            Ok(w.into_bytes())
        }
        (_, SyncAnswer::History { .. }) => Err(PortError::Invalid("a history page answers a history request".into())),
        _ => encode_answer(a),
    }
}

/// The answer schema a request expects.
fn answer_schema(request: &SyncRequest) -> u16 {
    match request {
        SyncRequest::Votes { .. } => schema::VOTES_PAGE,
        SyncRequest::Grants(_) => schema::GRANTS_ANSWER,
        SyncRequest::Objects(_) => schema::OBJECTS_ANSWER,
        SyncRequest::Proofs { .. } => schema_ext::PROOFS_ANSWER,
        SyncRequest::History { .. } => schema::HISTORY_PAGE,
    }
}

/// Decodes an answer to `request` (the answer's kind must match).
///
/// # Errors
///
/// Anything but one well-formed answer of the request's kind (or
/// `Refused`), consistent with the request: a votes page of the same
/// cycle, at most as many grants as hashes asked for, a history page of
/// the same root starting at the leaf asked for.
pub fn decode_answer(request: &SyncRequest, bytes: &[u8]) -> Result<SyncAnswer, PortError> {
    decode_answer_ce(request, bytes).map_err(invalid)
}

fn decode_answer_ce(request: &SyncRequest, bytes: &[u8]) -> Result<SyncAnswer, CeError> {
    use protocol::schema::{GRANT_MAX, TPROOF_MAX, VOTE_MAX};
    let (id, mut r) = open(bytes, ANSWER_MAX_BYTES)?;
    if id == schema::REFUSED {
        let reason = refused_reason(r.u8()?)?;
        r.finish()?;
        return Ok(SyncAnswer::Refused(reason));
    }
    let expected = answer_schema(request);
    if id != expected {
        return Err(CeError::WrongSchema { expected, got: id });
    }
    let a = match request {
        SyncRequest::Votes { cycle_day: asked, .. } => {
            let cycle_day = r.u32()?;
            if cycle_day != *asked {
                return Err(CeError::Invalid("votes page of another cycle"));
            }
            let votes = get_list(&mut r, VOTES_PAGE_MAX, VOTE_MAX, "votes")?;
            let more = r.bool()?;
            let next_after = zero_or(more, &b32(&mut r)?, "nextAfter")?;
            SyncAnswer::Votes { cycle_day, votes, more, next_after }
        }
        SyncRequest::Grants(q) => {
            let g = get_list(&mut r, GRANTS_MAX, GRANT_MAX, "grants")?;
            if let GrantQuery::ByHash(h) = q {
                if g.len() > h.len() {
                    return Err(CeError::TooLong("grants: more than asked for"));
                }
            }
            SyncAnswer::Grants(g)
        }
        SyncRequest::Objects(_) => SyncAnswer::Objects(get_list(&mut r, OBJECTS_MAX, OBJECT_MAX_BYTES, "objects")?),
        SyncRequest::Proofs { .. } => SyncAnswer::Proofs(get_list(&mut r, PROOFS_MAX, TPROOF_MAX, "proofs")?),
        SyncRequest::History { history_root, from_leaf: asked, .. } => {
            if b32(&mut r)? != *history_root {
                return Err(CeError::Invalid("history page of another historyRoot"));
            }
            let from_leaf = r.u64()?;
            if from_leaf != *asked {
                return Err(CeError::Invalid("history page from another leaf"));
            }
            let entries = r.bytes(HISTORY_ENTRIES_MAX, "history entries")?.to_vec();
            let more = r.bool()?;
            SyncAnswer::History { from_leaf, entries, more }
        }
    };
    r.finish()?;
    Ok(a)
}

/// Fits an answer under the 4 MiB limit and the protocol's counts, the way
/// each protocol allows: a votes page stops early with `more` and the
/// cursor of the last vote kept; grants, objects and proofs lose their
/// tail; a history page that does not fit is refused (busy). A votes page
/// whose vote cannot be read is refused (invalid): the server built it
/// wrong.
pub fn fit_answer(request: &SyncRequest, answer: SyncAnswer) -> SyncAnswer {
    use protocol::schema::{GRANT_MAX, TPROOF_MAX, VOTE_MAX};
    // The list's framing: schema, version, the count and the fields around it.
    const FRAME: usize = 4 + 4 + 4 + 1 + 32;
    let room = ANSWER_MAX_BYTES - FRAME;
    let keep = |items: &[Vec<u8>], max: usize, item_max: usize| -> usize {
        let mut used = 0usize;
        let mut n = 0usize;
        for i in items.iter().take(max) {
            if i.len() > item_max || used + 4 + i.len() > room {
                break;
            }
            used += 4 + i.len();
            n += 1;
        }
        n
    };
    match answer {
        SyncAnswer::Votes { cycle_day, mut votes, more, next_after } => {
            let n = keep(&votes, VOTES_PAGE_MAX, VOTE_MAX);
            if n == votes.len() {
                return SyncAnswer::Votes { cycle_day, votes, more, next_after };
            }
            votes.truncate(n);
            let Some(last) = votes.last() else {
                return SyncAnswer::Refused(RefusedReason::Busy);
            };
            match <protocol::messages::Vote as protocol::ce::TopLevel>::decode(last) {
                Ok(v) => SyncAnswer::Votes { cycle_day, votes, more: true, next_after: Some(v.key_id) },
                Err(_) => SyncAnswer::Refused(RefusedReason::Invalid),
            }
        }
        SyncAnswer::Grants(mut g) => {
            let max = match request {
                SyncRequest::Grants(GrantQuery::ByHash(h)) => h.len().min(GRANTS_MAX),
                _ => GRANTS_MAX,
            };
            g.truncate(keep(&g, max, GRANT_MAX));
            SyncAnswer::Grants(g)
        }
        SyncAnswer::Objects(mut o) => {
            o.truncate(keep(&o, OBJECTS_MAX, OBJECT_MAX_BYTES));
            SyncAnswer::Objects(o)
        }
        SyncAnswer::Proofs(mut p) => {
            p.truncate(keep(&p, PROOFS_MAX, TPROOF_MAX));
            SyncAnswer::Proofs(p)
        }
        SyncAnswer::History { from_leaf, entries, more } => {
            if entries.len() > HISTORY_ENTRIES_MAX {
                SyncAnswer::Refused(RefusedReason::Busy)
            } else {
                SyncAnswer::History { from_leaf, entries, more }
            }
        }
        r @ SyncAnswer::Refused(_) => r,
    }
}

/// Whether `answer` is of the kind `request` takes (or `Refused`).
pub fn answers(request: &SyncRequest, answer: &SyncAnswer) -> bool {
    matches!(
        (request, answer),
        (_, SyncAnswer::Refused(_))
            | (SyncRequest::Votes { .. }, SyncAnswer::Votes { .. })
            | (SyncRequest::Grants(_), SyncAnswer::Grants(_))
            | (SyncRequest::Objects(_), SyncAnswer::Objects(_))
            | (SyncRequest::Proofs { .. }, SyncAnswer::Proofs(_))
            | (SyncRequest::History { .. }, SyncAnswer::History { .. })
    )
}

// ------------------------------------------------------------ history pages

const BUNDLE_MAGIC: &[u8; 8] = b"6529HB\x00\x01";

/// A complete leaf must fit a single page together with its u32 length.
/// The page carrying the first leaf also carries the bundle header.
fn leaf_fits_page(len: usize, first: bool) -> bool {
    let header = if first { BUNDLE_HEADER_LEN } else { 0 };
    (1..=HISTORY_ENTRIES_MAX - header - 4).contains(&len)
}

/// A history bundle cut into pages for `sync/history` (the server's side).
/// Built once from the bundle's bytes, which it indexes by leaf; it does
/// not check the bundle's hash or its leaves (the data source made it).
#[derive(Clone, Debug)]
pub struct BundlePages {
    bytes: std::sync::Arc<Vec<u8>>,
    history: protocol::messages::History,
    /// Byte offset of each leaf's length word, then the offset of the
    /// trailing hash.
    offsets: Vec<usize>,
}

impl BundlePages {
    /// Indexes `bundle` (in `eth::HistoryBundle`'s encoding), whose leaves
    /// hash to `history`.
    ///
    /// # Errors
    ///
    /// The format, count or resource bounds do not match, or indexing failed.
    pub fn new(bundle: std::sync::Arc<Vec<u8>>, history: protocol::messages::History) -> Result<Self, PortError> {
        let b = bundle.as_slice();
        let bad = |w: &str| PortError::Invalid(format!("history bundle: {w}"));
        node_api::sync::check_history_count(history.count)?;
        if b.len() > node_api::sync::HISTORY_BUNDLE_MAX_BYTES {
            return Err(bad("the bundle is larger than any history"));
        }
        if b.len() < BUNDLE_HEADER_LEN + BUNDLE_HASH_LEN || &b[..8] != BUNDLE_MAGIC {
            return Err(bad("not a bundle of this format"));
        }
        let count = u64::from_be_bytes(b[BUNDLE_HEADER_LEN - 8..BUNDLE_HEADER_LEN].try_into().expect("8 bytes"));
        if count != history.count {
            return Err(bad("its count is not the history's"));
        }
        let end = b.len() - BUNDLE_HASH_LEN;
        let mut offsets = Vec::new();
        offsets
            .try_reserve_exact(usize::try_from(count).unwrap_or(0).min(end / 4) + 1)
            .map_err(|_| PortError::Unavailable("could not allocate the history index".into()))?;
        let mut at = BUNDLE_HEADER_LEN;
        for _ in 0..count {
            if at + 4 > end {
                return Err(bad("truncated"));
            }
            offsets.push(at);
            let len = u32::from_be_bytes(b[at..at + 4].try_into().expect("4 bytes")) as usize;
            if !leaf_fits_page(len, at == BUNDLE_HEADER_LEN) {
                return Err(bad("invalid leaf length"));
            }
            at = at.checked_add(4 + len).filter(|&x| x <= end).ok_or_else(|| bad("truncated"))?;
        }
        if at != end {
            return Err(bad("bytes after the last leaf"));
        }
        offsets.push(end);
        Ok(BundlePages { bytes: bundle, history, offsets })
    }

    /// The history the bundle holds.
    pub fn history(&self) -> protocol::messages::History {
        self.history
    }

    /// The answer to a `sync/history` request: at most `max_leaves` whole
    /// leaves from `from_leaf`, and no more than fit one answer; `NotHeld`
    /// for another history, `Invalid` past the end.
    pub fn page(&self, request: &SyncRequest) -> SyncAnswer {
        let SyncRequest::History { history_root, history_count, from_leaf, max_leaves } = *request else {
            return SyncAnswer::Refused(RefusedReason::Invalid);
        };
        if history_root != self.history.root || history_count != self.history.count {
            return SyncAnswer::Refused(RefusedReason::NotHeld);
        }
        if from_leaf >= history_count || max_leaves == 0 || max_leaves > HISTORY_PAGE_LEAVES_MAX {
            return SyncAnswer::Refused(RefusedReason::Invalid);
        }
        let first = from_leaf as usize;
        let start = if first == 0 { 0 } else { self.offsets[first] };
        let last_max = (first + max_leaves as usize).min(self.offsets.len() - 1);
        let mut last = first;
        while last < last_max && self.offsets[last + 1] - start <= HISTORY_ENTRIES_MAX {
            last += 1;
        }
        if last == first {
            return SyncAnswer::Refused(RefusedReason::Busy);
        }
        let entries = self.bytes[start..self.offsets[last]].to_vec();
        SyncAnswer::History { from_leaf, entries, more: (last as u64) < history_count }
    }
}

/// Puts a bundle together from `sync/history` pages (the joining node's
/// side). The result is in `eth::HistoryBundle`'s encoding; the data source
/// checks it against the agreed history before it counts.
#[derive(Clone, Debug)]
pub struct BundleAssembler {
    history: protocol::messages::History,
    bytes: Vec<u8>,
    next: u64,
    done: bool,
}

impl BundleAssembler {
    /// An empty bundle of `history`.
    pub fn new(history: protocol::messages::History) -> Self {
        BundleAssembler { history, bytes: Vec::new(), next: 0, done: false }
    }

    /// The next leaf to ask for.
    pub fn next_leaf(&self) -> u64 {
        self.next
    }

    /// Whether every leaf is in.
    pub fn is_complete(&self) -> bool {
        self.done
    }

    /// Adds a page. Nothing of a page that fails is kept.
    ///
    /// # Errors
    ///
    /// A page from another leaf, a first page without the bundle's header
    /// or with another count, a leaf cut short, more leaves than the
    /// history holds, a last page short of the count, a page with no
    /// leaf that says more follow, or a page outside the resource limits.
    pub fn push(&mut self, from_leaf: u64, entries: &[u8], more: bool) -> Result<(), PortError> {
        self.push_requested(from_leaf, entries, more, HISTORY_PAGE_LEAVES_MAX)
    }

    /// Validate the actual request limit as well as the protocol maximum.
    pub(crate) fn push_requested(
        &mut self,
        from_leaf: u64,
        entries: &[u8],
        more: bool,
        max_leaves: u32,
    ) -> Result<(), PortError> {
        let bad = |w: String| PortError::Invalid(format!("history page: {w}"));
        if self.done {
            return Err(bad("the bundle is complete".into()));
        }
        if from_leaf != self.next {
            return Err(bad(format!("from leaf {from_leaf}, expected {}", self.next)));
        }
        if entries.len() > HISTORY_ENTRIES_MAX {
            return Err(bad("too many entry bytes".into()));
        }
        let mut at = 0usize;
        if from_leaf == 0 {
            node_api::sync::check_history_count(self.history.count)?;
            if entries.len() < BUNDLE_HEADER_LEN || &entries[..8] != BUNDLE_MAGIC {
                return Err(bad("the first page lacks the bundle's header".into()));
            }
            let count =
                u64::from_be_bytes(entries[BUNDLE_HEADER_LEN - 8..BUNDLE_HEADER_LEN].try_into().expect("8 bytes"));
            if count != self.history.count {
                return Err(bad(format!("the bundle holds {count} leaves, the history {}", self.history.count)));
            }
            at = BUNDLE_HEADER_LEN;
        }
        let mut leaves = 0u64;
        let limit = u64::from(max_leaves.min(HISTORY_PAGE_LEAVES_MAX));
        while at < entries.len() {
            if leaves == limit {
                return Err(bad("more leaves than requested".into()));
            }
            if at + 4 > entries.len() {
                return Err(bad("a leaf cut short".into()));
            }
            let len = u32::from_be_bytes(entries[at..at + 4].try_into().expect("4 bytes")) as usize;
            if !leaf_fits_page(len, from_leaf == 0 && leaves == 0) {
                return Err(bad("invalid leaf length".into()));
            }
            at = at
                .checked_add(4 + len)
                .filter(|&x| x <= entries.len())
                .ok_or_else(|| bad("a leaf cut short".into()))?;
            leaves += 1;
        }
        let next = self.next + leaves;
        if next > self.history.count {
            return Err(bad("more leaves than the history holds".into()));
        }
        if !more && next != self.history.count {
            return Err(bad(format!("the last page ends at leaf {next} of {}", self.history.count)));
        }
        if more && (leaves == 0 || next == self.history.count) {
            return Err(bad("more is set, but the page adds no leaf or the last".into()));
        }
        node_api::sync::append_history_page(&mut self.bytes, entries, BUNDLE_HASH_LEN)?;
        self.next = next;
        self.done = !more;
        Ok(())
    }

    /// The bundle's bytes, with its trailing keccak256.
    ///
    /// # Errors
    ///
    /// Leaves still missing or no room for the hash.
    pub fn finish(mut self) -> Result<Vec<u8>, PortError> {
        if !self.done {
            return Err(PortError::Unavailable(format!(
                "history bundle incomplete: {} of {} leaves",
                self.next, self.history.count
            )));
        }
        let h = keys::keccak256(&self.bytes);
        // A cloned assembler may have lost the spare capacity for the hash.
        self.bytes
            .try_reserve_exact(BUNDLE_HASH_LEN)
            .map_err(|_| PortError::Unavailable("could not allocate the history hash".into()))?;
        self.bytes.extend_from_slice(&h);
        Ok(self.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::messages::History;

    fn requests() -> Vec<SyncRequest> {
        vec![
            SyncRequest::Votes { cycle_day: 20_745, after: None },
            SyncRequest::Votes { cycle_day: 20_745, after: Some([7; 32]) },
            SyncRequest::Grants(GrantQuery::ByHash(vec![[1; 32], [2; 32]])),
            SyncRequest::Grants(GrantQuery::ByAccount { account: keys::Address([0x11; 20]), min_auth_version: 3 }),
            SyncRequest::Objects(ObjectQuery::Certificates(20_745)),
            SyncRequest::Objects(ObjectQuery::Roster([9; 32])),
            SyncRequest::Objects(ObjectQuery::CycleReports(20_745)),
            SyncRequest::Objects(ObjectQuery::CompareReports(20_745)),
            SyncRequest::Objects(ObjectQuery::Evidence(20_000)),
            SyncRequest::Proofs { from: 20_700, to: 20_745 },
            SyncRequest::History { history_root: [5; 32], history_count: 100, from_leaf: 0, max_leaves: 8192 },
            SyncRequest::Objects(ObjectQuery::PeerKeys),
        ]
    }

    #[test]
    fn every_request_round_trips_and_names_its_protocol() {
        for r in requests() {
            let b = encode_request(&r).unwrap();
            assert_eq!(decode_request(&b).unwrap(), r, "{r:?}");
            // Trailing bytes, a cut and another version are refused.
            let mut t = b.clone();
            t.push(0);
            assert!(decode_request(&t).is_err());
            assert!(decode_request(&b[..b.len() - 1]).is_err());
            let mut v = b.clone();
            v[3] = 2;
            assert!(decode_request(&v).is_err());
            let p = protocol_of(&r);
            assert!(p2p::SyncProtocol::ALL.contains(&p));
        }
        assert_eq!(protocol_of(&requests()[10]), p2p::SyncProtocol::History);
        let first = encode_request(&requests()[0]).unwrap();
        assert_eq!(&first[..4], &[0x53, 0x10, 0, 1]);
    }

    /// rc.8 catch-up: the grant book after a cursor, from the first or
    /// after a hash, round trips; a cursor of two hashes or with an account
    /// is refused.
    #[test]
    fn a_grant_book_request_round_trips() {
        for r in [SyncRequest::Grants(GrantQuery::After(None)), SyncRequest::Grants(GrantQuery::After(Some([7; 32])))] {
            let b = encode_request(&r).unwrap();
            assert_eq!(decode_request(&b).unwrap(), r);
            assert_eq!(protocol_of(&r), p2p::SyncProtocol::Grants);
        }
        let two = encode_request(&SyncRequest::Grants(GrantQuery::ByHash(vec![[1; 32], [2; 32]]))).unwrap();
        let mut b = two.clone();
        assert_eq!(b[4], BY_HASHES, "the query's kind follows the 4-byte header");
        b[4] = BY_AFTER;
        assert!(decode_request(&b).is_err(), "two hashes are no cursor");
        let account = encode_request(&SyncRequest::Grants(GrantQuery::ByAccount {
            account: keys::Address([0x11; 20]),
            min_auth_version: 0,
        }))
        .unwrap();
        let mut b = account.clone();
        assert_eq!(b[4], BY_ACCOUNT);
        b[4] = BY_AFTER;
        assert!(decode_request(&b).is_err(), "a cursor names no account");
    }

    #[test]
    fn requests_out_of_bounds_or_with_stray_fields_are_refused() {
        assert!(encode_request(&SyncRequest::Grants(GrantQuery::ByHash(vec![]))).is_err());
        assert!(encode_request(&SyncRequest::Proofs { from: 10, to: 74 }).is_err());
        assert!(encode_request(&SyncRequest::Votes { cycle_day: 1, after: Some([0; 32]) }).is_err());
        // A cursor flag without a cursor, and a cursor without the flag.
        let mut b = encode_request(&SyncRequest::Votes { cycle_day: 1, after: Some([7; 32]) }).unwrap();
        b[8] = 0;
        assert!(decode_request(&b).is_err());
        let mut b = encode_request(&SyncRequest::Votes { cycle_day: 1, after: None }).unwrap();
        b[9] = 1;
        assert!(decode_request(&b).is_err());
        // A grants request by hash with an account.
        let mut b = encode_request(&SyncRequest::Grants(GrantQuery::ByHash(vec![[1; 32]]))).unwrap();
        let n = b.len();
        b[n - 9] = 1;
        assert!(decode_request(&b).is_err());
        // A roster request with a cycle, a certificates request with a root.
        let mut b = encode_request(&SyncRequest::Objects(ObjectQuery::Roster([9; 32]))).unwrap();
        b[8] = 1;
        assert!(decode_request(&b).is_err());
        let mut b = encode_request(&SyncRequest::Objects(ObjectQuery::Certificates(5))).unwrap();
        b[20] = 1;
        assert!(decode_request(&b).is_err());
        let mut b = encode_request(&SyncRequest::Objects(ObjectQuery::Certificates(5))).unwrap();
        b[4] = 9;
        assert!(decode_request(&b).is_err());
        // D156: a peer-keys request is day 0 and a zero root; a day or a
        // root is refused.
        let pk = encode_request(&SyncRequest::Objects(ObjectQuery::PeerKeys)).unwrap();
        let mut want = vec![6u8, 0, 0, 0, 0];
        want.extend([0u8; 32]);
        assert_eq!(&pk[4..], &want[..]);
        let mut b = pk.clone();
        b[8] = 1;
        assert!(decode_request(&b).is_err(), "a day");
        let mut b = pk.clone();
        b[20] = 1;
        assert!(decode_request(&b).is_err(), "a root");
        let mut b = pk;
        b[4] = 7;
        assert!(decode_request(&b).is_err(), "no seventh kind");
        // A history request past its count.
        let h = SyncRequest::History { history_root: [5; 32], history_count: 10, from_leaf: 10, max_leaves: 1 };
        assert!(encode_request(&h).is_err());
        // A hostile count is refused before anything is allocated.
        let mut w = Writer::new();
        header(&mut w, schema::GRANTS_REQUEST);
        w.u8(BY_HASHES);
        w.u32(u32::MAX);
        assert!(decode_request(&w.into_bytes()).is_err());
        assert!(decode_request(&[0x53, 0x1f, 0, 1, 1]).is_err(), "a Refused is no request");
        assert!(decode_request(&vec![0; REQUEST_MAX_BYTES + 1]).is_err());
    }

    fn vote_bytes(key: u8) -> Vec<u8> {
        use protocol::ce::TopLevel;
        let sk = keys::bls::SecretKey::from_ikm(&[key; 32]).unwrap();
        let sig = sk.sign_report(&[0; 32], 1, keys::digests::ReportKind::Cycle, &[0; 32]);
        protocol::messages::Vote {
            cycle_day: 20_745,
            cycle_root: [3; 32],
            source_class: keys::digests::SourceClass::Verified,
            key_id: [key; 32],
            grant_hash: [4; 32],
            signature: sig,
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn every_answer_round_trips_against_its_request() {
        let rs = requests();
        let pairs = vec![
            (
                &rs[0],
                SyncAnswer::Votes {
                    cycle_day: 20_745,
                    votes: vec![vote_bytes(1)],
                    more: true,
                    next_after: Some([1; 32]),
                },
            ),
            (&rs[1], SyncAnswer::Votes { cycle_day: 20_745, votes: vec![], more: false, next_after: None }),
            (&rs[2], SyncAnswer::Grants(vec![vec![1, 2, 3]])),
            (&rs[3], SyncAnswer::Grants(vec![vec![1; 2560]; 3])),
            (&rs[4], SyncAnswer::Objects(vec![vec![4; 100], vec![5; 7]])),
            (&rs[5], SyncAnswer::Objects(vec![vec![6; 2 * 1024 * 1024]])),
            (&rs[9], SyncAnswer::Proofs(vec![])),
            (&rs[10], SyncAnswer::History { from_leaf: 0, entries: vec![8; 1000], more: true }),
            (&rs[6], SyncAnswer::Refused(RefusedReason::NotHeld)),
            (&rs[11], SyncAnswer::Objects(vec![vec![1; 129], vec![2; 129]])),
            (&rs[11], SyncAnswer::Objects(vec![])),
            (&rs[11], SyncAnswer::Refused(RefusedReason::Invalid)),
        ];
        for (req, a) in pairs {
            let b = encode_answer_to(req, &a).unwrap();
            assert_eq!(decode_answer(req, &b).unwrap(), a, "{a:?}");
            assert!(answers(req, &a));
            let mut t = b.clone();
            t.push(0);
            assert!(decode_answer(req, &t).is_err());
        }
    }

    #[test]
    fn answers_that_do_not_fit_their_request_are_refused() {
        let rs = requests();
        // A votes page of another cycle.
        let other = SyncAnswer::Votes { cycle_day: 1, votes: vec![], more: false, next_after: None };
        assert!(decode_answer(&rs[0], &encode_answer(&other).unwrap()).is_err());
        // A grants answer to an objects request.
        let g = encode_answer(&SyncAnswer::Grants(vec![])).unwrap();
        assert!(decode_answer(&rs[4], &g).is_err());
        assert!(!answers(&rs[4], &SyncAnswer::Grants(vec![])));
        // More grants than hashes asked for.
        let g = encode_answer(&SyncAnswer::Grants(vec![vec![1], vec![2], vec![3]])).unwrap();
        assert!(decode_answer(&rs[2], &g).is_err());
        // A history page of another root, or from another leaf.
        let page = SyncAnswer::History { from_leaf: 0, entries: vec![1], more: true };
        let other_root =
            SyncRequest::History { history_root: [6; 32], history_count: 100, from_leaf: 0, max_leaves: 1 };
        let b = encode_answer_to(&other_root, &page).unwrap();
        assert!(decode_answer(&rs[10], &b).is_err());
        let later = SyncRequest::History { history_root: [5; 32], history_count: 100, from_leaf: 3, max_leaves: 1 };
        assert!(decode_answer(&later, &encode_answer_to(&rs[10], &page).unwrap()).is_err());
        // A votes page whose cursor contradicts `more`.
        let v = SyncAnswer::Votes { cycle_day: 1, votes: vec![], more: true, next_after: None };
        assert!(encode_answer(&v).is_err());
        let v = SyncAnswer::Votes { cycle_day: 1, votes: vec![], more: false, next_after: Some([1; 32]) };
        assert!(encode_answer(&v).is_err());
        // Refused with an unknown reason.
        assert!(decode_answer(&rs[0], &[0x53, 0x1f, 0, 1, 9]).is_err());
        assert_eq!(decode_answer(&rs[0], &[0x53, 0x1f, 0, 1, 1]).unwrap(), SyncAnswer::Refused(RefusedReason::Busy));
        // An object over the roster's maximum.
        assert!(encode_answer(&SyncAnswer::Objects(vec![vec![0; 2 * 1024 * 1024 + 1]])).is_err());
        // Over the answer limit in total.
        assert!(encode_answer(&SyncAnswer::Objects(vec![vec![0; 2 * 1024 * 1024]; 2])).is_err());
    }

    #[test]
    fn fitting_stops_votes_early_with_a_cursor_and_trims_lists() {
        let votes: Vec<Vec<u8>> = (1..=4u8).map(vote_bytes).collect();
        let req = SyncRequest::Votes { cycle_day: 20_745, after: None };
        let a = SyncAnswer::Votes { cycle_day: 20_745, votes: votes.clone(), more: false, next_after: None };
        assert_eq!(fit_answer(&req, a.clone()), a, "a page that fits is unchanged");
        let mut many = votes.clone();
        many.extend((0..VOTES_PAGE_MAX).map(|_| votes[0].clone()));
        let fitted =
            fit_answer(&req, SyncAnswer::Votes { cycle_day: 20_745, votes: many, more: false, next_after: None });
        let SyncAnswer::Votes { votes: kept, more, next_after, .. } = &fitted else { panic!() };
        assert_eq!(kept.len(), VOTES_PAGE_MAX);
        assert!(*more);
        assert_eq!(*next_after, Some([1; 32]));
        assert!(encode_answer(&fitted).is_ok());
        let objects = SyncAnswer::Objects(vec![vec![0; 2 * 1024 * 1024]; 3]);
        let SyncAnswer::Objects(o) = fit_answer(&SyncRequest::Objects(ObjectQuery::Certificates(1)), objects) else {
            panic!()
        };
        assert_eq!(o.len(), 1);
        let by_hash = SyncRequest::Grants(GrantQuery::ByHash(vec![[1; 32]]));
        assert_eq!(fit_answer(&by_hash, SyncAnswer::Grants(vec![vec![1], vec![2]])), SyncAnswer::Grants(vec![vec![1]]));
        let h = SyncAnswer::History { from_leaf: 0, entries: vec![0; HISTORY_ENTRIES_MAX + 1], more: false };
        assert_eq!(fit_answer(&requests()[10], h), SyncAnswer::Refused(RefusedReason::Busy));
    }

    /// A bundle-shaped byte string: the header, `leaves` leaves of
    /// `leaf_len` bytes each, and the hash.
    pub(crate) fn bundle(leaves: u64, leaf_len: usize) -> Vec<u8> {
        let mut b = BUNDLE_MAGIC.to_vec();
        b.extend_from_slice(&[0; 8 + 32 + 8 + 32 + 8]);
        b.extend_from_slice(&leaves.to_be_bytes());
        for i in 0..leaves {
            b.extend_from_slice(&(leaf_len as u32).to_be_bytes());
            b.extend(std::iter::repeat_n((i % 251) as u8, leaf_len));
        }
        let h = keys::keccak256(&b);
        b.extend_from_slice(&h);
        b
    }

    #[test]
    fn a_bundle_cut_into_pages_comes_back_byte_identical() {
        let history = History { root: [5; 32], count: 1000 };
        let bytes = bundle(1000, 37);
        let pages = BundlePages::new(std::sync::Arc::new(bytes.clone()), history).unwrap();
        let mut asm = BundleAssembler::new(history);
        let mut n = 0;
        while !asm.is_complete() {
            let req = SyncRequest::History {
                history_root: history.root,
                history_count: history.count,
                from_leaf: asm.next_leaf(),
                max_leaves: 300,
            };
            let SyncAnswer::History { from_leaf, entries, more } = pages.page(&req) else { panic!() };
            // Through the wire too.
            let b = encode_answer_to(&req, &SyncAnswer::History { from_leaf, entries, more }).unwrap();
            let SyncAnswer::History { from_leaf, entries, more } = decode_answer(&req, &b).unwrap() else { panic!() };
            asm.push(from_leaf, &entries, more).unwrap();
            n += 1;
        }
        assert_eq!(n, 4);
        assert_eq!(asm.finish().unwrap(), bytes);
    }

    #[test]
    fn pages_refuse_other_histories_and_stop_at_the_answer_limit() {
        let history = History { root: [5; 32], count: 3 };
        let pages = BundlePages::new(std::sync::Arc::new(bundle(3, 1_500_000)), history).unwrap();
        let req =
            |root, from_leaf| SyncRequest::History { history_root: root, history_count: 3, from_leaf, max_leaves: 3 };
        assert_eq!(pages.page(&req([6; 32], 0)), SyncAnswer::Refused(RefusedReason::NotHeld));
        // Two leaves of 1.5 MB fit 4 MiB, three do not.
        let SyncAnswer::History { entries, more, .. } = pages.page(&req([5; 32], 0)) else { panic!() };
        assert!(more);
        assert_eq!(entries.len(), BUNDLE_HEADER_LEN + 2 * (4 + 1_500_000));
        let SyncAnswer::History { more, .. } = pages.page(&req([5; 32], 2)) else { panic!() };
        assert!(!more);
        // A bundle whose count is not the history's, or that is cut.
        assert!(BundlePages::new(std::sync::Arc::new(bundle(3, 10)), History { root: [5; 32], count: 4 }).is_err());
        let mut cut = bundle(3, 10);
        cut.truncate(cut.len() - 40);
        assert!(BundlePages::new(std::sync::Arc::new(cut), history).is_err());
        assert!(BundlePages::new(std::sync::Arc::new(vec![0; 200]), history).is_err());
    }

    #[test]
    fn whole_leaf_limits_include_the_length_and_first_page_header() {
        for (first, header) in [(true, BUNDLE_HEADER_LEN), (false, 0)] {
            let limit = HISTORY_ENTRIES_MAX - header - 4;
            assert!(leaf_fits_page(limit, first));
            assert!(!leaf_fits_page(limit + 1, first));
            assert!(!leaf_fits_page(0, first));
        }
    }

    #[test]
    fn the_assembler_enforces_the_requested_page_size_before_committing_a_page() {
        let history = History { root: [5; 32], count: 3 };
        let bytes = bundle(3, 10);
        let first_end = BUNDLE_HEADER_LEN + 14;
        let rest = &bytes[first_end..bytes.len() - BUNDLE_HASH_LEN];
        let mut asm = BundleAssembler::new(history);
        asm.push_requested(0, &bytes[..first_end], true, 1).unwrap();
        assert!(asm.push_requested(1, rest, false, 1).is_err());
        assert!(asm.push_requested(1, &[0; 4], true, 1).is_err());
        assert_eq!(asm.next_leaf(), 1);
        assert!(!asm.is_complete());
        assert_eq!(asm.bytes.as_slice(), &bytes[..first_end]);
        asm.push_requested(1, rest, false, 2).unwrap();
        assert_eq!(asm.clone().finish().unwrap(), bytes);
        assert_eq!(asm.finish().unwrap(), bytes);
    }

    #[test]
    fn the_assembler_limits_whole_leaves_even_when_the_page_fits_in_bytes() {
        let count = u64::from(HISTORY_PAGE_LEAVES_MAX) + 1;
        let history = History { root: [5; 32], count };
        let bytes = bundle(count, 3);
        let entries = &bytes[..bytes.len() - BUNDLE_HASH_LEN];
        let mut asm = BundleAssembler::new(history);
        assert!(asm.push(0, entries, false).is_err());
        assert_eq!(asm.next_leaf(), 0);
        assert!(asm.bytes.is_empty());
        let split = entries.len() - 7;
        asm.push(0, &entries[..split], true).unwrap();
        asm.push(count - 1, &entries[split..], false).unwrap();
        assert_eq!(asm.finish().unwrap(), bytes);
    }

    #[test]
    fn the_assembler_refuses_pages_that_do_not_continue_the_bundle() {
        let history = History { root: [5; 32], count: 4 };
        let pages = BundlePages::new(std::sync::Arc::new(bundle(4, 10)), history).unwrap();
        let page = |from_leaf, max_leaves| {
            let r = SyncRequest::History { history_root: [5; 32], history_count: 4, from_leaf, max_leaves };
            match pages.page(&r) {
                SyncAnswer::History { entries, more, .. } => (entries, more),
                other => panic!("{other:?}"),
            }
        };
        let (p0, m0) = page(0, 2);
        let (p2, m2) = page(2, 2);
        let mut a = BundleAssembler::new(history);
        assert!(a.push(2, &p2, m2).is_err(), "out of order");
        assert!(a.push(0, &p2, m0).is_err(), "no header");
        let other = BundleAssembler::new(History { root: [5; 32], count: 5 }).push(0, &p0, m0);
        assert!(other.is_err(), "another count");
        a.push(0, &p0, m0).unwrap();
        assert!(a.push(2, &p2[..p2.len() - 1], m2).is_err(), "a cut leaf");
        assert!(a.push(2, &p2, true).is_err(), "more after the last leaf");
        assert!(a.push(2, &[], true).is_err(), "more without a leaf");
        assert!(a.push(2, &p2[..14], false).is_err(), "the end before the count");
        assert!(a.clone().finish().is_err(), "incomplete");
        a.push(2, &p2, m2).unwrap();
        assert!(a.push(4, &[], false).is_err(), "complete");
        assert!(a.finish().is_ok());
    }
}
