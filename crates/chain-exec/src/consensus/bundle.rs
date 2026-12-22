//! 6.5's evidence bundle, node side (CHAIN-SPEC 6.5 and 8.5 in
//! draft A): its check against the node's head, the verdict that keeps,
//! bars or drops it, a proposer's recheck, the staging items it gives and
//! the canonical bundle a node builds from two aggregates. The reference's
//! `check_bundle`, `bundle_verdict`, `bundle_recheck`, `bundle_items` and
//! `build_bundle`. A bundle is checked against the post-state of the
//! node's head at the current slot, as FAULTS checks a kind-1 item, with
//! FAULTS' own signer check (`faults::evidence_signers`), one-native rule
//! and signature check.
//!
//! **The check**, the cheapest first:
//! 1. its size, at most 64 chunks, its version, its form, then at most
//!    the largest valid bundle under the rules at either vote's slot; both
//!    votes inline (0x2C23, field 2 or 3); a's voteDigest below b's
//!    (0x2C23, field 3);
//! 2. each key of `foreign`, in order (field 4 and its place): one a
//!    description names (0x2C23), there once (0x2C24), above the one
//!    before it (0x2C23). A key live on chain already is no failure;
//! 3. each vote's slot in the window (0x2C04); each description's signers,
//!    a foreign key read from `foreign` or a live ForeignKey, and none on
//!    the vote day's roster list (F3); one vote
//!    native (0x2C08, field 0, the pair as a whole); `keyId` a roster
//!    signer of both (0x2C01, field 1) and the lowest key both votes carry,
//!    by one day's held list when the intersection reads only the bundle's
//!    bytes (0x2C23, field 1), else by the lists the node holds (0x2C01,
//!    field 1, place 1); an announcement's key count and weight, the
//!    bundle's (0x2C23, field 5 and 6), when the intersection reads only
//!    the bundle's bytes; the two votes conflicting (0x2C02);
//! 4. each key of `foreign` a BLS public key (0x2C12, field 4 and its
//!    place), decoded `PIECE_KEYS` at a time, then both signatures
//!    (0x2C0A, field 2 or 3);
//! 5. last, each key's proof, as kind 3's (0x2C12, field 4 and its place).
//!
//! **Two kinds of failure** (6.5, U5). The first reads only the bundle's
//! bytes and the rule values, so it fails the same on every node, and the
//! node bars every peer that announced or sent it (`Verdict::Bar`). The
//! second reads the node's chain and can pass on another head: the node
//! drops the bundle with no bar and no score charged (`Verdict::Drop`). A
//! failure's kind follows from its code and its detail's field alone, as
//! 6.5's table gives it (`BUNDLE_KINDS`, `kind_of`), so no code and field
//! is of both kinds. A refusal whose pair the table lacks is this crate's
//! fault, an `ExecError`, never a verdict.
//!
//! **The yield hook** (section 6.5). A running check yields at least
//! every 50 ms so the node can perform other duties. It yields between
//! proofs and between pieces of work on each signature's keys. Only the
//! pairing runs without a break.
//! A piece that decodes its keys too, as
//! `Bls::key_sum` does, takes at most 256 keys, 8,113,664 RU and 40.6 ms
//! at 5 ns per RU (`PIECE_KEYS`). `bundle_verdict` calls the hook before
//! each piece of check 4's decoding of `foreign` (`Bls::decodes_pubkey`,
//! `PIECE_KEYS` keys at a time, 24,500 RU a key), before each piece of a
//! signature's keys, decoded and summed with their counts (`Bls::key_sum`,
//! `PIECE_KEYS` at a time), before the signature's one pairing against the
//! sum (`Bls::verify_sum`, about 496,000 RU and 2.5 ms at 5 ns per RU),
//! and before each key's proof. So a check of `n` signers a vote and `f`
//! foreign keys calls it `ceil(f / PIECE_KEYS) + 2 x (ceil(n /
//! PIECE_KEYS) + 1) + f` times, and decodes at most `PIECE_KEYS` keys
//! between two calls. The cheap checks before the first piece read state
//! and decode no key: one stretch of at most 1,744 reads (6.5's L2). 6.5's
//! allowed equivalent, a core no duty uses, needs no hook; the node then
//! passes one that does nothing.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateView;
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{self as cc, Description, Evidence, EvidenceBundle, EvidenceVote, ForeignKeyReg};
use chain_tx::hash::{B32, ZERO32};
use chain_tx::rules::Rules;

use super::faults::{self, Signers};
use super::staged;
use super::{Counted, Cx8};
use crate::error::ExecError;
use crate::typed::{self, Roster};

/// The most keys a piece of a signature's key work decodes and sums
/// between two calls of the hook (6.5, above): 256 x (24,500 + 218 +
/// 6,976) = 8,113,664 RU, 40.6 ms at 5 ns per RU.
pub const PIECE_KEYS: usize = 256;

/// A bundle failure's kind (6.5): the first bars the peers that sent it,
/// the second drops it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Bar,
    Drop,
}

/// Section 6.5 assigns one failure kind to each pair of code and field.
/// The reference calls this table `BUNDLE_CLASS`.
pub const BUNDLE_KINDS: [((u16, u32), Kind); 27] = {
    use Kind::{Bar, Drop};
    [
        ((codes::MALFORMED, 0), Bar),
        ((codes::TRAILING_BYTES, 0), Bar),
        ((codes::FIELD_BOUND, 0), Bar),
        ((codes::BAD_TEXT, 0), Bar),
        ((codes::UNSORTED_SET, 0), Bar),
        // The size or the form; keyId, read through a list; a vote not
        // inline, and for field 3 a's voteDigest not below b's; a key no
        // description names, or `foreign` out of order; the announced key
        // count and weight, read through the same list.
        ((codes::STAGED_FORM, 0), Bar),
        ((codes::STAGED_FORM, 1), Drop),
        ((codes::STAGED_FORM, 2), Bar),
        ((codes::STAGED_FORM, 3), Bar),
        ((codes::STAGED_FORM, 4), Bar),
        ((codes::STAGED_FORM, 5), Drop),
        ((codes::STAGED_FORM, 6), Drop),
        ((codes::STAGED_HELD, 4), Bar),
        // Neither vote native.
        ((codes::VOTE_COUNTS, 0), Bar),
        ((codes::NOT_CONFLICTING, 0), Bar),
        ((codes::AUTH_POP, 4), Bar),
        // The key not on both lists; place 1, keyId by the lists held.
        ((codes::NOT_IN_ROSTER, 1), Drop),
        ((codes::EVIDENCE_TOO_OLD, 2), Drop),
        ((codes::EVIDENCE_TOO_OLD, 3), Drop),
        ((codes::VOTE_CHECKPOINTS, 2), Drop),
        ((codes::VOTE_CHECKPOINTS, 3), Drop),
        ((codes::VOTE_ROSTER, 2), Drop),
        ((codes::VOTE_ROSTER, 3), Drop),
        ((codes::VOTE_COUNTS, 2), Drop),
        ((codes::VOTE_COUNTS, 3), Drop),
        ((codes::VOTE_SIGNATURE, 2), Drop),
        ((codes::VOTE_SIGNATURE, 3), Drop),
    ]
};

/// A bundle refusal's kind, read from `BUNDLE_KINDS` by its code and its
/// detail's field, the high 16 bits; `None` for a pair the table lacks.
pub fn kind_of(r: &Reject) -> Option<Kind> {
    let pair = (r.code, r.detail >> 16);
    BUNDLE_KINDS.iter().find(|(p, _)| *p == pair).map(|(_, k)| *k)
}

/// A CE decoding failure as 6.5's table holds it: its code, field 0. The
/// codec's own detail names the field and item (P40 2.6), which a network
/// refusal needs no place for.
fn decoding(r: Reject) -> Reject {
    Reject::new(r.code)
}

/// 8.5's check 5 for a bundle's vote, its field `f`, in 6.5's pieces: the
/// signature decodes; its described keys, the roster ones read from this
/// chain's roster list of the vote's day by index and the foreign ones,
/// are summed with their counts `PIECE_KEYS` at a time, the hook before
/// each piece; then the hook, and the one pairing against the sum
/// (0x2C0A). The same check as FAULTS' `evidence_signature`, which sums
/// at once.
fn signature_in_pieces(
    cx: &Cx8<'_>,
    network_id: &B32,
    f: u32,
    vote: &chain_tx::consensus::ChainVote,
    signers: &Signers,
    signature: &[u8; 96],
    hook: &mut dyn FnMut(),
) -> Result<Result<(), Reject>, ExecError> {
    let fail = Reject::field(codes::VOTE_SIGNATURE, f, 0);
    if !cx.bls.decodes_signature(signature) {
        return Ok(Err(fail));
    }
    let day = faults::day_of(cx, vote.slot)?;
    let mut keys = Vec::with_capacity(signers.roster.len() + signers.foreign.len());
    for (r, c) in &signers.roster {
        keys.push((cx.rosters.entry(day, *r)?.pubkey, *c));
    }
    keys.extend(signers.foreign.iter().copied());
    let mut sum = None;
    for piece in keys.chunks(PIECE_KEYS) {
        hook();
        let refs: Vec<(&[u8; 48], u16)> = piece.iter().map(|(k, c)| (k, *c)).collect();
        match cx.bls.key_sum(sum, &refs) {
            Some(s) => sum = Some(s),
            None => return Ok(Err(fail)),
        }
    }
    hook();
    match sum {
        Some(s) if cx.bls.verify_sum(&vote.digest(network_id), &s, signature) == Counted::Verifies => Ok(Ok(())),
        _ => Ok(Err(fail)),
    }
}

/// What the node does with a bundle it holds whole (6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// It passes: hold it, and stage its items.
    Keep(BundlePassed),
    /// A failure of the first kind: bar every peer that announced or sent
    /// its chunkRoot.
    Bar(Reject),
    /// A failure of the second kind: drop it, with no bar and no score
    /// charged.
    Drop(Reject),
}

/// What a bundle that passes gives the node (6.5's Q1, E2 and E3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundlePassed {
    /// The staging items it gives, in order (`bundle_items` above).
    pub items: Vec<Item>,
    /// Its vote pair, a's voteDigest and b's, a's below b's: its identity
    /// for holding, dedupe and eviction (E2).
    pub vote_digests: [B32; 2],
    /// The keys both votes carry, ascending by keyId, each with the weight
    /// class S counts: its active weight on the roster list of either
    /// vote's day, the larger; a foreign key has none (Q1).
    pub keys: Vec<(B32, u64)>,
    /// The day its union is kept under: its native vote's day, or the
    /// earlier of the two when both are native.
    pub native_day: u32,
    /// The earlier vote's slot and its day.
    pub earlier_slot: u64,
    pub earlier_day: u32,
    /// Whether the intersection read only the bundle's own bytes: both
    /// votes of one day, whose list the node holds under a rosterRoot one
    /// of them names. Then the announcement's figures were checked; else
    /// they are hints the node replaces with its own (Q1b).
    pub own: bool,
    /// The rosterRoot of each vote's day's Roster record at the check, by
    /// day: what `bundle_recheck` compares (E3).
    pub roster_roots: BTreeMap<u32, B32>,
}

/// A proposer's recheck of a held bundle (E3). A state read that fails is
/// neither: `bundle_recheck` returns it as an `ExecError`, and the node
/// keeps the bundle held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rechecked {
    /// The items left to take.
    Keep(Vec<Item>),
    /// Let it go.
    Drop(Reject),
}

/// A staging item a bundle gives, with what a proposer's pick reads of it
/// (6.5's pool, 8.5's staging): no staged record written twice in a block
/// (0x2C24), one staged kind-1 item a block (0x2C26) and one kind-1 item a
/// key (0x2C03).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// The item.
    pub evidence: Evidence,
    /// Its kind: 1 a vote pair, 3 keys, 4 a part.
    pub kind: u16,
    /// A kind-1 item that cites staged parts.
    pub staged: bool,
    /// The staged records a kind-3 or kind-4 item writes: its keyIds, or
    /// its part's partHash.
    pub writes: Vec<B32>,
    /// A kind-1 item's key and its two votes' days, a's first.
    pub key_id: Option<B32>,
    pub days: Option<[u32; 2]>,
    /// Its FAULTS item bytes.
    pub bytes: Vec<u8>,
}

impl Item {
    fn of(cx: &Cx8<'_>, evidence: Evidence) -> Result<Result<Item, Reject>, ExecError> {
        let bytes = match cc::encode_fault_item(&evidence) {
            Ok(b) => b,
            Err(r) => return Ok(Err(r)),
        };
        let (kind, staged, writes, key_id, days) = match &evidence {
            Evidence::Votes { key_id, a, b } => (
                cc::EVIDENCE_VOTES,
                a.is_staged() || b.is_staged(),
                Vec::new(),
                Some(*key_id),
                Some([faults::day_of(cx, a.vote.slot)?, faults::day_of(cx, b.vote.slot)?]),
            ),
            Evidence::Keys(keys) => (cc::EVIDENCE_KEYS, false, keys.iter().map(|k| k.key_id()).collect(), None, None),
            Evidence::Part(data) => (cc::EVIDENCE_PART, false, vec![cc::part_hash(data)], None, None),
            Evidence::Proposals { .. } => return Err(ExecError::Invariant("a bundle gives no proposal item")),
        };
        Ok(Ok(Item { evidence, kind, staged, writes, key_id, days, bytes }))
    }
}

/// A failure and its kind (6.5).
struct Failed {
    reject: Reject,
    kind: Kind,
}

/// The check's failure `r`, its kind from 6.5's table.
fn failed<T>(r: Reject) -> Result<Result<T, Failed>, ExecError> {
    match kind_of(&r) {
        Some(kind) => Ok(Err(Failed { reject: r, kind })),
        None => Err(ExecError::Invariant("a bundle refusal 6.5's table gives no kind")),
    }
}

fn votes(bd: &EvidenceBundle) -> [(u32, &EvidenceVote); 2] {
    [(2, &bd.a), (3, &bd.b)]
}

/// Check 2: `foreign`'s keys, each one a description names, there once and
/// above the one before it. Returns their public keys by keyId.
fn own_keys(bd: &EvidenceBundle) -> Result<BTreeMap<B32, [u8; 48]>, Reject> {
    let named: BTreeSet<B32> = [&bd.a, &bd.b].iter().flat_map(|it| it.desc.foreign.iter().map(|f| f.key_id)).collect();
    let mut keys = BTreeMap::new();
    let mut last: Option<B32> = None;
    for (j, k) in bd.foreign.iter().enumerate() {
        let place = j as u32 + 1;
        let kid = k.key_id();
        if !named.contains(&kid) {
            return Err(Reject::field(codes::STAGED_FORM, 4, place));
        }
        if keys.contains_key(&kid) {
            return Err(Reject::field(codes::STAGED_HELD, 4, place));
        }
        if last.is_some_and(|l| l >= kid) {
            return Err(Reject::field(codes::STAGED_FORM, 4, place));
        }
        keys.insert(kid, k.pubkey);
        last = Some(kid);
    }
    Ok(keys)
}

/// A foreign key's public key: the bundle's own registration, else a live
/// ForeignKey at the current slot. `reads` counts the records read.
fn bundle_foreign_key<'a, V: StateView + ?Sized>(
    view: &'a V,
    cx: &'a Cx8<'_>,
    keys: &'a BTreeMap<B32, [u8; 48]>,
    reads: &'a Cell<u64>,
) -> impl Fn(&B32) -> Result<Option<[u8; 48]>, ExecError> + 'a {
    move |kid: &B32| {
        if let Some(pk) = keys.get(kid) {
            return Ok(Some(*pk));
        }
        reads.set(reads.get() + 1);
        Ok(staged::foreign_key(view, kid, cx.slot)?.map(|r| r.pubkey.0))
    }
}

/// Both votes' signers, `a` (field 2) first.
fn signers_of<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    bd: &EvidenceBundle,
    foreign_key: &faults::ForeignKeys<'_>,
) -> Result<Result<[Signers; 2], Reject>, ExecError> {
    let mut found = Vec::with_capacity(2);
    for (f, it) in votes(bd) {
        match faults::evidence_signers(view, cx, f, &it.vote, &it.desc, foreign_key)? {
            Ok(s) => found.push(s),
            Err(r) => return Ok(Err(r)),
        }
    }
    Ok(Ok(found.try_into().map_err(|_| ExecError::Invariant("two votes"))?))
}

/// Whether `keyId` is a roster signer of both votes (0x2C01, field 1).
fn signs_both(cx: &Cx8<'_>, bd: &EvidenceBundle, signers: &[Signers; 2]) -> Result<bool, ExecError> {
    for ((_, it), s) in votes(bd).iter().zip(signers) {
        if !faults::roster_key_ids(cx, &it.vote, s)?.contains(&bd.key_id) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// P1: the keyIds both votes' signers carry, ascending, the roster keys
/// read from each vote's day's list and the foreign keys by keyId; and
/// whether that reads only the bundle's own bytes (`own`, above).
fn intersection<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    bd: &EvidenceBundle,
    signers: &[Signers; 2],
) -> Result<(Vec<B32>, bool), ExecError> {
    let mut sets: Vec<BTreeSet<B32>> = Vec::with_capacity(2);
    for ((_, it), s) in votes(bd).iter().zip(signers) {
        let mut set: BTreeSet<B32> = faults::roster_key_ids(cx, &it.vote, s)?.into_iter().collect();
        set.extend(s.foreign.iter().map(|(pk, _)| cc::validator_key_id(pk)));
        sets.push(set);
    }
    let both = sets[0].intersection(&sets[1]).copied().collect();
    let (da, db) = (faults::day_of(cx, bd.a.vote.slot)?, faults::day_of(cx, bd.b.vote.slot)?);
    let k = keys::roster(da);
    let own = da == db && records::exists(view, &k)? && {
        let root = typed::get::<Roster, _>(view, &k)?.roster_root;
        root == bd.a.vote.roster_root || root == bd.b.vote.roster_root
    };
    Ok((both, own))
}

/// Q1: each key's weight that class S counts, its active weight on the
/// roster list of either vote's day, the larger.
fn key_weights(cx: &Cx8<'_>, bd: &EvidenceBundle, keys: &[B32]) -> Result<Vec<(B32, u64)>, ExecError> {
    let mut days = vec![faults::day_of(cx, bd.a.vote.slot)?, faults::day_of(cx, bd.b.vote.slot)?];
    days.dedup();
    let mut out = Vec::with_capacity(keys.len());
    for k in keys {
        let mut w = 0;
        for d in &days {
            if let Some(e) = cx.rosters.find(*d, k)? {
                if e.active {
                    w = w.max(e.weight);
                }
            }
        }
        out.push((*k, w));
    }
    Ok(out)
}

/// The day a vote pair's union is kept under: its native vote's day, the
/// vote whose description names no foreign key; when both are native, the
/// earlier vote's day.
fn native_day(cx: &Cx8<'_>, bd: &EvidenceBundle) -> Result<u32, ExecError> {
    let mut native = Vec::with_capacity(2);
    let mut all = Vec::with_capacity(2);
    for (_, it) in votes(bd) {
        let d = faults::day_of(cx, it.vote.slot)?;
        all.push(d);
        if it.desc.foreign.is_empty() {
            native.push(d);
        }
    }
    let from = if native.is_empty() { all } else { native };
    from.into_iter().min().ok_or(ExecError::Invariant("two votes"))
}

/// The staging items a bundle gives, in order: kind-3 items of up to
/// `maxRegistrations` keys, in the bundle's order, for the keys not live
/// on chain; then, while the inline kind-1 item would pass FAULTS'
/// `maxBytes`, each description from the larger as parts of `partBytes`,
/// in order, less the parts already live; then the kind-1 item. So a
/// bundle rechecked as its items land gives the items left. An item past
/// its codec bounds fails as its encoding does.
fn bundle_items<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    rules: &Rules,
    bd: &EvidenceBundle,
) -> Result<Result<Vec<Item>, Reject>, ExecError> {
    let mut out = Vec::new();
    let mut regs: Vec<ForeignKeyReg> = Vec::new();
    for k in &bd.foreign {
        if staged::foreign_key(view, &k.key_id(), cx.slot)?.is_none() {
            regs.push(k.clone());
        }
    }
    // 3.2 keeps maxRegistrations and partBytes at 1 or more; `max(1)` only
    // keeps a chunk size of 0 from panicking.
    for c in regs.chunks(rules.max_registrations().max(1) as usize) {
        out.push(Evidence::Keys(c.to_vec()));
    }
    let (mut a, mut b) = (bd.a.clone(), bd.b.clone());
    let item = |a: &EvidenceVote, b: &EvidenceVote| Evidence::Votes {
        key_id: bd.key_id,
        a: Box::new(a.clone()),
        b: Box::new(b.clone()),
    };
    let pb = rules.part_bytes().max(1) as usize;
    // The larger description first; a first of two the same size.
    let b_first = b.desc.encoded_len() > a.desc.encoded_len();
    for take_b in [b_first, !b_first] {
        let len = match cc::encode_fault_item(&item(&a, &b)) {
            Ok(x) => x.len() as u64,
            Err(r) => return Ok(Err(r)),
        };
        if len <= rules.faults_bytes() {
            break;
        }
        let it = if take_b { &mut b } else { &mut a };
        let data = it.desc.encode();
        let chunks: Vec<&[u8]> = data.chunks(pb).collect();
        for x in &chunks {
            if staged::part(view, &cc::part_hash(x), cx.slot)?.is_none() {
                out.push(Evidence::Part(x.to_vec()));
            }
        }
        it.parts = chunks.iter().map(|x| cc::part_hash(x)).collect();
        it.desc = Description::default();
    }
    out.push(item(&a, &b));
    let mut items = Vec::with_capacity(out.len());
    for e in out {
        match Item::of(cx, e)? {
            Ok(i) => items.push(i),
            Err(r) => return Ok(Err(r)),
        }
    }
    Ok(Ok(items))
}

/// The check (above), in order (the reference's `check_bundle`).
fn check<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    raw: &[u8],
    announced: Option<(u64, u64)>,
    hook: &mut dyn FnMut(),
) -> Result<Result<BundlePassed, Failed>, ExecError> {
    let at = faults::at(cx)?;
    let nid = at.rules.network_id;
    // Check 1.
    let head = [cc::SCHEMA_EVIDENCE_BUNDLE.to_be_bytes(), 1u16.to_be_bytes()].concat();
    if raw.len() as u64 > cc::MAX_CHUNKS * cc::CHUNK_BYTES || raw.get(..4) != Some(&head[..]) {
        return failed(Reject::new(codes::STAGED_FORM));
    }
    let bd = match EvidenceBundle::decode(raw) {
        Ok(b) => b,
        Err(r) => return failed(decoding(r)),
    };
    let mut bound = 0;
    for (_, it) in votes(&bd) {
        bound = bound.max(cc::bundle_max_bytes(cx.sched.rules_at(it.vote.slot).ok_or_else(faults::gap)?));
    }
    if raw.len() as u64 > bound {
        return failed(Reject::new(codes::STAGED_FORM));
    }
    for (f, it) in votes(&bd) {
        if it.is_staged() {
            return failed(Reject::field(codes::STAGED_FORM, f, 0));
        }
    }
    let (da, db) = (bd.a.vote.digest(&nid), bd.b.vote.digest(&nid));
    if da >= db {
        return failed(Reject::field(codes::STAGED_FORM, 3, 0));
    }
    // Check 2.
    let keys = match own_keys(&bd) {
        Ok(k) => k,
        Err(r) => return failed(r),
    };
    // Check 3.
    for (f, it) in votes(&bd) {
        if !faults::in_window(cx, &at, it.vote.slot)? {
            return failed(Reject::field(codes::EVIDENCE_TOO_OLD, f, 0));
        }
    }
    let reads = Cell::new(0);
    let fk = bundle_foreign_key(view, cx, &keys, &reads);
    let signers = match signers_of(view, cx, &bd, &fk)? {
        Ok(s) => s,
        Err(r) => return failed(r),
    };
    if let Err(r) = faults::one_native(&signers) {
        return failed(r);
    }
    if !signs_both(cx, &bd, &signers)? {
        return failed(Reject::field(codes::NOT_IN_ROSTER, 1, 0));
    }
    let (both, own) = intersection(view, cx, &bd, &signers)?;
    if both.first() != Some(&bd.key_id) {
        // U5: by the bytes alone for one day's held list; else by the lists
        // this node holds, a drop under its own code and field.
        return failed(lowest_key(own));
    }
    let weights = key_weights(cx, &bd, &both)?;
    if let (Some((count, weight)), true) = (announced, own) {
        if count != both.len() as u64 {
            return failed(Reject::field(codes::STAGED_FORM, 5, 0));
        }
        if weight != weights.iter().map(|(_, w)| *w).sum::<u64>() {
            return failed(Reject::field(codes::STAGED_FORM, 6, 0));
        }
    }
    if !faults::conflicting(&bd.a.vote, &bd.b.vote) {
        return failed(Reject::new(codes::NOT_CONFLICTING));
    }
    // Check 4: the keys of `foreign` decode `PIECE_KEYS` at a time, the
    // hook before each piece, as the signatures' key work after them.
    // Each stays its own decode, a bar; a key key_sum could not decode
    // would be a drop.
    for (j, k) in bd.foreign.iter().enumerate() {
        if j % PIECE_KEYS == 0 {
            hook();
        }
        if !cx.bls.decodes_pubkey(&k.pubkey) {
            return failed(Reject::field(codes::AUTH_POP, 4, j as u32 + 1));
        }
    }
    for ((f, it), s) in votes(&bd).iter().zip(&signers) {
        if let Err(r) = signature_in_pieces(cx, &nid, *f, &it.vote, s, &it.signature, hook)? {
            return failed(r);
        }
    }
    // Check 5.
    for (j, k) in bd.foreign.iter().enumerate() {
        hook();
        let digest = cc::pop_digest(&nid, &k.key_id(), &k.wallet);
        if !cx.bls.verify_pop(&digest, &k.pubkey, &k.pop) {
            return failed(Reject::field(codes::AUTH_POP, 4, j as u32 + 1));
        }
    }
    let items = match bundle_items(view, cx, &at.rules, &bd)? {
        Ok(i) => i,
        Err(r) => return failed(decoding(r)),
    };
    let mut roster_roots = BTreeMap::new();
    for (_, it) in votes(&bd) {
        let d = faults::day_of(cx, it.vote.slot)?;
        let k = keys::roster(d);
        if records::exists(view, &k)? {
            roster_roots.insert(d, typed::get::<Roster, _>(view, &k)?.roster_root);
        }
    }
    let earlier_slot = bd.a.vote.slot.min(bd.b.vote.slot);
    Ok(Ok(BundlePassed {
        items,
        vote_digests: [da, db],
        keys: weights,
        native_day: native_day(cx, &bd)?,
        earlier_slot,
        earlier_day: faults::day_of(cx, earlier_slot)?,
        own,
        roster_roots,
    }))
}

/// 6.5: what the node does with a bundle `raw` it holds whole, checked
/// against its head's post-state `view` at the current slot `cx.slot`
/// (above): keep it, with what it gives; bar its senders, on a failure of
/// the first kind; or drop it, on one of the second. `announced` is the
/// announcement's key count and weight, when it came announced. The hook
/// yields to the node's duties between proofs (above). An `ExecError` is
/// the node's own state failing, a read refused, never the bundle's: the
/// node keeps the bundle held and checks it again, neither barring nor
/// dropping it.
pub fn bundle_verdict<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    raw: &[u8],
    announced: Option<(u64, u64)>,
    yield_hook: &mut dyn FnMut(),
) -> Result<Verdict, ExecError> {
    Ok(match check(view, cx, raw, announced, yield_hook)? {
        Ok(p) => Verdict::Keep(p),
        Err(Failed { reject, kind: Kind::Bar }) => Verdict::Bar(reject),
        Err(Failed { reject, kind: Kind::Drop }) => Verdict::Drop(reject),
    })
}

/// E3: a proposer's recheck of a held bundle before it takes items from
/// it, outside the queues, with state reads and no BLS: each vote's slot
/// in the window (0x2C04); its day's Roster record under the rosterRoot the
/// node checked the bundle on, `roster_roots` by day (0x2C07, field 2 or 3:
/// its signatures were checked against that list); the signers; `keyId` on
/// both votes' lists (0x2C01, field 1) and the lowest key both carry by
/// the lists the node holds (0x2C01, field 1, place 1); then the items
/// left. Each refusal is of 6.5's second kind.
/// Returns the verdict and the records it read: each vote's Roster record,
/// each foreign key the bundle does not carry, then each of `foreign`'s
/// ForeignKey records and each part's record the items read. A state read
/// that fails is an `ExecError`, never a drop: the node keeps the bundle.
pub fn bundle_recheck<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    raw: &[u8],
    roster_roots: &BTreeMap<u32, B32>,
) -> Result<(Rechecked, u64), ExecError> {
    let at = faults::at(cx)?;
    let bd = match EvidenceBundle::decode(raw) {
        Ok(b) => b,
        Err(r) => return Ok((Rechecked::Drop(r), 0)),
    };
    let keys: BTreeMap<B32, [u8; 48]> = bd.foreign.iter().map(|k| (k.key_id(), k.pubkey)).collect();
    let reads = Cell::new(0);
    let fk = bundle_foreign_key(view, cx, &keys, &reads);
    let checked = (|| -> Result<Result<(), Reject>, ExecError> {
        for (f, it) in votes(&bd) {
            if !faults::in_window(cx, &at, it.vote.slot)? {
                return Ok(Err(Reject::field(codes::EVIDENCE_TOO_OLD, f, 0)));
            }
            let d = faults::day_of(cx, it.vote.slot)?;
            let k = keys::roster(d);
            reads.set(reads.get() + 1);
            let root =
                if records::exists(view, &k)? { Some(typed::get::<Roster, _>(view, &k)?.roster_root) } else { None };
            if root.is_none() || root.as_ref() != roster_roots.get(&d) {
                return Ok(Err(Reject::field(codes::VOTE_ROSTER, f, 0)));
            }
        }
        let signers = match signers_of(view, cx, &bd, &fk)? {
            Ok(s) => s,
            Err(r) => return Ok(Err(r)),
        };
        if !signs_both(cx, &bd, &signers)? {
            return Ok(Err(Reject::field(codes::NOT_IN_ROSTER, 1, 0)));
        }
        if intersection(view, cx, &bd, &signers)?.0.first() != Some(&bd.key_id) {
            return Ok(Err(lowest_key(false)));
        }
        Ok(Ok(()))
    })()?;
    if let Err(r) = checked {
        return Ok((Rechecked::Drop(r), reads.get()));
    }
    let items = match bundle_items(view, cx, &at.rules, &bd)? {
        Ok(i) => i,
        Err(r) => return Ok((Rechecked::Drop(r), reads.get())),
    };
    let parts = match items.last().map(|i| &i.evidence) {
        Some(Evidence::Votes { a, b, .. }) => (a.parts.len() + b.parts.len()) as u64,
        _ => 0,
    };
    Ok((Rechecked::Keep(items), reads.get() + bd.foreign.len() as u64 + parts))
}

/// `keyId` other than the lowest key both votes carry (8.5, 6.5's U5): by
/// one day's held list, read from the bundle's bytes (`own`), 0x2C23
/// field 1; else by the lists the node holds, 0x2C01 field 1, place 1.
fn lowest_key(own: bool) -> Reject {
    if own {
        Reject::field(codes::STAGED_FORM, 1, 0)
    } else {
        Reject::field(codes::NOT_IN_ROSTER, 1, 1)
    }
}

/// M2: the canonical bundle of two votes a node holds both aggregates of,
/// from blocks of both forks or from the vote topic: a's voteDigest below
/// b's, `foreign` the registrations in `regs` of the foreign keys the
/// descriptions name, ascending by keyId, of two for one key the one with
/// the lowest wallet (U4), so every builder's bytes agree, and `keyId` the
/// lowest key both votes carry. The node checks, holds and
/// announces it as any other. Refused as the signer check refuses a vote,
/// or 0x2C01 (field 1) when no key signs both.
pub fn build_bundle<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    a: &EvidenceVote,
    b: &EvidenceVote,
    regs: &[ForeignKeyReg],
) -> Result<Result<Vec<u8>, Reject>, ExecError> {
    let nid = faults::at(cx)?.rules.network_id;
    let (a, b) = if a.vote.digest(&nid) < b.vote.digest(&nid) { (a, b) } else { (b, a) };
    let named: BTreeSet<B32> = [a, b].iter().flat_map(|it| it.desc.foreign.iter().map(|f| f.key_id)).collect();
    let mut by_kid: BTreeMap<B32, ForeignKeyReg> = BTreeMap::new();
    for r in regs {
        let kid = r.key_id();
        if named.contains(&kid) && by_kid.get(&kid).is_none_or(|x| r.wallet < x.wallet) {
            by_kid.insert(kid, r.clone());
        }
    }
    let keys: BTreeMap<B32, [u8; 48]> = by_kid.iter().map(|(k, r)| (*k, r.pubkey)).collect();
    let mut bd = EvidenceBundle { key_id: ZERO32, a: a.clone(), b: b.clone(), foreign: by_kid.into_values().collect() };
    let reads = Cell::new(0);
    let fk = bundle_foreign_key(view, cx, &keys, &reads);
    let signers = match signers_of(view, cx, &bd, &fk)? {
        Ok(s) => s,
        Err(r) => return Ok(Err(r)),
    };
    match intersection(view, cx, &bd, &signers)?.0.first() {
        Some(k) => bd.key_id = *k,
        None => return Ok(Err(Reject::field(codes::NOT_IN_ROSTER, 1, 0))),
    }
    Ok(bd.encode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{Bls, RosterEntry, RosterLists};
    use chain_state::State;
    use chain_tx::consensus::{ChainCheckpoint, ChainVote};
    use chain_tx::rules::DAY_MS;
    use chain_tx::schedule::{Entry, Schedule};
    use std::cell::RefCell;

    const N0: u32 = 20_769;
    const NID: B32 = [7; 32];
    const ROOT: B32 = [0xAA; 32];
    /// A slot's seats at the launch values, the largest description.
    const SEATS: u32 = 1_725;

    /// A BLS that takes every key, signature and proof, records the size
    /// of each piece of key work it sums, and counts the keys it decodes:
    /// one a `decodes_pubkey`, and each key of a `key_sum`, as a node's
    /// kept points decode a key they miss.
    #[derive(Default)]
    struct Pieces(RefCell<Vec<usize>>, Cell<usize>);

    impl Bls for Pieces {
        fn decodes_pubkey(&self, _: &[u8; 48]) -> bool {
            self.1.set(self.1.get() + 1);
            true
        }
        fn decodes_signature(&self, _: &[u8; 96]) -> bool {
            true
        }
        fn verify_pop(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> bool {
            true
        }
        fn verify_counted(&self, _: &B32, _: &[(&[u8; 48], u16)], _: &[u8; 96]) -> Counted {
            Counted::Verifies
        }
        fn key_sum(&self, _: Option<[u8; 48]>, keys: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
            self.0.borrow_mut().push(keys.len());
            self.1.set(self.1.get() + keys.len());
            Some([1; 48])
        }
        fn verify_sum(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> Counted {
            Counted::Verifies
        }
        fn keep_roster(&self, _: &[[u8; 48]]) {}
        fn keep_foreign(&self, _: &[[u8; 48]]) {}
    }

    struct List(Vec<RosterEntry>);

    impl RosterLists for List {
        fn len(&self, _: u32) -> Result<u32, ExecError> {
            Ok(self.0.len() as u32)
        }
        fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
            Ok(self.0[i as usize])
        }
    }

    fn entry(i: u32) -> RosterEntry {
        let mut key_id = [0u8; 32];
        key_id[..4].copy_from_slice(&(i + 1).to_be_bytes());
        let mut pubkey = [0xA0u8; 48];
        pubkey[1..5].copy_from_slice(&i.to_be_bytes());
        RosterEntry { key_id, pubkey, account: key_id, weight: 1, first: false, active: true }
    }

    #[test]
    fn a_failures_kind_is_its_code_and_field_alone() {
        // 6.5's table (U5): each pair once; the field is the detail's high
        // 16 bits, so a place within a field changes nothing; a pair the
        // table lacks has no kind.
        let pairs: BTreeSet<(u16, u32)> = BUNDLE_KINDS.iter().map(|(p, _)| *p).collect();
        assert_eq!(pairs.len(), BUNDLE_KINDS.len(), "no pair twice");
        let kind = |code, field, place| kind_of(&Reject::field(code, field, place));
        assert_eq!(kind(codes::VOTE_COUNTS, 0, 0), Some(Kind::Bar), "neither vote native");
        assert_eq!(kind(codes::VOTE_COUNTS, 3, 9), Some(Kind::Drop), "b's description, any place");
        assert_eq!(kind(codes::STAGED_FORM, 1, 0), Some(Kind::Drop), "keyId by one day's list");
        assert_eq!(kind(codes::NOT_IN_ROSTER, 1, 1), Some(Kind::Drop), "keyId by the lists held");
        assert_eq!(kind(codes::STAGED_FORM, 5, 0), Some(Kind::Drop));
        assert_eq!(kind(codes::STAGED_FORM, 4, 3), Some(Kind::Bar));
        assert_eq!(kind(codes::AUTH_POP, 4, 1_724), Some(Kind::Bar));
        assert_eq!(kind(codes::MALFORMED, 0, 0), Some(Kind::Bar));
        assert_eq!(kind(codes::MALFORMED, 2, 1), None, "decoding names no field here");
        assert_eq!(decoding(Reject::field(codes::MALFORMED, 2, 1)), Reject::new(codes::MALFORMED));
        assert_eq!(kind(codes::VOTE_WINDOW, 2, 0), None);
    }

    #[test]
    fn the_largest_bundle_yields_before_each_piece_pairing_and_proof() {
        // 6.5 at the launch values: a native vote of 1,725 roster keys and
        // b of K and 1,724 foreign keys, every count 2. Check 4 decodes the
        // 1,724 foreign keys in six pieces of 256 and one of 188, the hook
        // before each; each signature's 1,725 keys go in six pieces of 256
        // and one of 189 (the reference 6.5: a piece that decodes its
        // keys takes at most 256), the hook before each and before its
        // pairing; then the hook before each of the 1,724 proofs. No
        // stretch between two calls decodes more than a piece.
        let mut r = chain_tx::rules::Rules::with_later_ops(NID);
        r.slot_ms = 21_600_000;
        r.slots_per_epoch = 2;
        r.max_roster_keys = 2 * SEATS as u16;
        assert_eq!(r.seats(), u64::from(SEATS));
        let sched = Schedule::new_l(vec![Entry::new(1, r.params(), 0, u64::from(N0) * DAY_MS)], NID);
        let list = List((0..SEATS).map(entry).collect());
        let mut s = State::new();
        typed::put(&mut s, &keys::roster(N0), &Roster { roster_root: ROOT, keys: SEATS, ..Roster::default() }).unwrap();
        let mut regs: Vec<ForeignKeyReg> = (0..SEATS - 1)
            .map(|j| {
                let mut pubkey = [0xB0u8; 48];
                pubkey[1..5].copy_from_slice(&j.to_be_bytes());
                ForeignKeyReg { pubkey, wallet: [0; 20], pop: [0; 96] }
            })
            .collect();
        regs.sort_by_key(|k| k.key_id());
        let vote = |head: u8| ChainVote {
            slot: 1,
            head: [head; 32],
            source: ChainCheckpoint { epoch: 0, root: [0; 32] },
            target: ChainCheckpoint { epoch: 0, root: [0; 32] },
            roster_root: ROOT,
        };
        let all: Vec<(u32, u16)> = (0..SEATS).map(|i| (i, 2)).collect();
        let foreign: Vec<(B32, u16)> = regs.iter().map(|k| (k.key_id(), 2)).collect();
        let a = EvidenceVote {
            vote: vote(1),
            signature: [0; 96],
            parts: vec![],
            desc: Description::of(SEATS, &all, &[]).unwrap(),
        };
        let b = EvidenceVote {
            vote: vote(2),
            signature: [0; 96],
            parts: vec![],
            desc: Description::of(SEATS, &[(0, 2)], &foreign).unwrap(),
        };
        let (a, b) = if a.vote.digest(&NID) < b.vote.digest(&NID) { (a, b) } else { (b, a) };
        let raw = EvidenceBundle { key_id: list.0[0].key_id, a, b, foreign: regs }.encode().unwrap();
        let bls = Pieces::default();
        let cx = Cx8 {
            slot: 4,
            parent_slot: 3,
            parent_root: [0; 32],
            sched: &sched,
            names: &crate::settle::EveryHolder,
            bls: &bls,
            rosters: &list,
        };
        let (mut calls, most) = (0, Cell::new(0));
        let v = bundle_verdict(&s, &cx, &raw, None, &mut || {
            calls += 1;
            most.set(most.get().max(bls.1.replace(0)));
        })
        .unwrap();
        most.set(most.get().max(bls.1.replace(0)));
        assert!(matches!(v, Verdict::Keep(_)), "{v:?}");
        // 1,725 keys a vote: six pieces of 256, then 189.
        let vote_pieces = [256, 256, 256, 256, 256, 256, 189];
        assert_eq!(*bls.0.borrow(), [vote_pieces, vote_pieces].concat(), "pieces of at most 256");
        assert_eq!(most.get(), PIECE_KEYS, "at most a piece's keys decoded between two calls");
        assert_eq!(
            calls,
            7 + 2 * (7 + 1) + 1_724,
            "the hook before each piece of check 4 and of each signature, each pairing and each proof"
        );
    }

    #[test]
    fn a_roster_key_named_as_foreign_drops_the_bundle() {
        // F3 through 6.5's bundle check (8.5's check 2):
        // the bundle reads its signers through FAULTS' `evidence_signers`,
        // so a foreign entry on the vote day's roster list drops it, in
        // bundle_verdict and in bundle_recheck alike: b's, alone or beside
        // its own bit, 0x2C08 field 3 place 1; a's, field 2 place 1; b's
        // after an off-roster key, field 3 at its own place 2. The control,
        // the off-roster key alone, is kept.
        let mut rules = chain_tx::rules::Rules::with_later_ops(NID);
        rules.slot_ms = 21_600_000;
        rules.slots_per_epoch = 2;
        let sched = Schedule::new_l(vec![Entry::new(1, rules.params(), 0, u64::from(N0) * DAY_MS)], NID);
        // Four roster keys, each keyId its public key's, ascending, so a
        // bundle's registration of one names a key on the list.
        let pk = |tag: u8, i: u32| {
            let mut p = [tag; 48];
            p[1..5].copy_from_slice(&i.to_be_bytes());
            p
        };
        let mut entries: Vec<RosterEntry> = (0..4)
            .map(|i| {
                let pubkey = pk(0xA0, i);
                let key_id = cc::validator_key_id(&pubkey);
                RosterEntry { key_id, pubkey, account: key_id, weight: 1, first: false, active: true }
            })
            .collect();
        entries.sort_by_key(|e| e.key_id);
        let list = List(entries);
        let mut s = State::new();
        typed::put(&mut s, &keys::roster(N0), &Roster { roster_root: ROOT, keys: 4, ..Roster::default() }).unwrap();
        // K, index 0, signs both by its bit; R, index 3, the highest keyId,
        // is named as foreign; X is off the list, its keyId below R's.
        let (k, rk) = (list.0[0], list.0[3]);
        let x = (0..).map(|j| pk(0xB0, j)).find(|p| cc::validator_key_id(p) < rk.key_id).unwrap();
        let bls = Pieces::default();
        let cx = Cx8 {
            slot: 4,
            parent_slot: 3,
            parent_root: [0; 32],
            sched: &sched,
            names: &crate::settle::EveryHolder,
            bls: &bls,
            rosters: &list,
        };
        let vote = |head: u8| ChainVote {
            slot: 1,
            head: [head; 32],
            source: ChainCheckpoint { epoch: 0, root: [0; 32] },
            target: ChainCheckpoint { epoch: 0, root: [0; 32] },
            roster_root: ROOT,
        };
        let (va, vb) =
            if vote(1).digest(&NID) < vote(2).digest(&NID) { (vote(1), vote(2)) } else { (vote(2), vote(1)) };
        let ev = |v: ChainVote, bits: &[u32], foreign: &[[u8; 48]]| {
            let bits: Vec<(u32, u16)> = bits.iter().map(|i| (*i, 1)).collect();
            let foreign: Vec<(B32, u16)> = foreign.iter().map(|p| (cc::validator_key_id(p), 1)).collect();
            EvidenceVote {
                vote: v,
                signature: [0; 96],
                parts: vec![],
                desc: Description::of(4, &bits, &foreign).unwrap(),
            }
        };
        // a: K's bit and `a_foreign`; b: `b_bits` and `b_foreign`; each
        // foreign key registered in the bundle.
        let bundle = |a_foreign: &[[u8; 48]], b_bits: &[u32], b_foreign: &[[u8; 48]]| {
            let mut regs: Vec<ForeignKeyReg> = a_foreign
                .iter()
                .chain(b_foreign)
                .map(|p| ForeignKeyReg { pubkey: *p, wallet: [0; 20], pop: [0; 96] })
                .collect();
            regs.sort_by_key(|g| g.key_id());
            let (a, b) = (ev(va, &[0], a_foreign), ev(vb, b_bits, b_foreign));
            EvidenceBundle { key_id: k.key_id, a, b, foreign: regs }.encode().unwrap()
        };
        let roots = BTreeMap::from([(N0, ROOT)]);
        let both = |raw: &[u8]| {
            let verdict = match bundle_verdict(&s, &cx, raw, None, &mut || {}).unwrap() {
                Verdict::Keep(_) => None,
                Verdict::Drop(r) => Some(r),
                Verdict::Bar(r) => panic!("barred: {r:?}"),
            };
            let recheck = match bundle_recheck(&s, &cx, raw, &roots).unwrap().0 {
                Rechecked::Keep(_) => None,
                Rechecked::Drop(r) => Some(r),
            };
            assert_eq!(verdict, recheck, "the verdict and the recheck agree");
            verdict
        };
        let counts = |f, j| Some(Reject::field(codes::VOTE_COUNTS, f, j));
        assert_eq!(both(&bundle(&[], &[0], &[rk.pubkey])), counts(3, 1), "b names R alone");
        assert_eq!(both(&bundle(&[], &[0, 3], &[rk.pubkey])), counts(3, 1), "b names R beside its bit");
        assert_eq!(both(&bundle(&[rk.pubkey], &[0], &[])), counts(2, 1), "a names R");
        assert_eq!(both(&bundle(&[], &[0], &[x, rk.pubkey])), counts(3, 2), "b names R after X");
        assert_eq!(both(&bundle(&[], &[0], &[x])), None, "the control, X alone, is kept");
    }
}
