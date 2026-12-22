//! FAULTS (CHAIN-SPEC 8.5): the evidence's checks,
//! whose accounts a fault names, their incidents on D113's ladder, class
//! S's FaultDay weighing and its raise, and option (c)'s bar.
//!
//! **Votes** (kind 1), two EvidenceVotes, each with its signers as a
//! Description, checked in order, `a` (field 2) before `b` (field 3): each
//! vote's slot in the window (0x2C04); then for each vote its description,
//! inline, or staged as the parts it lists, each held and live (0x2C25),
//! joining into one (0x2C23), and 8.3's check 3 (0x2C06) and the
//! description over this chain's roster list of the vote's day: the
//! bitmap's ceil(n / 8) bytes with no bit at n or above, `above` counts
//! ascending on set bits and at least 2, foreign keys ascending, each a
//! live ForeignKey, counts positive, none on that list (F3, the network
//! draft A), and 1 to `seats` signers under the rules at the vote's slot
//! (0x2C08, with the entry's place); one of the
//! two votes native, naming no foreign key (0x2C08, field 3); `keyId` a
//! roster signer of both (0x2C01, field 1); the two votes conflict, a
//! double or a surround vote (0x2C02); each signature verifies under the
//! counted sum of its described keys (0x2C0A, field 2 or 3). No committee
//! is read and no rosterRoot compared, so votes made on another fork can
//! be proven. The fault adds every key both descriptions name on this
//! chain's lists to its days' FaultDay (class S's spread), and a block
//! takes one kind-1 item that cites a staged description (0x2C26).
//! **Keys** (kind 3): 1 to `maxRegistrations` keys (0x2C23, field 1);
//! each, in order, neither twice in the item nor a live ForeignKey (0x2C24
//! STAGED_HELD, field 1 and its place), a BLS public key whose proof
//! verifies over this chain's `popDigest` under the PoP DST (0x2C12, field
//! 1 and its place); then each key's ForeignKey record and StagedAt entry.
//! **Part** (kind 4): data of 1 to `partBytes` bytes (0x2C23, field 1),
//! not live already under its hash (0x2C24, field 1); then its
//! EvidencePart record and StagedAt entry. At FAULTS' end the staged
//! records whose 1,024-slot life has ended go, oldest first, at most 48 a
//! block (`staged::expire`).
//! **Proposals** (kind 2): both decode as this network's SignedBlockHeader
//! v1 with nothing after (chain-tx's codec, `chain_tx::block`; 0x2C21,
//! field 1 or 2); `a`'s slot in the window
//! (0x2C04, field 1); one slot and one proposer, two block roots (0x2C02);
//! the key in its slot's day's roster (0x2C01, field 1, also when that
//! day has no Roster record); both signatures over their
//! `proposalDigest` (0x2C22, field 1 or 2).
//!
//! An item that opens no incident, raises none, bars no key and sets no
//! FaultDay bit fails 0x2C03 FAULT_RECORDED. A refused block's writes are
//! the frame's to discard.
//!
//! A proposer builds its FAULTS an item at a time (`try_item`, with the
//! block's `FaultsBlock`): each item runs as `apply` runs it, against the
//! items taken before it, and a refused one leaves the block as it was, so
//! the proposer skips it. A check at the parent's state alone can pass an
//! item that fails in the block: a key's second fault after a block took
//! its first (0x2C03), or a second key of an account whose first key's
//! item opened the incident it would open.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_state::Overlay;
use chain_tx::block::{proposal_digest, SignedBlockHeader};
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{self as cc, ChainVote, Description, Evidence, EvidenceVote};
use chain_tx::hash::{B32, ZERO32};

use super::roster::{self, SAFETY_RAISING};
use super::staged;
use super::{Counted, Cx8, Refused, RosterEntry};
use crate::error::ExecError;
use crate::typed::{self, FaultDay, FaultRaise, KeyAuth, KeyDay, Principal, Roster, ValidatorAuth};

/// `FaultDay.safety`: no class S, its raise pending, raised.
pub const SAFETY_NONE: u8 = 0;
pub const SAFETY_RAISED: u8 = 2;

/// `faultExclusionFrom`'s values (8.5, owner question C11).
pub const C11_NONE: u8 = 0;
pub const C11_FROM_SECOND: u8 = 2;

use crate::prices::Prices;

pub(super) fn gap() -> ExecError {
    ExecError::Invariant("a slot past the rule schedule")
}

// ------------------------------------------------------------ the checks

/// The block's day and the rule values at its slot.
pub(super) struct At {
    pub(super) day: u32,
    pub(super) rules: chain_tx::rules::Rules,
}

pub(super) fn at(cx: &Cx8<'_>) -> Result<At, ExecError> {
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?.clone();
    Ok(At { day: day_of(cx, cx.slot)?, rules })
}

pub(super) fn day_of(cx: &Cx8<'_>, slot: u64) -> Result<u32, ExecError> {
    u32::try_from(cx.sched.cycle_day(slot).ok_or_else(gap)?).map_err(|_| gap())
}

/// Whether slot `s` is within the evidence window: from 1 to the block's
/// slot less 1, of a day at or after the block's day less
/// `faultWindowDays`.
pub(super) fn in_window(cx: &Cx8<'_>, a: &At, s: u64) -> Result<bool, ExecError> {
    if s == 0 || s >= cx.slot {
        return Ok(false);
    }
    Ok(day_of(cx, s)? >= a.day.saturating_sub(u32::from(a.rules.fault_window_days)))
}

/// Casper FFG's two conditions on two different votes: the same target
/// epoch, or one's source below the other's and its target above.
pub fn conflicting(a: &ChainVote, b: &ChainVote) -> bool {
    if a == b {
        return false;
    }
    if a.target.epoch == b.target.epoch {
        return true;
    }
    [(a, b), (b, a)].iter().any(|(x, y)| x.source.epoch < y.source.epoch && y.target.epoch < x.target.epoch)
}

/// What an item's checks give: the key, the slots its messages name,
/// whether it cites a staged description, and the keys both of its votes'
/// descriptions name on this chain's lists (a proposal fault's, its key).
struct Checked {
    key_id: B32,
    slots: Vec<u64>,
    staged: bool,
    named: Vec<B32>,
}

fn reject(r: Reject) -> Result<Result<Checked, Reject>, ExecError> {
    Ok(Err(r))
}

/// A vote's signers from its description (8.5's check 2): the roster
/// signers, (index, count), ascending, and the foreign ones, (pubkey,
/// count), ascending by keyId.
pub(crate) struct Signers {
    pub(super) roster: Vec<(u32, u16)>,
    pub(super) foreign: Vec<([u8; 48], u16)>,
}

/// The description of a vote in evidence, its field `f`: inline when it
/// lists no part; else, with nothing inline (0x2C23), the data of the parts
/// it lists, by hash, in order, each held and live at the block's slot
/// (0x2C25), joined into one Description (0x2C23).
fn vote_description<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    f: u32,
    it: &EvidenceVote,
) -> Result<Result<Description, Reject>, ExecError> {
    if !it.is_staged() {
        return Ok(Ok(it.desc.clone()));
    }
    if let Err(r) = it.check_staged_form(f) {
        return Ok(Err(r));
    }
    let mut data = Vec::new();
    for h in &it.parts {
        match staged::part(view, h, cx.slot)? {
            Some(p) => data.extend_from_slice(&p.data),
            None => return Ok(Err(Reject::field(codes::DESC_INCOMPLETE, f, 0))),
        }
    }
    Ok(Description::decode(&data).map_err(|_| Reject::field(codes::STAGED_FORM, f, 0)))
}

/// Where a vote's foreign keys are read: a key's public key when it is
/// held, else `None`. FAULTS reads the live ForeignKey records; a bundle's
/// check reads its own registrations too (6.5).
pub(crate) type ForeignKeys<'a> = dyn Fn(&B32) -> Result<Option<[u8; 48]>, ExecError> + 'a;

/// The live ForeignKey records at the block's slot.
fn held_foreign_key<'a, V: StateView + ?Sized>(
    view: &'a V,
    cx: &'a Cx8<'_>,
) -> impl Fn(&B32) -> Result<Option<[u8; 48]>, ExecError> + 'a {
    move |k: &B32| Ok(staged::foreign_key(view, k, cx.slot)?.map(|r| r.pubkey.0))
}

/// 8.5's check 2 for a vote in evidence, its field `f` (2 for `a`, 3 for
/// `b`), with its description `desc`: 8.3's check 3, the target the
/// slot's epoch and the source before it (0x2C06); then the description
/// over this chain's roster list of the vote's day, of `n` entries, its
/// Roster record's `keys` (0 with none): the bitmap's ceil(n / 8) bytes
/// and no bit at n or above; `above` counts strictly ascending, each on a
/// set bit and at least 2; foreign keys strictly ascending by keyId, each
/// a live ForeignKey, each count at least 1, and none on that day's roster
/// list, whose keys the bits describe (F3, the reference's
/// `FOREIGN_OFF_ROSTER`); and 1 to `seats` signers, a
/// slot's committees on any fork, under the rule values at the vote's
/// slot. 0x2C08 with the field, and the entry's place from 1 (`above`
/// first, then `foreign`) when one fails. The vote's `rosterRoot` is not
/// compared and no committee is read, so a vote from another fork can be
/// proven.
pub(crate) fn evidence_signers<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    f: u32,
    vote: &ChainVote,
    desc: &Description,
    foreign_key: &ForeignKeys<'_>,
) -> Result<Result<Signers, Reject>, ExecError> {
    let e = cx.sched.epoch(vote.slot).ok_or_else(gap)?;
    let (src, tgt) = (vote.source.epoch, vote.target.epoch);
    if tgt != e || !(src < tgt || (src == 0 && tgt == 0)) {
        return Ok(Err(Reject::field(codes::VOTE_CHECKPOINTS, f, 0)));
    }
    let day = day_of(cx, vote.slot)?;
    let k = keys::roster(day);
    let n = if records::exists(view, &k)? { typed::get::<Roster, _>(view, &k)?.keys } else { 0 };
    let counts = |j: u32| Reject::field(codes::VOTE_COUNTS, f, j);
    let bits = &desc.bits;
    if bits.len() as u64 != u64::from(n).div_ceil(8) || (n..8 * bits.len() as u32).any(|i| cc::participates(bits, i)) {
        return Ok(Err(counts(0)));
    }
    let mut roster: std::collections::BTreeMap<u32, u16> =
        (0..n).filter(|i| cc::participates(bits, *i)).map(|i| (i, 1)).collect();
    let mut last: Option<u32> = None;
    for (j, sc) in desc.above.iter().enumerate() {
        if last.is_some_and(|l| l >= sc.index) || !roster.contains_key(&sc.index) || sc.count < 2 {
            return Ok(Err(counts(j as u32 + 1)));
        }
        last = Some(sc.index);
        roster.insert(sc.index, sc.count);
    }
    let mut foreign = Vec::with_capacity(desc.foreign.len());
    let mut prev: Option<B32> = None;
    for (j, fc) in desc.foreign.iter().enumerate() {
        let place = (desc.above.len() + j) as u32 + 1;
        if prev.is_some_and(|p| p >= fc.key_id) || fc.count == 0 {
            return Ok(Err(counts(place)));
        }
        let Some(pubkey) = foreign_key(&fc.key_id)? else {
            return Ok(Err(counts(place)));
        };
        // F3: a key on the roster list the bits index is described by its
        // bit, never as foreign, so no key counts twice or takes two seats.
        if n > 0 && cx.rosters.find(day, &fc.key_id)?.is_some() {
            return Ok(Err(counts(place)));
        }
        prev = Some(fc.key_id);
        foreign.push((pubkey, fc.count));
    }
    let seats = cx.sched.rules_at(vote.slot).ok_or_else(gap)?.seats();
    let total = (roster.len() + foreign.len()) as u64;
    if total == 0 || total > seats {
        return Ok(Err(counts(0)));
    }
    Ok(Ok(Signers { roster: roster.into_iter().collect(), foreign }))
}

/// 8.5's check 2, last: one of the two votes is native, its description
/// naming no foreign key, so every signer of it is on this chain's list of
/// its day; else 0x2C08, field 0, the pair as a whole (the reference,
/// U5): field 3 is b's description, whose failures read the node's chain.
pub(crate) fn one_native(signers: &[Signers; 2]) -> Result<(), Reject> {
    if !signers[0].foreign.is_empty() && !signers[1].foreign.is_empty() {
        return Err(Reject::new(codes::VOTE_COUNTS));
    }
    Ok(())
}

/// 8.5's check 5 for a vote in evidence, its field `f`: its signature
/// decodes and verifies over the vote's digest under the counted sum of
/// its described keys, the roster ones read from this chain's roster list
/// of the vote's day by index, and the foreign ones (0x2C0A).
pub(super) fn evidence_signature(
    cx: &Cx8<'_>,
    network_id: &B32,
    f: u32,
    vote: &ChainVote,
    signers: &Signers,
    signature: &[u8; 96],
) -> Result<Result<(), Reject>, ExecError> {
    let day = day_of(cx, vote.slot)?;
    let mut keys = Vec::with_capacity(signers.roster.len() + signers.foreign.len());
    for (r, c) in &signers.roster {
        keys.push((cx.rosters.entry(day, *r)?.pubkey, *c));
    }
    keys.extend(signers.foreign.iter().copied());
    let refs: Vec<(&[u8; 48], u16)> = keys.iter().map(|(k, c)| (k, *c)).collect();
    if !cx.bls.decodes_signature(signature)
        || cx.bls.verify_counted(&vote.digest(network_id), &refs, signature) != Counted::Verifies
    {
        return Ok(Err(Reject::field(codes::VOTE_SIGNATURE, f, 0)));
    }
    Ok(Ok(()))
}

/// The keyIds of a vote's roster signers, from this chain's roster list of
/// the vote's day by index.
pub(super) fn roster_key_ids(cx: &Cx8<'_>, vote: &ChainVote, signers: &Signers) -> Result<Vec<B32>, ExecError> {
    let day = day_of(cx, vote.slot)?;
    let mut out = Vec::with_capacity(signers.roster.len());
    for (r, _) in &signers.roster {
        out.push(cx.rosters.entry(day, *r)?.key_id);
    }
    Ok(out)
}

/// The checks (above), in order (the reference's `check_fault`).
fn check<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    a: &At,
    ev: &Evidence,
) -> Result<Result<Checked, Reject>, ExecError> {
    match ev {
        Evidence::Votes { key_id, a: x, b: y } => {
            let items: [(u32, &EvidenceVote); 2] = [(2, x), (3, y)];
            for (f, it) in items {
                if !in_window(cx, a, it.vote.slot)? {
                    return reject(Reject::field(codes::EVIDENCE_TOO_OLD, f, 0));
                }
            }
            let mut found = Vec::with_capacity(2);
            let held = held_foreign_key(view, cx);
            for (f, it) in items {
                let desc = match vote_description(view, cx, f, it)? {
                    Ok(d) => d,
                    Err(r) => return reject(r),
                };
                match evidence_signers(view, cx, f, &it.vote, &desc, &held)? {
                    Ok(s) => found.push(s),
                    Err(r) => return reject(r),
                }
            }
            let signers: [Signers; 2] = found.try_into().map_err(|_| ExecError::Invariant("two votes"))?;
            if let Err(r) = one_native(&signers) {
                return reject(r);
            }
            let mut named = Vec::with_capacity(2);
            for ((_, it), s) in items.iter().zip(&signers) {
                let ids = roster_key_ids(cx, &it.vote, s)?;
                if !ids.contains(key_id) {
                    return reject(Reject::field(codes::NOT_IN_ROSTER, 1, 0));
                }
                named.push(ids);
            }
            if !conflicting(&x.vote, &y.vote) {
                return reject(Reject::new(codes::NOT_CONFLICTING));
            }
            for ((f, it), s) in items.iter().zip(&signers) {
                if let Err(r) = evidence_signature(cx, &a.rules.network_id, *f, &it.vote, s, &it.signature)? {
                    return reject(r);
                }
            }
            // The keys both descriptions name on this chain's lists, for
            // class S's spread (8.5, fault_day_add).
            let mut both: Vec<B32> = named[0].iter().filter(|k| named[1].contains(k)).copied().collect();
            both.sort_unstable();
            both.dedup();
            Ok(Ok(Checked {
                key_id: *key_id,
                slots: vec![x.vote.slot, y.vote.slot],
                staged: x.is_staged() || y.is_staged(),
                named: both,
            }))
        }
        Evidence::Keys(_) | Evidence::Part(_) => Err(ExecError::Invariant("a staged item checked as a fault")),
        Evidence::Proposals { a: ra, b: rb } => {
            let mut hs = Vec::with_capacity(2);
            for (f, raw) in [(1, ra), (2, rb)] {
                match SignedBlockHeader::decode(raw).ok().filter(|h| h.network_id == a.rules.network_id) {
                    Some(h) => hs.push(h),
                    None => return reject(Reject::field(codes::PROPOSAL_FORM, f, 0)),
                }
            }
            let (ha, hb) = (&hs[0], &hs[1]);
            if !in_window(cx, a, ha.slot)? {
                return reject(Reject::field(codes::EVIDENCE_TOO_OLD, 1, 0));
            }
            if ha.slot != hb.slot || ha.proposer_key_id != hb.proposer_key_id || ha.block_root() == hb.block_root() {
                return reject(Reject::new(codes::NOT_CONFLICTING));
            }
            // Check 4 reads this chain's list of the slot's day, which it
            // holds only while the day's Roster record exists: a day
            // without one carries no key, as kind 1's check 2 finds no
            // signer in it. A defensive check that never fires while 3.2
            // lets an entry raise faultWindowDays by at most 1 over the day
            // before's value (fix8c), since retention keeps every day of
            // the window; without it a peer's item past retention would
            // stop the block.
            let day = day_of(cx, ha.slot)?;
            if !records::exists(view, &keys::roster(day))? {
                return reject(Reject::field(codes::NOT_IN_ROSTER, 1, 0));
            }
            let Some(e) = cx.rosters.find(day, &ha.proposer_key_id)? else {
                return reject(Reject::field(codes::NOT_IN_ROSTER, 1, 0));
            };
            for (f, h) in [(1, ha), (2, hb)] {
                let d = proposal_digest(&a.rules.network_id, h.slot, &h.block_root());
                if cx.bls.verify_counted(&d, &[(&e.pubkey, 1)], &h.signature) != Counted::Verifies {
                    return reject(Reject::field(codes::PROPOSAL_SIGNATURE, f, 0));
                }
            }
            Ok(Ok(Checked {
                key_id: ha.proposer_key_id,
                slots: vec![ha.slot],
                staged: false,
                named: vec![ha.proposer_key_id],
            }))
        }
    }
}

/// 8.8's marks of a kind-1 item FAULTS passed, node side (the reference's
/// `evidence_marks`): each description read over this chain's roster list
/// of its own vote's day, the keyIds both name, then every key those two
/// lists carry under an account that carries one of them. A foreign key
/// names no key of this chain. The keyIds ascending; the node keeps them
/// as its equivocators. `cx.slot` is the block's, where a staged
/// description's parts are live. An item of another kind marks nothing.
pub fn evidence_marks<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>, ev: &Evidence) -> Result<Vec<B32>, ExecError> {
    let Evidence::Votes { a: x, b: y, .. } = ev else {
        return Ok(Vec::new());
    };
    let mut named: Vec<std::collections::BTreeSet<B32>> = Vec::with_capacity(2);
    let mut lists: Vec<Vec<RosterEntry>> = Vec::with_capacity(2);
    for (f, it) in [(2, x), (3, y)] {
        let day = day_of(cx, it.vote.slot)?;
        let desc = vote_description(view, cx, f, it)?
            .map_err(|_| ExecError::Invariant("the marks of an item FAULTS refused"))?;
        let list = (0..cx.rosters.len(day)?).map(|i| cx.rosters.entry(day, i)).collect::<Result<Vec<_>, _>>()?;
        named.push(
            list.iter()
                .enumerate()
                .filter(|(i, _)| cc::participates(&desc.bits, *i as u32))
                .map(|(_, e)| e.key_id)
                .collect(),
        );
        lists.push(list);
    }
    let proven: std::collections::BTreeSet<B32> = named[0].intersection(&named[1]).copied().collect();
    let accounts: std::collections::BTreeSet<B32> =
        lists.iter().flatten().filter(|e| proven.contains(&e.key_id)).map(|e| e.account).collect();
    let mut out: std::collections::BTreeSet<B32> = proven;
    out.extend(lists.iter().flatten().filter(|e| accounts.contains(&e.account)).map(|e| e.key_id));
    Ok(out.into_iter().collect())
}

// ------------------------------------------------------------ whose fault

/// An account as 8.5 reads it: itself; its principal when it is an
/// address account whose wallet is bound; then that principal's
/// `mergedInto`, and on while that one's is set, at most two steps. Each
/// account of the chain is one read. Under native membership
/// (`through_bindings` false) an address account is its own (1.14), so a
/// fault names it, not its wallet's principal.
fn through<V: StateView + ?Sized>(view: &V, a: &B32, through_bindings: bool) -> Result<Vec<B32>, ExecError> {
    let mut out = vec![*a];
    let mut q = roster::effective(view, a, through_bindings)?;
    if q != *a {
        out.push(q);
    }
    for _ in 0..2 {
        let pk = keys::principal(&q);
        if !records::exists(view, &pk)? {
            break;
        }
        let into = typed::get::<Principal, _>(view, &pk)?.merged_into;
        if into == ZERO32 {
            break;
        }
        q = into;
        out.push(q);
    }
    Ok(out)
}

/// The accounts a fault of `kid` on day `first` names (8.5 in
/// draft B), ascending, with the reads it takes, at most
/// `faultWindowDays + 1` rosters and as many KeyDays however late it runs
/// (the reference's `fault_accounts`):
/// - the account each held roster carries the key under, for each day of
///   the fault's window: from `lo`, `first` or the day before the block's
///   when that is earlier, to the block's day or `faultWindowDays` days
///   after `lo`, whichever comes first;
/// - the account of `KeyDay[(d, kid)]` for each day d of the block's window
///   the settle has not reached: from the latest of the next day to settle
///   (`finishedDay + 1`, at least `issuanceStartDay`), the block's day less
///   `faultWindowDays` and `lo` less `faultWindowDays`, to the block's day
///   or `faultWindowDays` days after `lo`, whichever comes first. A KeyDay
///   before that window is not read, though it may still name an unsettled
///   day's holder (`faultLag`'s `beyondTheWindow`), and a raise unit more
///   than twice `faultWindowDays` after its fault's day reads none;
/// - the account whose KeyAuth lists the key NAMED.
///
/// Each is read through its binding and its merges.
fn accounts<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    a: &At,
    kid: &B32,
    first: u32,
) -> Result<(Vec<B32>, u64), ExecError> {
    let mut base = Vec::new();
    let mut reads = 0u64;
    let w = u32::from(a.rules.fault_window_days);
    let lo = first.min(a.day.saturating_sub(1));
    let hi = lo.saturating_add(w).min(a.day);
    for d in lo..=hi {
        if records::exists(view, &keys::roster(d))? {
            reads += 1;
            if let Some(e) = cx.rosters.find(d, kid)? {
                base.push(e.account);
            }
        }
    }
    let c = crate::awards::cursor(view)?;
    let kd_from = c
        .finished_day
        .saturating_add(1)
        .max(a.rules.issuance_start_day)
        .max(a.day.saturating_sub(w))
        .max(lo.saturating_sub(w));
    for d in kd_from..=a.day.min(lo.saturating_add(w)) {
        reads += 1;
        let k = keys::key_day(d, kid);
        if records::exists(view, &k)? {
            base.push(typed::get::<KeyDay, _>(view, &k)?.account);
        }
    }
    reads += 1;
    let k = keys::key_auth(kid);
    if records::exists(view, &k)? {
        let rec = typed::get::<KeyAuth, _>(view, &k)?;
        if rec.status == KeyAuth::NAMED {
            base.push(rec.account);
        }
    }
    base.sort();
    base.dedup();
    let mut out = Vec::new();
    for b in &base {
        let chain = through(view, b, a.rules.reads_through_bindings())?;
        reads += chain.len() as u64;
        out.extend(chain);
    }
    out.sort();
    out.dedup();
    Ok((out, reads))
}

/// What a fault did to one account's incident.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IncidentDone {
    pub account: B32,
    pub step: u8,
    /// A period written at the step: the account is excluded.
    pub excludes: bool,
    /// A class-S raise of the account's incident.
    pub raised: bool,
    pub from_day: u32,
    pub to_day: u32,
}

/// 8.5's Incident write. When it changes `excludedUntilDay`, 8.1's hook
/// reads the account's ValidatorAuth and, for a listed account, reads and
/// writes its entry. Returns the hook's reads and writes.
fn put_incident(
    s: &mut dyn StateWrite,
    account: &B32,
    rec: &chain_econ::daily::Incident,
    new: chain_econ::daily::Incident,
) -> Result<(u64, u64), ExecError> {
    typed::put(s, &keys::incident(account), &typed::Incident::from(new))?;
    if new.excluded_until_day == rec.excluded_until_day {
        return Ok((0, 0));
    }
    let listed = super::entries::set(s, account, |e| e.excluded_until_day = new.excluded_until_day)?;
    Ok(if listed { (2, 1) } else { (1, 0) })
}

/// An incident done, with the records 8.1's hook read and wrote for it.
type Hooked = (IncidentDone, (u64, u64));

/// 8.5's incident for account `account` of a fault whose latest message is
/// of day `latest`, at the block's day: joining, opening on the ladder, or
/// for a class-S fault step 3 or a raise. `None` when nothing changed;
/// else what it did and 8.1's hook's reads and writes.
fn incident_for(
    s: &mut dyn StateWrite,
    a: &At,
    account: &B32,
    latest: u32,
    safety: bool,
) -> Result<Option<Hooked>, ExecError> {
    let lad = a.rules.incident_ladder;
    let excl = a.rules.fault_exclusion_from;
    let s_excl = a.rules.safety_exclusion == 1 || excl != C11_NONE;
    let p = a.day;
    let cursor = crate::awards::settle_cursor(&*s)?;
    let (open, unfinished) = (cursor.open_day(), cursor.unfinished_day(crate::awards::own_cycle(&*s, account)?));
    let rec = crate::settle::incident(&*s, account)?;
    let bad = |_| ExecError::Invariant("an incident step above 3");
    let end = rec.excluded_until_day.max(rec.last_incident_day);
    if end != 0 && latest <= end.saturating_add(u32::from(lad.margin_days)) {
        if !(safety && s_excl) {
            return Ok(None);
        }
        let start = rec.last_incident_day.max(open);
        let last = rec.last_incident_day + u32::from(lad.third) - 1;
        let mut new = rec.with_period(open, unfinished, start, last, 3).map_err(bad)?;
        new.excluded_until_day = rec.excluded_until_day.max(last);
        if new == rec {
            return Ok(None);
        }
        let io = put_incident(s, account, &rec, new)?;
        let done = IncidentDone {
            account: *account,
            step: 3,
            excludes: true,
            raised: true,
            from_day: new.from_day,
            to_day: new.to_day,
        };
        return Ok(Some((done, io)));
    }
    let since = p.saturating_sub(u32::from(lad.lookback_days));
    let earlier = [rec.last_incident_day, rec.prev_incident_day].iter().filter(|d| **d != 0 && **d >= since).count();
    let step = if safety { 3 } else { 1 + earlier.min(2) as u8 };
    let days = u32::from([lad.first, lad.second, lad.third][usize::from(step) - 1]);
    let excludes = if safety { s_excl } else { excl != C11_NONE && step >= excl };
    let mut new = chain_econ::daily::Incident { prev_incident_day: rec.last_incident_day, last_incident_day: p, ..rec };
    let to = p + days - 1;
    if excludes {
        new = new.with_period(open, unfinished, p, to, step).map_err(bad)?;
        new.excluded_until_day = rec.excluded_until_day.max(to);
    } else if excl == C11_FROM_SECOND {
        new = new.with_period(open, unfinished, p, p, 1).map_err(bad)?;
    }
    let io = put_incident(s, account, &rec, new)?;
    let to_day = if excludes { to } else { p };
    Ok(Some((IncidentDone { account: *account, step, excludes, raised: false, from_day: p, to_day }, io)))
}

/// 8.5's incident for `account` of a fault proven in a block of day
/// `day` under `rules`, its latest message of day `latest`, as a FAULTS
/// item opens it: what `apply` does for each account a fault names. The
/// settle logs' stand-in for a fault (7.7) runs it.
pub fn open_incident(
    s: &mut dyn StateWrite,
    rules: &chain_tx::rules::Rules,
    day: u32,
    account: &B32,
    latest: u32,
    safety: bool,
) -> Result<Option<IncidentDone>, ExecError> {
    Ok(incident_for(s, &At { day, rules: rules.clone() }, account, latest, safety)?.map(|x| x.0))
}

/// The roster index of `kid` in day `d`'s list.
fn index_of(cx: &Cx8<'_>, d: u32, kid: &B32) -> Result<Option<(u32, RosterEntry)>, ExecError> {
    let (mut lo, mut hi) = (0u32, cx.rosters.len(d)?);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let e = cx.rosters.entry(d, mid)?;
        match e.key_id.cmp(kid) {
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Greater => hi = mid,
            core::cmp::Ordering::Equal => return Ok(Some((mid, e))),
        }
    }
    Ok(None)
}

/// Class S's weighing (8.5): the key's weight in day `d`'s roster joins
/// FaultDay[d] once, or nothing for a first-day entry, whose votes count
/// for no checkpoint; past a third of the day's W - F the day is class S,
/// its raise pending, and FaultRaise takes it when no raise is under way.
/// Returns the records written: 0 when the key's bit was set already, 1,
/// or 2 with FaultRaise.
fn fault_day_add(s: &mut dyn StateWrite, cx: &Cx8<'_>, kids: &[B32], d: u32) -> Result<u64, ExecError> {
    let n = cx.rosters.len(d)?;
    let k = keys::fault_day(d);
    let mut fd = if records::exists(&*s, &k)? {
        typed::get::<FaultDay, _>(&*s, &k)?
    } else {
        FaultDay { weight: 0, safety: SAFETY_NONE, bits: vec![0; cc::participation_len(n)] }
    };
    let broken = |_| ExecError::Invariant("FaultDay bits that don't fit the day's roster");
    // Each key both descriptions name joins once (class S's spread, 8.5).
    let mut entries = Vec::with_capacity(kids.len());
    for kid in kids {
        entries.push(index_of(cx, d, kid)?.ok_or(ExecError::Invariant("a fault's key off its day's roster"))?);
    }
    entries.sort_by_key(|(i, _)| *i);
    let mut added = false;
    for (i, e) in entries {
        if !cc::include(&mut fd.bits, n, i).map_err(broken)? {
            continue;
        }
        added = true;
        // fix8c: an entry outside X, first-day or dormant, weighs nothing.
        let add = if e.active { e.weight } else { 0 };
        fd.weight = fd.weight.checked_add(add).ok_or(ExecError::Invariant("a FaultDay weight past 2^64"))?;
    }
    if !added {
        return Ok(0);
    }
    let mut wrote = 1;
    let r = typed::get_present::<Roster, _>(&*s, &keys::roster(d), "a FaultDay of a day with no Roster")?;
    let counted = r.w.saturating_sub(r.f);
    if fd.safety == SAFETY_NONE && 3 * u128::from(fd.weight) > u128::from(counted) {
        fd.safety = SAFETY_RAISING;
        if !records::exists(&*s, &keys::fault_raise())? {
            typed::put(s, &keys::fault_raise(), &FaultRaise { day: d, next: 0 })?;
            wrote = 2;
        }
    }
    typed::put(s, &k, &fd)?;
    Ok(wrote)
}

/// Whether a fault with messages of these days is class S.
fn class_s<V: StateView + ?Sized>(view: &V, days: &[u32]) -> Result<bool, ExecError> {
    for d in days {
        let k = keys::fault_day(*d);
        if records::exists(view, &k)? && typed::get::<FaultDay, _>(view, &k)?.safety != SAFETY_NONE {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Option (c)'s bar (8.5): the key's KeyAuth becomes BARRED for good, off
/// its account's list, `changedDay` the block's day and `index` 0. A key
/// with no KeyAuth takes one from the latest held roster that carries it.
/// Option (c)'s bar of `kid` at day `day`, as a fault or a raise unit bars
/// it (`bar_key`): whether it barred the key, BARRED already otherwise.
/// Public for the vectors that run a bar alone (`fixEntries`).
pub fn bar(s: &mut dyn StateWrite, cx: &Cx8<'_>, kid: &B32, day: u32) -> Result<bool, ExecError> {
    Ok(bar_key(s, cx, kid, day)?.0 != 0)
}

/// Returns the records written, 0 when the key was BARRED already, and the
/// records 8.1's hook read.
fn bar_key(s: &mut dyn StateWrite, cx: &Cx8<'_>, kid: &B32, day: u32) -> Result<(u64, u64), ExecError> {
    let k = keys::key_auth(kid);
    if records::exists(&*s, &k)? {
        let rec = typed::get::<KeyAuth, _>(&*s, &k)?;
        if rec.status == KeyAuth::BARRED {
            return Ok((0, 0));
        }
        let a = rec.account;
        // KeyAuthAt twice and ValidatorAuth, and the hook's.
        let (hook_reads, hooked) = super::auth::list_remove(s, &a, kid)?;
        let mut writes = 4 + hooked;
        let va = typed::get::<ValidatorAuth, _>(&*s, &keys::validator_auth(&a))?;
        if va.keys == 0 && va.candidate_at != 0 {
            roster::candidate_remove(s, &a)?;
            writes += 3;
        }
        let rec = typed::get::<KeyAuth, _>(&*s, &k)?;
        typed::put(s, &k, &KeyAuth { status: KeyAuth::BARRED, changed_day: day, index: 0, ..rec })?;
        return Ok((writes, hook_reads));
    }
    let oldest = roster::scan(&*s)?.oldest_roster;
    let mut d = day;
    loop {
        if records::exists(&*s, &keys::roster(d))? {
            if let Some(e) = cx.rosters.find(d, kid)? {
                let rec = KeyAuth {
                    account: e.account,
                    pubkey: typed::BlsKey(e.pubkey),
                    share: 1,
                    status: KeyAuth::BARRED,
                    changed_day: day,
                    index: 0,
                };
                typed::put(s, &k, &rec)?;
                return Ok((1, 0));
            }
        }
        if d <= oldest || d == 0 {
            return Err(ExecError::Invariant("a faulting key no held roster carries"));
        }
        d -= 1;
    }
}

/// What a FAULTS item did (8.5): its key and the slots its messages name,
/// each account's incident, the days whose FaultDay it set the key's bit
/// in, whether it is class S, whether it barred the key, and its work
/// beyond the signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Faulted {
    pub key_id: B32,
    pub slots: Vec<u64>,
    pub incidents: Vec<IncidentDone>,
    pub fault_days: Vec<u32>,
    pub class_s: bool,
    pub barred: bool,
    pub work: u64,
}

/// What one FAULTS item did (8.5): a fault (kinds 1 and 2), or a staged
/// write, kind 3's keys or kind 4's part, with its work at the rule set's
/// FAULTS prices (`Rules::prices().faults`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Done {
    Fault(Faulted),
    Keys { key_ids: Vec<B32>, work: u64 },
    Part { part_hash: B32, work: u64 },
}

impl Done {
    /// The fault, for kinds 1 and 2.
    pub fn fault(&self) -> Option<&Faulted> {
        match self {
            Done::Fault(f) => Some(f),
            _ => None,
        }
    }

    pub fn work(&self) -> u64 {
        match self {
            Done::Fault(f) => f.work,
            Done::Keys { work, .. } | Done::Part { work, .. } => *work,
        }
    }
}

/// A block's FAULTS (8.5): each item's outcome in order, the staged
/// records the expiry walk at its end deleted, and the walk's work
/// (`Expired`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Section {
    pub items: Vec<Done>,
    pub expired: u32,
    pub expiry_work: u64,
}

/// The expiry walk at FAULTS' end (8.5): the entries it deleted, at most
/// 48, and its work at the rule set's FAULTS prices, chain-tx's figure
/// for that count (`work::faults_expiry_work_at`): StagedScan read, each
/// entry's StagedAt and record read and both deleted, the entry that
/// stops the walk read with its record, and StagedScan written. Like the
/// items', a performance statement: the stopping entry is counted
/// whether or not one stopped the walk, and so is the StagedScan write,
/// though a walk that deletes nothing writes nothing. An idle block's walk
/// is reported at three reads and a write: 18,000 RU at rule version 1's
/// prices, 7,900 at [L]'s.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Expired {
    pub entries: u32,
    pub work: u64,
}

impl Section {
    /// The faults among the items, kinds 1 and 2, in order.
    pub fn faults(&self) -> Vec<Faulted> {
        self.items.iter().filter_map(|d| d.fault().cloned()).collect()
    }
}

/// Kind 3 (above): the keys' checks in order, then their writes.
fn keys_item(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    a: &At,
    keys: &[cc::ForeignKeyReg],
) -> Result<Result<Done, Reject>, ExecError> {
    if let Err(r) = cc::check_keys_form(keys, &a.rules) {
        return Ok(Err(r));
    }
    let mut ids: Vec<B32> = Vec::with_capacity(keys.len());
    for (j, k) in keys.iter().enumerate() {
        let place = j as u32 + 1;
        let kid = k.key_id();
        if ids.contains(&kid) || staged::foreign_key(&*s, &kid, cx.slot)?.is_some() {
            return Ok(Err(Reject::field(codes::STAGED_HELD, 1, place)));
        }
        let digest = cc::pop_digest(&a.rules.network_id, &kid, &k.wallet);
        if !cx.bls.decodes_pubkey(&k.pubkey) || !cx.bls.verify_pop(&digest, &k.pubkey, &k.pop) {
            return Ok(Err(Reject::field(codes::AUTH_POP, 1, place)));
        }
        ids.push(kid);
    }
    for (k, kid) in keys.iter().zip(&ids) {
        staged::put_foreign_key(s, kid, &k.pubkey, cx.slot)?;
    }
    // The records written: their keys named to Bls::keep_foreign, which
    // keeps nothing (the node keeps the head's set through points::sync).
    cx.bls.keep_foreign(&keys.iter().map(|k| k.pubkey).collect::<Vec<_>>());
    let work = chain_tx::work::faults_keys_work_at(a.rules.prices().faults(), ids.len() as u64);
    Ok(Ok(Done::Keys { key_ids: ids, work }))
}

/// Kind 4 (above): the part's checks, then its writes.
fn part_item(s: &mut dyn StateWrite, cx: &Cx8<'_>, a: &At, data: &[u8]) -> Result<Result<Done, Reject>, ExecError> {
    if let Err(r) = cc::check_part_form(data, &a.rules) {
        return Ok(Err(r));
    }
    let h = cc::part_hash(data);
    if staged::part(&*s, &h, cx.slot)?.is_some() {
        return Ok(Err(Reject::field(codes::STAGED_HELD, 1, 0)));
    }
    staged::put_part(s, &h, data, cx.slot)?;
    let work = chain_tx::work::faults_part_work_at(a.rules.prices().faults());
    Ok(Ok(Done::Part { part_hash: h, work }))
}

fn one(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    a: &At,
    ev: &Evidence,
    staged_cited: &mut bool,
) -> Result<Result<Done, Reject>, ExecError> {
    match ev {
        Evidence::Keys(keys) => return keys_item(s, cx, a, keys),
        Evidence::Part(data) => return part_item(s, cx, a, data),
        Evidence::Votes { .. } | Evidence::Proposals { .. } => {}
    }
    let Checked { key_id: kid, slots, staged, named } = match check(&*s, cx, a, ev)? {
        Ok(x) => x,
        Err(r) => return Ok(Err(r)),
    };
    // A block takes one kind-1 item that cites a staged description.
    if staged {
        if *staged_cited {
            return Ok(Err(Reject::new(codes::STAGED_LIMIT)));
        }
        *staged_cited = true;
    }
    let mut days = Vec::with_capacity(slots.len());
    for x in &slots {
        days.push(day_of(cx, *x)?);
    }
    days.sort_unstable();
    days.dedup();
    let votes = matches!(ev, Evidence::Votes { .. });
    let (mut reads, mut writes) = (0u64, 0u64);
    let mut fault_days = Vec::new();
    if votes {
        for d in &days {
            reads += 2;
            let wrote = fault_day_add(s, cx, &named, *d)?;
            if wrote != 0 {
                fault_days.push(*d);
                writes += wrote;
            }
        }
    }
    let safety = votes && class_s(&*s, &days)?;
    let (names, r) = accounts(&*s, cx, a, &kid, days[0])?;
    reads += r + names.len() as u64;
    let mut incidents = Vec::new();
    let latest = days[days.len() - 1];
    for acct in &names {
        if let Some((x, (hr, hw))) = incident_for(s, a, acct, latest, safety)? {
            incidents.push(x);
            reads += hr;
            writes += 1 + hw;
        }
    }
    let mut barred = false;
    if a.rules.fault_exclusion_from == C11_FROM_SECOND {
        reads += 1;
        let (w, r) = bar_key(s, cx, &kid, a.day)?;
        barred = w != 0;
        reads += r;
        writes += w;
    }
    if incidents.is_empty() && !barred && fault_days.is_empty() {
        return Ok(Err(Reject::new(codes::FAULT_RECORDED)));
    }
    // A performance statement at 5.4's read and write prices (8.5).
    let p = Prices::of(&a.rules);
    let work = p.read() * reads + p.commit() * writes;
    Ok(Ok(Done::Fault(Faulted { key_id: kid, slots, incidents, fault_days, class_s: safety, barred, work })))
}

/// A block's FAULTS (8.5), after AUTH: each item in order, its checks
/// against the state the items before it left, then its writes; then, at
/// its end, the staged records whose life has ended (`staged::expire`),
/// in every block, items or none. The first refusal makes the block
/// invalid (`Refused`, `item` its place from 0).
pub fn apply(s: &mut dyn StateWrite, cx: &Cx8<'_>, items: &[Evidence]) -> Result<Result<Section, Refused>, ExecError> {
    let mut b = FaultsBlock::new(cx)?;
    let mut out = Vec::with_capacity(items.len());
    for (i, ev) in items.iter().enumerate() {
        match one(s, cx, &b.at, ev, &mut b.staged_cited)? {
            Ok(f) => out.push(f),
            Err(reject) => {
                let item = u16::try_from(i).map_err(|_| ExecError::Invariant("a FAULTS section past 2^16 items"))?;
                return Ok(Err(Refused { item, reject }));
            }
        }
    }
    let e = b.end(s, cx)?;
    Ok(Ok(Section { items: out, expired: e.entries, expiry_work: e.work }))
}

/// A block's FAULTS as a proposer builds it, an item at a time
/// (`try_item`): the block's slot, the rule values in force there, whether
/// an item it took cites a staged description (a block takes one), and
/// the items taken and their bytes against the section's cap.
pub struct FaultsBlock {
    slot: u64,
    at: At,
    staged_cited: bool,
    items: u16,
    bytes: u64,
}

impl FaultsBlock {
    /// The FAULTS of a block at `cx.slot`, no item taken yet.
    pub fn new(cx: &Cx8<'_>) -> Result<FaultsBlock, ExecError> {
        Ok(FaultsBlock { slot: cx.slot, at: at(cx)?, staged_cited: false, items: 0, bytes: 0 })
    }

    /// Whether `item` fits the section beside the items taken: one more
    /// within FAULTS' `maxItems`, and its length within what is left of
    /// its `maxBytes`, which counts the items' lengths without their
    /// prefixes (2.4's container rule, `sectionCap.5` in 3.2). An item that
    /// does not encode fits nothing. A proposer asks before `try_item` and
    /// skips an item that does not fit: a smaller one may still.
    pub fn fits(&self, item: &Evidence) -> bool {
        cc::encode_fault_item(item).is_ok_and(|x| self.room(x.len() as u64))
    }

    /// Whether one more item of `len` bytes is within the cap.
    fn room(&self, len: u64) -> bool {
        let cap = self.at.rules.section_cap(chain_tx::rules::SECTION_FAULTS);
        self.items < cap.max_items && self.bytes.saturating_add(len) <= u64::from(cap.max_bytes)
    }

    /// Whether a kind-1 item the block took cites a staged description.
    pub fn staged_cited(&self) -> bool {
        self.staged_cited
    }

    /// FAULTS' end, once, after the block's last item: the staged records
    /// whose life has ended go (`staged::expire`), as at `apply`'s end.
    /// Returns how many, and the walk's work.
    pub fn end(self, s: &mut dyn StateWrite, cx: &Cx8<'_>) -> Result<Expired, ExecError> {
        if cx.slot != self.slot {
            return Err(ExecError::Invariant("a FAULTS end at another block's slot"));
        }
        let entries = staged::expire(s, cx.slot)?;
        let work = chain_tx::work::faults_expiry_work_at(self.at.rules.prices().faults(), u64::from(entries));
        Ok(Expired { entries, work })
    }
}

/// One FAULTS item tried at the next place of a block being built (8.5):
/// its checks against the state the items taken before it left, then its
/// writes, as `apply` runs it, on an overlay over `s`. Passed, its writes
/// go into `s` and the block has taken it. Refused, `s` and `b` are as they
/// were, so the proposer skips it and tries the next. Items tried in order
/// and then `FaultsBlock::end` give what `apply` gives on the items taken:
/// each one's outcome and work, and the same writes.
///
/// The items taken stay within the section's cap, which `apply` leaves to
/// the frame (2.4). An item a rule refuses gets the refusal `apply` gives,
/// cap or not. An item that passes but would take the section past
/// FAULTS' `maxItems` or `maxBytes`, or that does not encode, is the
/// proposer's error, since it asks `FaultsBlock::fits` first: it stops
/// with `ExecError::Invariant`, `s` and `b` as they were, never a block
/// that breaks the container rule. The cap is checked after the item's own
/// checks and writes, so a kind-3 item tried past it has already named its
/// keys to `Bls::keep_foreign`; that keeps nothing, and the next sync
/// drops what the head does not hold (`points::sync`).
pub fn try_item(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    b: &mut FaultsBlock,
    item: &Evidence,
) -> Result<Result<Done, Reject>, ExecError> {
    if cx.slot != b.slot {
        return Err(ExecError::Invariant("a FAULTS item tried at another block's slot"));
    }
    let len = cc::encode_fault_item(item).ok().map(|x| x.len() as u64);
    let room = len.is_some_and(|n| b.room(n));
    let mut cited = b.staged_cited;
    let out = kept_if_passed(s, |o| {
        let out = one(o, cx, &b.at, item, &mut cited)?;
        if out.is_ok() && !room {
            return Err(ExecError::Invariant("a FAULTS item past the section's maxItems or maxBytes"));
        }
        Ok(out)
    })?;
    if let (Ok(_), Some(n)) = (&out, len) {
        b.staged_cited = cited;
        b.items += 1;
        b.bytes += n;
    }
    Ok(out)
}

/// `run` on an overlay over `s`; its writes go into `s` only when it
/// passes.
fn kept_if_passed<T>(
    s: &mut dyn StateWrite,
    run: impl FnOnce(&mut dyn StateWrite) -> Result<Result<T, Reject>, ExecError>,
) -> Result<Result<T, Reject>, ExecError> {
    let mut o = Overlay::new(&*s);
    let out = run(&mut o)?;
    if out.is_err() {
        return Ok(out);
    }
    for (k, v) in o.into_diff() {
        match v {
            Some(v) => s.set(&k, v),
            None => s.delete(&k),
        }
        .map_err(|e| ExecError::State(e.into()))?;
    }
    Ok(out)
}

/// One unit of class S's raise: the day, the key's roster index and id,
/// each account's incident, whether it barred the key, and its work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaiseUnit {
    pub day: u32,
    pub index: u32,
    pub key_id: B32,
    pub incidents: Vec<IncidentDone>,
    pub barred: bool,
    pub work: u64,
}

/// 8.5's raise, system work after the settle's chunks, within `budget`:
/// one key a unit, ascending by roster index, from `FaultDay[day].bits`
/// from `FaultRaise.next`. A unit names the key's accounts at its block as
/// a fault of that day would, and gives each a class-S incident, opening
/// or raising; under (c) it bars the key. A day whose bits are done is
/// raised, and FaultRaise takes the lowest held day still pending, or
/// goes; that step costs nothing. The block's first unit always runs, and
/// another only while the work is below the budget. Returns the work and
/// the units.
pub fn raise(s: &mut dyn StateWrite, cx: &Cx8<'_>, budget: u64) -> Result<(u64, Vec<RaiseUnit>), ExecError> {
    let a = at(cx)?;
    let mut units = Vec::new();
    let mut used = 0u64;
    loop {
        if !records::exists(&*s, &keys::fault_raise())? || (!units.is_empty() && used >= budget) {
            break;
        }
        let fr = typed::get::<FaultRaise, _>(&*s, &keys::fault_raise())?;
        let d = fr.day;
        let fk = keys::fault_day(d);
        let fd = typed::get_present::<FaultDay, _>(&*s, &fk, "a raise of a day with no FaultDay")?;
        let n = cx.rosters.len(d)?;
        let mut i = fr.next;
        while i < n && !cc::participates(&fd.bits, i) {
            i += 1;
        }
        if i >= n {
            typed::put(s, &fk, &FaultDay { safety: SAFETY_RAISED, ..fd })?;
            // The lowest held day still pending.
            let oldest = roster::scan(&*s)?.oldest_roster;
            let mut next = None;
            for x in oldest..=a.day {
                let k = keys::fault_day(x);
                if records::exists(&*s, &k)? && typed::get::<FaultDay, _>(&*s, &k)?.safety == SAFETY_RAISING {
                    next = Some(x);
                    break;
                }
            }
            match next {
                Some(x) => typed::put(s, &keys::fault_raise(), &FaultRaise { day: x, next: 0 })?,
                None => records::remove(s, &keys::fault_raise())?,
            }
            continue;
        }
        let kid = cx.rosters.entry(d, i)?.key_id;
        let (names, r) = accounts(&*s, cx, &a, &kid, d)?;
        let mut reads = r + names.len() as u64;
        // FaultRaise.next.
        let mut writes = 1u64;
        let mut incidents = Vec::new();
        for acct in &names {
            if let Some((x, (hr, hw))) = incident_for(s, &a, acct, d, true)? {
                incidents.push(x);
                reads += hr;
                writes += 1 + hw;
            }
        }
        let mut barred = false;
        if a.rules.fault_exclusion_from == C11_FROM_SECOND {
            reads += 1;
            let (w, r) = bar_key(s, cx, &kid, a.day)?;
            barred = w != 0;
            reads += r;
            writes += w;
        }
        typed::put(s, &keys::fault_raise(), &FaultRaise { day: d, next: i + 1 })?;
        // A consensus price (5.1): its writes at `raise_write`, 0 under
        // rule version 1's write rule (5.4).
        let p = Prices::of(&a.rules);
        let work = p.raise_unit() + p.raise_read() * reads + p.raise_write() * writes;
        used += work;
        units.push(RaiseUnit { day: d, index: i, key_id: kid, incidents, barred, work });
    }
    Ok((used, units))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::committees;
    use crate::consensus::fixture::{mark, roster, sched, state, Marked, Store, N0, NID, ROOT};
    use crate::settle::EveryHolder;
    use crate::typed::{AddressBinding, CandidateAt, Incident, KeyAuthAt, RosterScan};
    use chain_state::State;
    use chain_tx::consensus::ChainCheckpoint;

    fn with<T>(slot: u64, s: &State, f: impl FnOnce(&Cx8<'_>, &State) -> T) -> T {
        let (sc, r) = (sched(2), roster());
        f(
            &Cx8 {
                slot,
                parent_slot: slot - 1,
                parent_root: [0; 32],
                sched: &sc,
                names: &EveryHolder,
                bls: &Marked,
                rosters: &r,
            },
            s,
        )
    }

    /// A double vote by roster index `i` for its slot of epoch 1 (slot 2
    /// or 3, day N0): two heads, the key alone the signer list, by its
    /// roster index (8.5's EvidenceVote).
    fn double(s: &State, i: u32) -> Evidence {
        with(4, s, |cx, s| {
            let slot = [2u64, 3]
                .into_iter()
                .find(|&slot| committees::of_slot(s, cx, slot).unwrap().members.iter().any(|m| m.contains(&i)))
                .expect("in a committee of epoch 1");
            let e = slot / 2;
            let item = |head: u8| {
                let vote = ChainVote {
                    slot,
                    head: [head; 32],
                    source: ChainCheckpoint { epoch: 0, root: [0; 32] },
                    target: ChainCheckpoint { epoch: e, root: [0xC0 + e as u8; 32] },
                    roster_root: ROOT,
                };
                EvidenceVote {
                    vote,
                    signature: mark(&vote.digest(&NID), 1),
                    parts: Vec::new(),
                    desc: Description::of(roster().0.len() as u32, &[(i, 1)], &[]).unwrap(),
                }
            };
            Evidence::Votes { key_id: [i as u8 + 1; 32], a: Box::new(item(1)), b: Box::new(item(2)) }
        })
    }

    #[test]
    fn a_key_outside_x_weighs_nothing_on_its_fault_day() {
        // 8.5: a vote fault sets the key's bit in its day's FaultDay; an
        // entry outside X, first-day (key 1) or dormant (key 4), weighs
        // nothing, its votes counting for no checkpoint (fix8c), and class
        // S is past a third of W - F.
        let mut s = state();
        let sc = sched(2);
        let r = crate::consensus::fixture::Day(
            roster()
                .0
                .into_iter()
                .map(|e| RosterEntry {
                    first: e.key_id == [1; 32],
                    active: ![[1; 32], [4; 32]].contains(&e.key_id),
                    ..e
                })
                .collect(),
        );
        let k = keys::roster(N0);
        let rec = typed::get::<Roster, _>(&s, &k).unwrap();
        typed::put(&mut s, &k, &Roster { f: 10, ..rec }).unwrap();
        let cx = Cx8 {
            slot: 4,
            parent_slot: 3,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        };
        assert_eq!(fault_day_add(&mut s, &cx, &[[1; 32]], N0).unwrap(), 1);
        let fd = typed::get::<FaultDay, _>(&s, &keys::fault_day(N0)).unwrap();
        assert_eq!((fd.weight, fd.bits[0] & 1), (0, 1), "the bit, and no weight");
        fault_day_add(&mut s, &cx, &[[4; 32]], N0).unwrap();
        assert_eq!(typed::get::<FaultDay, _>(&s, &keys::fault_day(N0)).unwrap().weight, 0, "a dormant key");
        fault_day_add(&mut s, &cx, &[[2; 32]], N0).unwrap();
        assert_eq!(typed::get::<FaultDay, _>(&s, &keys::fault_day(N0)).unwrap().weight, 11);
        // W - F is 176: 59 is past a third of it (3 x 59 = 177), where W's
        // 186 would need 63.
        let mut t = s.copy_full();
        let fd = typed::get::<FaultDay, _>(&t, &keys::fault_day(N0)).unwrap();
        typed::put(&mut t, &keys::fault_day(N0), &FaultDay { weight: 59 - 12, ..fd }).unwrap();
        fault_day_add(&mut t, &cx, &[[3; 32]], N0).unwrap();
        assert_eq!(typed::get::<FaultDay, _>(&t, &keys::fault_day(N0)).unwrap().safety, SAFETY_RAISING);
    }

    /// A proposer's FAULTS stay within the section's cap (2.4, 3.2's
    /// `sectionCap.5`). By bytes: two parts that leave 10 bytes, then a
    /// part one byte too long does not fit and try_item stops on it with
    /// the block as it was, and one that takes the 10 exactly fits. By
    /// items: `maxItems` small parts, then one more does not fit. An item a
    /// rule refuses keeps its refusal and takes no room. An idle block's
    /// walk is reported at three reads and a write (`Expired`'s doc).
    /// Mutants: no cap in try_item; the cap checked before the item's own
    /// checks; the bytes not counted; the items not counted; maxBytes
    /// itself refused.
    #[test]
    fn a_proposers_faults_stay_within_the_cap() {
        let s = state();
        let part = |n: u64, b: u8| Evidence::Part(vec![b; n as usize]);
        let len = |e: &Evidence| cc::encode_fault_item(e).unwrap().len() as u64;
        let fixed = len(&part(1, 0)) - 1;
        assert_eq!(fixed, cc::PART_FIXED);
        with(4, &s, |cx, s| {
            let cap = cx.sched.rules_at(4).unwrap().section_cap(chain_tx::rules::SECTION_FAULTS);
            let max = u64::from(cap.max_bytes);
            assert!(cap.max_items >= 3, "{cap:?}");
            let mut o = chain_state::Overlay::new(s);
            let mut b = FaultsBlock::new(cx).unwrap();
            let half = (max - 10) / 2 - fixed;
            for (n, byte) in [(half, 1u8), (max - 10 - (half + fixed) - fixed, 2)] {
                let it = part(n, byte);
                assert!(b.fits(&it));
                assert!(try_item(&mut o, cx, &mut b, &it).unwrap().is_ok());
            }
            assert_eq!((b.items, b.bytes), (2, max - 10));
            let long = part(10 - fixed + 1, 3);
            assert!(!b.fits(&long), "one byte past maxBytes");
            let before = o.diff().clone();
            assert!(matches!(try_item(&mut o, cx, &mut b, &long), Err(ExecError::Invariant(_))));
            assert_eq!((o.diff(), b.items, b.bytes), (&before, 2, max - 10), "the block as it was");
            let exact = part(10 - fixed, 4);
            assert!(b.fits(&exact));
            assert!(try_item(&mut o, cx, &mut b, &exact).unwrap().is_ok());
            assert_eq!(b.bytes, max, "maxBytes exactly");
            // By items, in a block of its own.
            let mut o = chain_state::Overlay::new(s);
            let mut b = FaultsBlock::new(cx).unwrap();
            for i in 0..cap.max_items {
                let it = part(1, 10 + i as u8);
                assert!(b.fits(&it), "item {i}");
                assert!(try_item(&mut o, cx, &mut b, &it).unwrap().is_ok());
            }
            let more = part(1, 200);
            assert!(!b.fits(&more), "one item past maxItems");
            assert!(matches!(try_item(&mut o, cx, &mut b, &more), Err(ExecError::Invariant(_))));
            assert_eq!(b.items, cap.max_items);
            // A full block: a part already staged keeps apply's refusal
            // (0x2C24), not the cap's error.
            let held = part(1, 10);
            assert_eq!(
                try_item(&mut o, cx, &mut b, &held).unwrap().map_err(|r| r.code),
                Err(chain_tx::codes::STAGED_HELD)
            );
            // A kind-3 item of no keys, refused by its form, takes no room.
            let mut o = chain_state::Overlay::new(s);
            let mut b = FaultsBlock::new(cx).unwrap();
            assert!(try_item(&mut o, cx, &mut b, &Evidence::Keys(vec![])).unwrap().is_err());
            assert_eq!((b.items, b.bytes), (0, 0), "a refused item takes no room");
            // An idle block: no item, nothing expired.
            let e = b.end(&mut o, cx).unwrap();
            let prices = cx.sched.rules_at(4).unwrap().prices();
            let p = prices.faults();
            assert_eq!((e.entries, e.work), (0, 3 * p.read() + p.write()));
        });
        let idle = |r: chain_tx::rules::Rules| chain_tx::work::faults_expiry_work_at(r.prices().faults(), 0);
        assert_eq!(idle(chain_tx::rules::Rules::v1(NID)), 18_000, "rule version 1");
        assert_eq!(idle(chain_tx::rules::Rules::with_later_ops(NID)), 7_900, "[L]");
    }

    fn run(s: &mut State, slot: u64, ev: &[Evidence]) -> Result<Vec<Faulted>, Refused> {
        run_section(s, slot, ev).map(|x| x.faults())
    }

    fn run_section(s: &mut State, slot: u64, ev: &[Evidence]) -> Result<Section, Refused> {
        let (sc, r) = (sched(2), roster());
        let cx = Cx8 {
            slot,
            parent_slot: slot - 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        };
        let mut o = chain_state::Overlay::new(&*s);
        let out = apply(&mut o, &cx, ev).unwrap();
        let d = o.into_diff();
        if out.is_ok() {
            s.apply(&d).unwrap();
        }
        out
    }

    fn account(i: u32) -> B32 {
        [100 + i as u8 / 2; 32]
    }

    fn incident(s: &State, a: &B32) -> Incident {
        typed::get::<Incident, _>(s, &keys::incident(a)).unwrap()
    }

    #[test]
    fn a_day_past_a_third_is_class_s_and_its_raise_reaches_earlier_incidents() {
        // The fixture's W is 186. Roster indices 11, 9, 7 and 5, of four
        // accounts, weights 21, 19, 17 and 15, double vote on day N0, one
        // item a block: 57 stays under a third, 72 crosses it (3 x 72 >
        // 186). The first three open step 1; the fourth, class S, opens at
        // step 3, and FaultRaise starts. The raise, one unit a block, raises
        // the first three accounts' incidents to step 3 and leaves the
        // fourth's as it is.
        let mut s = state();
        let mut slot = 4;
        let mut opened = Vec::new();
        for i in [11u32, 9, 7, 5] {
            let ev = double(&s, i);
            let got = run(&mut s, slot, &[ev]).unwrap();
            opened.push((got[0].class_s, got[0].incidents[0].step));
            slot += 1;
        }
        assert_eq!(opened, vec![(false, 1), (false, 1), (false, 1), (true, 3)]);
        let fd = typed::get::<FaultDay, _>(&s, &keys::fault_day(N0)).unwrap();
        assert_eq!((fd.weight, fd.safety), (72, SAFETY_RAISING));
        assert_eq!(typed::get::<FaultRaise, _>(&s, &keys::fault_raise()).unwrap(), FaultRaise { day: N0, next: 0 });
        // The raise: units at indices 5, 7, 9 and 11, one a block under a
        // budget of 1; then the day is raised and FaultRaise goes.
        let mut raised = Vec::new();
        for _ in 0..5 {
            let (sc, r) = (sched(2), roster());
            let cx = Cx8 {
                slot,
                parent_slot: slot - 1,
                parent_root: [0; 32],
                sched: &sc,
                names: &EveryHolder,
                bls: &Marked,
                rosters: &r,
            };
            let (_, units) = raise(&mut s, &cx, 1).unwrap();
            raised.extend(
                units.iter().map(|u| (u.index, u.incidents.iter().map(|x| (x.raised, x.step)).collect::<Vec<_>>())),
            );
            slot += 1;
        }
        assert_eq!(raised, vec![(5, vec![]), (7, vec![(true, 3)]), (9, vec![(true, 3)]), (11, vec![(true, 3)])]);
        assert_eq!(typed::get::<FaultDay, _>(&s, &keys::fault_day(N0)).unwrap().safety, SAFETY_RAISED);
        assert!(!records::exists(&s, &keys::fault_raise()).unwrap());
        for i in [11u32, 9, 7, 5] {
            let x = incident(&s, &account(i));
            assert_eq!(
                (x.step, x.from_day, x.to_day, x.excluded_until_day),
                (3, N0 + 1, N0 + 1461, N0 + 1461),
                "key {i}"
            );
        }
        // The same fault again: recorded already.
        let ev = double(&s, 11);
        assert_eq!(run(&mut s, slot, &[ev]).unwrap_err().reject, Reject::new(codes::FAULT_RECORDED));
    }

    #[test]
    fn exactly_a_third_is_not_class_s_and_the_margin_joins() {
        // 3 x 62 = 186, the fixture's W: weights 21, 19, 12 and 10 make no
        // class S; one more key does. A fault whose latest day is within
        // marginDays of the account's last exclusion joins it: it opens
        // nothing, though it still sets the key's FaultDay bit.
        let mut s = state();
        let mut slot = 4;
        for i in [11u32, 9, 2, 0] {
            let ev = double(&s, i);
            run(&mut s, slot, &[ev]).unwrap();
            slot += 1;
        }
        let fd = typed::get::<FaultDay, _>(&s, &keys::fault_day(N0)).unwrap();
        assert_eq!((fd.weight, fd.safety), (62, SAFETY_NONE));
        assert!(!records::exists(&s, &keys::fault_raise()).unwrap());
        let ev = double(&s, 1);
        let got = run(&mut s, slot, &[ev]).unwrap();
        assert!(got[0].class_s);
        // The margin: an exclusion that ended on N0 - 7, its last incident
        // before, and a fault of day N0 joins.
        let mut s = state();
        let rec = Incident { excluded_until_day: N0 - 7, last_incident_day: N0 - 36, ..Incident::default() };
        typed::put(&mut s, &keys::incident(&account(11)), &rec).unwrap();
        let got = run(&mut s, 4, &[double(&state(), 11)]).unwrap();
        assert!(got[0].incidents.is_empty() && got[0].fault_days == vec![N0]);
        assert_eq!(incident(&s, &account(11)), rec);
        // A day later it would open its own.
        let mut s = state();
        let rec = Incident { excluded_until_day: N0 - 8, last_incident_day: N0 - 37, ..Incident::default() };
        typed::put(&mut s, &keys::incident(&account(11)), &rec).unwrap();
        let got = run(&mut s, 4, &[double(&state(), 11)]).unwrap();
        assert_eq!(got[0].incidents.len(), 1);
    }

    #[test]
    fn the_system_work_runs_the_raise_after_the_settle() {
        // system::run with section 8's context: the raise of day N0, its
        // four keys within the system budget in one block.
        let mut s = state();
        for (slot, i) in [(4, 11u32), (5, 9), (6, 7), (7, 5)] {
            let ev = double(&s, i);
            run(&mut s, slot, &[ev]).unwrap();
        }
        let (sc, r) = (sched(2), roster());
        let cx = Cx8 {
            slot: 8,
            parent_slot: 7,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        };
        let params = crate::params::Params::new(sc.rules_at(8).unwrap().clone());
        let held = crate::tdh::HeldLists::new();
        let time_ms = sc.slot_start_ms(8).unwrap();
        let env = crate::params::Env {
            block: crate::params::Block { height: 9, time_ms },
            params: &params,
            tdh: &held,
            entry_ordinal: &crate::EntryOrdinal::new(),
        };
        let ran = crate::system::run(&mut s, &env, &cx).unwrap();
        assert_eq!(ran.raise.iter().map(|u| u.index).collect::<Vec<_>>(), vec![5, 7, 9, 11]);
        assert_eq!(ran.raise_work, ran.raise.iter().map(|u| u.work).sum::<u64>());
        assert_eq!(typed::get::<FaultDay, _>(&s, &keys::fault_day(N0)).unwrap().safety, SAFETY_RAISED);
        assert!(!records::exists(&s, &keys::fault_raise()).unwrap());
    }

    #[test]
    fn the_checks_in_order() {
        let s = state();
        let ev = double(&s, 11);
        let Evidence::Votes { key_id, a, b } = ev.clone() else { unreachable!() };
        let refuse = |ev: Evidence, slot: u64| run(&mut s.copy_full(), slot, &[ev]).unwrap_err().reject;
        // 1: the window, a's slot then b's.
        assert_eq!(refuse(ev.clone(), 2), Reject::field(codes::EVIDENCE_TOO_OLD, 2, 0), "a vote of the block's slot");
        assert_eq!(
            refuse(ev.clone(), 24),
            Reject::field(codes::EVIDENCE_TOO_OLD, 2, 0),
            "day N0 + 6: past faultWindowDays"
        );
        let mut late = b.clone();
        late.vote.slot = 4;
        assert_eq!(
            refuse(Evidence::Votes { key_id, a: a.clone(), b: late }, 4),
            Reject::field(codes::EVIDENCE_TOO_OLD, 3, 0)
        );
        // 2: 8.3's check 3, a's first, then the description over the
        // day's 12 keys: the bitmap's 2 bytes with no bit at 12 or above
        // and a bit set; `above` counts ascending, on set bits, at least
        // 2, with their place from 1; a foreign key held, off the day's
        // roster list (keys 1 to 12), its place after `above`'s. A staged vote
        // carries nothing inline (0x2C23) and every part it cites is held
        // (0x2C25). The roster root is not compared: a vote naming
        // another fork's root, signed, is evidence.
        let weight = |d: &Description| {
            let ones = (0..8 * d.bits.len() as u32).filter(|i| cc::participates(&d.bits, *i)).count() as u32;
            ones + d.above.iter().map(|x| u32::from(x.count) - 1).sum::<u32>()
        };
        let with = |f: &dyn Fn(&mut EvidenceVote)| {
            let mut x = (*a).clone();
            f(&mut x);
            x.signature = mark(&x.vote.digest(&NID), weight(&x.desc));
            Box::new(x)
        };
        let ev = |x: Box<EvidenceVote>| Evidence::Votes { key_id, a: x, b: b.clone() };
        let counts = |j| Reject::field(codes::VOTE_COUNTS, 2, j);
        let other_epoch = with(&|x| x.vote.target.epoch += 1);
        assert_eq!(refuse(ev(other_epoch), 4), Reject::field(codes::VOTE_CHECKPOINTS, 2, 0));
        assert_eq!(refuse(ev(with(&|x| x.desc = Description::of(12, &[], &[]).unwrap())), 4), counts(0), "no signer");
        assert_eq!(refuse(ev(with(&|x| x.desc.bits = vec![0, 0x18])), 4), counts(0), "a bit at 12");
        assert_eq!(refuse(ev(with(&|x| x.desc.bits = vec![0, 8, 0])), 4), counts(0), "a third byte");
        assert_eq!(refuse(ev(with(&|x| x.desc.bits = vec![0])), 4), counts(0), "one byte for 12 keys");
        let rc = |index, count| chain_tx::consensus::RosterCount { index, count };
        let two = |x: &mut EvidenceVote| x.desc = Description::of(12, &[(3, 1), (11, 1)], &[]).unwrap();
        let unordered = with(&|x| {
            two(x);
            x.desc.above = vec![rc(11, 2), rc(3, 2)];
        });
        assert_eq!(refuse(ev(unordered), 4), counts(2), "above ascending");
        let unset = with(&|x| x.desc.above = vec![rc(5, 2)]);
        assert_eq!(refuse(ev(unset), 4), counts(1), "above on a set bit");
        assert_eq!(refuse(ev(with(&|x| x.desc.above = vec![rc(11, 1)])), 4), counts(1), "above at least 2");
        let fc = |n: u8, count| chain_tx::consensus::ForeignCount { key_id: [n; 32], count };
        let foreign = with(&|x| {
            two(x);
            x.desc.above = vec![rc(11, 2)];
            x.desc.foreign = vec![fc(0x29, 1)];
        });
        assert_eq!(refuse(ev(foreign), 4), counts(2), "a foreign key not held, after above's place");
        let staged = with(&|x| x.parts = vec![[7; 32]]);
        assert_eq!(refuse(ev(staged), 4), Reject::field(codes::STAGED_FORM, 2, 0), "staged with an inline description");
        let staged = with(&|x| {
            x.parts = vec![[7; 32]];
            x.desc = Description::default();
        });
        assert_eq!(refuse(ev(staged), 4), Reject::field(codes::DESC_INCOMPLETE, 2, 0), "a part not held");
        // Foreign keys held (kind 3's records), off the roster list, named
        // out of keyId order: 0x2C08 at the second's place.
        let mut held = s.copy_full();
        for k in [0x29u8, 0x2A] {
            staged::put_foreign_key(&mut held, &[k; 32], &[k; 48], 2).unwrap();
        }
        let out_of_order = with(&|x| x.desc.foreign = vec![fc(0x2A, 1), fc(0x29, 1)]);
        let got = run(&mut held.copy_full(), 4, &[ev(out_of_order)]).unwrap_err().reject;
        assert_eq!(got, counts(2), "foreign keys ascending");
        let fork = with(&|x| x.vote.roster_root = [1; 32]);
        assert!(run(&mut s.copy_full(), 4, &[ev(fork)]).is_ok(), "another fork's roster root");
        // 3: another key.
        assert_eq!(
            refuse(Evidence::Votes { key_id: [1; 32], a: a.clone(), b: b.clone() }, 4),
            Reject::field(codes::NOT_IN_ROSTER, 1, 0)
        );
        // 4: the same vote twice, or two votes of different epochs neither
        // surrounding the other.
        assert_eq!(
            refuse(Evidence::Votes { key_id, a: a.clone(), b: a.clone() }, 4),
            Reject::new(codes::NOT_CONFLICTING)
        );
        // 5: b's signature.
        let mut unsigned = b.clone();
        unsigned.signature[0] ^= 1;
        assert_eq!(refuse(Evidence::Votes { key_id, a, b: unsigned }, 4), Reject::field(codes::VOTE_SIGNATURE, 3, 0));
    }

    #[test]
    fn a_descriptions_signers_are_at_most_the_seats_at_its_votes_slot() {
        // 8.5 check 2's bound: 1 to `seats` signers, a slot's committees
        // on any fork, ceil(maxRosterKeys / slotsPerEpoch), under the rule
        // values in force at the vote's slot, not the block's. An entry
        // from slot 4 lowers maxRosterKeys to 2, so seats to 1: a vote of
        // slot 3 with two signers passes under slot 3's values, and one of
        // slot 4 fails 0x2C08.
        use chain_tx::schedule::{Entry, Schedule};
        let s = state();
        let base = sched(2).rules_at(0).unwrap().clone();
        let small = chain_tx::rules::Rules { max_roster_keys: 2, ..base.clone() };
        assert_eq!((base.seats() >= 2, small.seats()), (true, 1));
        let t0 = u64::from(N0) * chain_tx::rules::DAY_MS;
        let slot_ms = u64::from(base.slot_ms);
        let sc = Schedule::new_l(
            vec![Entry::new(1, base.params(), 0, t0), Entry::new(1, small.params(), 4, t0 + 4 * slot_ms)],
            NID,
        );
        let r = roster();
        let cx = Cx8 {
            slot: 5,
            parent_slot: 4,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        };
        let desc = Description::of(12, &[(3, 1), (11, 1)], &[]).unwrap();
        let vote = |slot: u64| ChainVote {
            slot,
            head: [1; 32],
            source: ChainCheckpoint { epoch: 0, root: [0; 32] },
            target: ChainCheckpoint { epoch: slot / 2, root: [0xC0; 32] },
            roster_root: ROOT,
        };
        let held = held_foreign_key(&s, &cx);
        assert!(evidence_signers(&s, &cx, 2, &vote(3), &desc, &held).unwrap().is_ok(), "seats at slot 3's values");
        let refused = evidence_signers(&s, &cx, 2, &vote(4), &desc, &held).unwrap().err();
        assert_eq!(refused, Some(Reject::field(codes::VOTE_COUNTS, 2, 0)), "one seat at slot 4's");
        let one = Description::of(12, &[(3, 1)], &[]).unwrap();
        assert!(evidence_signers(&s, &cx, 2, &vote(4), &one, &held).unwrap().is_ok(), "one signer in one seat");
    }

    #[test]
    fn a_key_on_the_votes_days_roster_list_is_never_foreign() {
        // 8.5 check 2 (F3): a foreign entry whose keyId
        // is on the roster list of the vote's day, the list its bits index,
        // fails 0x2C08 at its place, though held as a ForeignKey; the list
        // is the vote's day's, not the block's. Day N0's list holds key 1
        // ([1; 32]); day N0 + 1's holds `k` in its place. A vote of slot 3,
        // day N0, in a block of slot 5, day N0 + 1, can't name key 1 as
        // foreign, and can name `k`. A day without a Roster record has no
        // list to read, as a node holds none (`len` fails).
        use crate::consensus::RosterLists;
        use std::collections::BTreeMap;
        struct ByDay(BTreeMap<u32, Vec<RosterEntry>>);
        impl RosterLists for ByDay {
            fn len(&self, day: u32) -> Result<u32, ExecError> {
                self.0.get(&day).map(|l| l.len() as u32).ok_or(ExecError::Invariant("no list of the day"))
            }
            fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
                self.0.get(&day).and_then(|l| l.get(i as usize)).copied().ok_or(ExecError::Invariant("no entry"))
            }
        }
        let mut k = [1u8; 32];
        k[31] = 0xEE;
        let mut next = roster().0;
        next[0].key_id = k;
        let r = ByDay(BTreeMap::from([(N0, roster().0), (N0 + 1, next)]));
        let (one, twelve, off) = ([1u8; 32], [12u8; 32], [0x40u8; 32]);
        let mut s = state();
        for key in [one, k, twelve, off] {
            staged::put_foreign_key(&mut s, &key, &[0x77; 48], 2).unwrap();
        }
        let sc = sched(2);
        let cx = Cx8 {
            slot: 5,
            parent_slot: 4,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        };
        assert_eq!((day_of(&cx, 3).unwrap(), day_of(&cx, cx.slot).unwrap()), (N0, N0 + 1));
        let vote = ChainVote {
            slot: 3,
            head: [1; 32],
            source: ChainCheckpoint { epoch: 0, root: [0; 32] },
            target: ChainCheckpoint { epoch: 1, root: [0xC1; 32] },
            roster_root: ROOT,
        };
        let held = held_foreign_key(&s, &cx);
        let foreign = |signers: &[(u32, u16)], foreign: &[(B32, u16)]| {
            let d = Description::of(12, signers, foreign).unwrap();
            evidence_signers(&s, &cx, 2, &vote, &d, &held).unwrap().map(|x| x.foreign.len())
        };
        let counts = |j| Err(Reject::field(codes::VOTE_COUNTS, 2, j));
        assert_eq!(foreign(&[(3, 1)], &[(one, 1)]), counts(1), "key 1, on day N0's list");
        assert_eq!(foreign(&[(0, 1)], &[(one, 1)]), counts(1), "key 1 by its bit and as foreign");
        assert_eq!(foreign(&[(3, 1)], &[(k, 1)]), Ok(1), "k, on day N0 + 1's list alone");
        assert_eq!(foreign(&[(3, 1)], &[(off, 1)]), Ok(1), "a key on neither list");
        assert_eq!(foreign(&[], &[(k, 1), (off, 2)]), Ok(2), "foreign keys alone, off the list");
        assert_eq!(
            foreign(&[(3, 2)], &[(k, 1), (twelve, 1), (off, 1)]),
            counts(3),
            "key 12 at its place, after above's and k's"
        );
        // Day N0 + 2 has no Roster record: no bit, foreign keys alone.
        let late = ChainVote { slot: 9, target: ChainCheckpoint { epoch: 4, root: [0xC4; 32] }, ..vote };
        assert_eq!(day_of(&cx, late.slot).unwrap(), N0 + 2);
        let d = Description::of(0, &[], &[(one, 1), (k, 1)]).unwrap();
        let got = evidence_signers(&s, &cx, 2, &late, &d, &held).unwrap().map(|x| x.foreign.len());
        assert_eq!(got, Ok(2), "a vote of a day with no roster list");
    }

    #[test]
    fn faults_end_takes_the_staged_records_past_their_life() {
        // 8.5: at FAULTS' end, in every block, items or none, the staged
        // records whose 1,024-slot life has ended go, oldest first
        // (`staged::expire`). A part written at slot 2 lives through slot
        // 1,025.
        let mut s = state();
        staged::put_part(&mut s, &[7; 32], &[1, 2, 3], 2).unwrap();
        let last = 2 + staged::LIFE_SLOTS - 1;
        assert_eq!(run_section(&mut s, last, &[]).unwrap().expired, 0, "live through its last slot");
        assert!(staged::part(&s, &[7; 32], last).unwrap().is_some());
        assert_eq!(run_section(&mut s, last + 1, &[]).unwrap().expired, 1, "gone at FAULTS' end");
        assert!(!records::exists(&s, &keys::evidence_part(&[7; 32])).unwrap());
    }

    #[test]
    fn a_proposal_of_a_day_with_no_roster_record_is_not_in_roster() {
        // 8.5's check 4 for kind 2, on a chain's lists (`slot::Committed`):
        // the proposer's key in its slot's day's roster. A day of the
        // window whose Roster record is gone refuses the item 0x2C01,
        // field 1, as kind 1 refuses its signers, and never stops the
        // block. The fixture holds the records of N0 and N0 + 1.
        let s = state();
        let mut store = Store::default();
        for day in [N0, N0 + 1] {
            store.0.insert((day, ROOT), roster().0);
        }
        let header = |slot: u64, body: u8| {
            let mut h = SignedBlockHeader {
                network_id: NID,
                rule_version: 1,
                slot,
                height: 1,
                parent_root: [0; 32],
                proposer_key_id: [12; 32],
                randao_reveal: [0; 96],
                state_commitment: [0; 32],
                body_root: [body; 32],
                results_root: [0; 32],
                body_bytes: 0,
                body_encoding: 0,
                resources: vec![],
                signature: [0; 96],
            };
            h.signature = mark(&h.proposal_digest(&NID), 1);
            h.encode()
        };
        let sc = sched(2);
        let at = |block: u64, proposal: u64| {
            let committed = crate::consensus::slot::Committed::new(&s, &store);
            let cx = Cx8 {
                slot: block,
                parent_slot: block - 1,
                parent_root: [0; 32],
                sched: &sc,
                names: &EveryHolder,
                bls: &Marked,
                rosters: &committed,
            };
            let ev = Evidence::Proposals { a: header(proposal, 1), b: header(proposal, 2) };
            apply(&mut chain_state::Overlay::new(&s), &cx, &[ev]).map(|r| r.map(|_| ()).map_err(|r| r.reject))
        };
        assert_eq!(at(9, 4), Ok(Ok(())), "day N0 + 1's proposer, in its roster");
        assert_eq!(at(9, 8), Ok(Err(Reject::field(codes::NOT_IN_ROSTER, 1, 0))), "day N0 + 2 has no record");
    }

    #[test]
    fn conflicts_are_double_and_surround_votes() {
        let v = |s: u64, t: u64| ChainVote {
            slot: 1,
            head: [0; 32],
            source: ChainCheckpoint { epoch: s, root: [0; 32] },
            target: ChainCheckpoint { epoch: t, root: [0; 32] },
            roster_root: [0; 32],
        };
        assert!(!conflicting(&v(1, 3), &v(1, 3)), "one vote");
        assert!(conflicting(&v(1, 3), &v(2, 3)), "a double vote");
        assert!(conflicting(&v(1, 4), &v(2, 3)) && conflicting(&v(2, 3), &v(1, 4)), "a surround, either way");
        assert!(!conflicting(&v(1, 3), &v(2, 4)), "neither");
        assert!(!conflicting(&v(1, 3), &v(1, 4)), "one source");
    }

    #[test]
    fn whose_fault_through_bindings_merges_and_keydays() {
        // Key 12's KeyAuth names address account A, whose wallet is bound to
        // P, which merged into R, which merged into T, which merged into U:
        // the fault names the roster's account, A, P, R and T, the merges
        // two steps at most, ascending.
        let mut s = state();
        let a = account(11);
        let w = [0xA7; 20];
        let addr = chain_tx::hash::address_word(&w);
        let ka = KeyAuth { account: addr, status: KeyAuth::NAMED, share: 1, ..KeyAuth::default() };
        typed::put(&mut s, &keys::key_auth(&[12; 32]), &ka).unwrap();
        let (p, r, t, u) = ([0x51; 32], [0x52; 32], [0x53; 32], [0x54; 32]);
        typed::put(&mut s, &keys::address_binding(&w), &AddressBinding { principal_id: p, ..Default::default() })
            .unwrap();
        for (x, into) in [(p, r), (r, t), (t, u)] {
            typed::put(&mut s, &keys::principal(&x), &Principal { kind: 1, merged_into: into, ..Principal::default() })
                .unwrap();
        }
        let got = run(&mut s, 4, &[double(&state(), 11)]).unwrap();
        let mut want = vec![a, addr, p, r, t];
        want.sort();
        assert_eq!(got[0].incidents.iter().map(|x| x.account).collect::<Vec<_>>(), want);
        // A KeyDay the settle has not reached names its account too.
        let mut s = state();
        let other = [0x60; 32];
        typed::put(&mut s, &keys::key_day(N0, &[12; 32]), &KeyDay { account: other, ..KeyDay::default() }).unwrap();
        let got = run(&mut s, 4, &[double(&state(), 11)]).unwrap();
        let mut want = vec![a, other];
        want.sort();
        assert_eq!(got[0].incidents.iter().map(|x| x.account).collect::<Vec<_>>(), want);
    }

    #[test]
    fn option_c_bars_the_key() {
        // faultExclusionFrom 2: the key leaves its account's list, BARRED
        // with changedDay p and index 0; an account left naming no key
        // leaves the candidate list. A key with no KeyAuth takes one from
        // the latest roster that carries it.
        let mut r = chain_tx::rules::Rules::with_later_ops(NID);
        r.slot_ms = 21_600_000;
        r.slots_per_epoch = 2;
        r.committee_cap = 3;
        r.max_committees_per_slot = 4;
        r.fault_exclusion_from = C11_FROM_SECOND;
        let sc = chain_tx::schedule::Schedule::new_l(
            vec![chain_tx::schedule::Entry::new(1, r.params(), 0, u64::from(N0) * chain_tx::rules::DAY_MS)],
            NID,
        );
        let list = roster();
        let ev = double(&state(), 11);
        let kid = [12; 32];
        let a = account(11);
        let fire = |s: &mut State| {
            let cx = Cx8 {
                slot: 4,
                parent_slot: 3,
                parent_root: [0; 32],
                sched: &sc,
                names: &EveryHolder,
                bls: &Marked,
                rosters: &list,
            };
            apply(s, &cx, std::slice::from_ref(&ev)).unwrap().unwrap().faults()
        };
        let mut s = state();
        let va = ValidatorAuth { keys: 1, listed: 1, candidate_at: 1, ..ValidatorAuth::default() };
        typed::put(&mut s, &keys::validator_auth(&a), &va).unwrap();
        typed::put(&mut s, &keys::key_auth_at(&a, 0), &KeyAuthAt { key_id: kid }).unwrap();
        let ka = KeyAuth {
            account: a,
            pubkey: typed::BlsKey([11; 48]),
            share: 4,
            status: KeyAuth::NAMED,
            changed_day: N0,
            index: 0,
        };
        typed::put(&mut s, &keys::key_auth(&kid), &ka).unwrap();
        typed::put(&mut s, &keys::candidate_at(0), &CandidateAt { account: a, ..CandidateAt::default() }).unwrap();
        typed::put(
            &mut s,
            &keys::roster_scan(),
            &RosterScan { candidates: 1, oldest_roster: N0, ..RosterScan::default() },
        )
        .unwrap();
        crate::consensus::entries::refresh(&mut s, &[a]).unwrap();
        let got = fire(&mut s);
        assert!(got[0].barred);
        let rec = typed::get::<KeyAuth, _>(&s, &keys::key_auth(&kid)).unwrap();
        assert_eq!(rec, KeyAuth { status: KeyAuth::BARRED, changed_day: N0 + 1, ..ka.clone() });
        let v = typed::get::<ValidatorAuth, _>(&s, &keys::validator_auth(&a)).unwrap();
        assert_eq!((v.keys, v.listed, v.candidate_at), (0, 0, 0));
        assert_eq!(roster::scan(&s).unwrap().candidates, 0);
        let x = incident(&s, &a);
        assert_eq!(
            (x.from_day, x.to_day, x.step, x.excluded_until_day),
            (N0 + 1, N0 + 1, 1, 0),
            "the proof day's period alone"
        );
        // No KeyAuth: one from the roster, in no list.
        let mut s = state();
        fire(&mut s);
        let rec = typed::get::<KeyAuth, _>(&s, &keys::key_auth(&kid)).unwrap();
        assert_eq!(
            rec,
            KeyAuth {
                account: a,
                pubkey: typed::BlsKey([11; 48]),
                share: 1,
                status: KeyAuth::BARRED,
                changed_day: N0 + 1,
                index: 0
            }
        );
    }

    /// Key `i`'s double vote at `slot` (index `i`, key `i + 1`), its target
    /// the slot's epoch and its source (0, zero): two heads, each
    /// description naming `signers` once. 8.5 reads no committee, so any
    /// slot of the window will do.
    fn double_at(slot: u64, i: u32, signers: &[u32]) -> Evidence {
        let e = slot / 2;
        let named: Vec<(u32, u16)> = signers.iter().map(|&j| (j, 1)).collect();
        let item = |head: u8| {
            let vote = ChainVote {
                slot,
                head: [head; 32],
                source: ChainCheckpoint { epoch: 0, root: [0; 32] },
                target: ChainCheckpoint { epoch: e, root: [0xC0 + e as u8; 32] },
                roster_root: ROOT,
            };
            EvidenceVote {
                vote,
                signature: mark(&vote.digest(&NID), signers.len() as u32),
                parts: Vec::new(),
                desc: Description::of(roster().0.len() as u32, &named, &[]).unwrap(),
            }
        };
        Evidence::Votes { key_id: [i as u8 + 1; 32], a: Box::new(item(1)), b: Box::new(item(2)) }
    }

    /// `ev` with vote b's description staged: one part, held in `s` from
    /// slot 2.
    fn staged_b(s: &mut State, ev: Evidence) -> Evidence {
        let Evidence::Votes { key_id, a, mut b } = ev else { panic!("a kind-1 item") };
        let data = b.desc.encode();
        let h = cc::part_hash(&data);
        staged::put_part(s, &h, &data, 2).unwrap();
        b.parts = vec![h];
        b.desc = Description::default();
        Evidence::Votes { key_id, a, b }
    }

    /// What a proposer's FAULTS give at a block at `slot` over `s`: each
    /// item tried in order (`try_item`), then FAULTS' end; each outcome,
    /// the block's writes and its staged mark. Every refusal is checked to
    /// leave the block's overlay and its staged mark as they were.
    fn build(s: &State, slot: u64, items: &[&Evidence]) -> (Vec<Result<Done, Reject>>, chain_state::state::Diff, bool) {
        let (sc, r) = (sched(2), roster());
        let cx = Cx8 {
            slot,
            parent_slot: slot - 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        };
        let mut o = chain_state::Overlay::new(s);
        let mut b = FaultsBlock::new(&cx).unwrap();
        let mut out = Vec::with_capacity(items.len());
        for ev in items {
            let (before, cited) = (o.diff().clone(), b.staged_cited());
            let got = try_item(&mut o, &cx, &mut b, ev).unwrap();
            if got.is_err() {
                assert_eq!((o.diff(), b.staged_cited()), (&before, cited), "a refused item leaves the block as it was");
            }
            out.push(got);
        }
        let cited = b.staged_cited();
        b.end(&mut o, &cx).unwrap();
        (out, o.into_diff(), cited)
    }

    /// `apply` at a block at `slot` over `s`: its outcome and its writes.
    fn applied(s: &State, slot: u64, items: &[Evidence]) -> (Result<Section, Refused>, chain_state::state::Diff) {
        let (sc, r) = (sched(2), roster());
        let cx = Cx8 {
            slot,
            parent_slot: slot - 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        };
        let mut o = chain_state::Overlay::new(s);
        let out = apply(&mut o, &cx, items).unwrap();
        (out, o.into_diff())
    }

    fn recorded(item: u16) -> Refused {
        Refused { item, reject: Reject::new(codes::FAULT_RECORDED) }
    }

    #[test]
    fn a_keys_second_fault_of_a_day_in_a_later_block_is_refused_and_the_block_kept() {
        // The chain-node lane's pick, its multi-epoch case: key 12 (index
        // 11) double-votes in epochs 0 and 1 of day N0. Either fault alone
        // passes at block 4's parent. Block 4 takes epoch 1's; in block 5
        // epoch 0's sets no FaultDay bit and joins the incident block 4
        // opened: 0x2C03 FAULT_RECORDED. try_item leaves the block being
        // built as it was, another key's fault in it, and the block it
        // builds is apply's on the items it took; apply on a block holding
        // the refused item is invalid. The same holds within one block.
        let mut s = state();
        let (e1, e0) = (double_at(2, 11, &[11]), double_at(1, 11, &[11]));
        for ev in [&e0, &e1] {
            assert!(build(&s, 4, &[ev]).0[0].is_ok());
        }
        let (got, d, _) = build(&s, 4, &[&e1, &e0]);
        assert_eq!((got[0].is_ok(), got[1].clone().err()), (true, Some(Reject::new(codes::FAULT_RECORDED))));
        assert_eq!(applied(&s, 4, std::slice::from_ref(&e1)).1, d, "block 4 as apply makes it");
        s.apply(&d).unwrap();
        let other = double_at(2, 9, &[9]);
        let (got, d, _) = build(&s, 5, &[&other, &e0]);
        assert_eq!(got[1], Err(Reject::new(codes::FAULT_RECORDED)));
        let (want, wd) = applied(&s, 5, std::slice::from_ref(&other));
        assert_eq!((want.unwrap().items, wd), (vec![got[0].clone().unwrap()], d));
        assert_eq!(applied(&s, 5, &[other, e0]).0.unwrap_err(), recorded(1));
    }

    #[test]
    fn a_second_key_of_an_account_is_refused_after_its_first_keys_item_opened_the_incident() {
        // The pick's rarer case. Block 4 takes key 10's (index 9, account
        // 104) double vote, whose descriptions both name index 10 too: it
        // sets both keys' FaultDay bits and opens account 104's incident
        // alone. Indices 10 and 11, keys 11 and 12, are account 105's. At
        // block 5's parent, key 11's own fault passes alone, through the
        // incident it opens, its bit set already. After key 12's item,
        // which opens that incident, it records nothing: 0x2C03, and the
        // block as it was. apply on both is invalid at the second; the
        // block try_item builds is apply's on the first.
        let mut s = state();
        let (got, d, _) = build(&s, 4, &[&double_at(2, 9, &[9, 10])]);
        let spread = got[0].clone().unwrap();
        let accounts = |f: &Faulted| f.incidents.iter().map(|x| x.account).collect::<Vec<_>>();
        assert_eq!(accounts(spread.fault().unwrap()), vec![account(9)]);
        s.apply(&d).unwrap();
        let fd = typed::get::<FaultDay, _>(&s, &keys::fault_day(N0)).unwrap();
        assert!(cc::participates(&fd.bits, 9) && cc::participates(&fd.bits, 10), "both keys' bits");
        let (first, second) = (double_at(2, 11, &[11]), double_at(2, 10, &[10]));
        let alone = build(&s, 5, &[&second]).0[0].clone().unwrap();
        let f = alone.fault().unwrap();
        assert_eq!((f.fault_days.is_empty(), accounts(f)), (true, vec![account(10)]), "the incident alone");
        let (got, d, _) = build(&s, 5, &[&first, &second]);
        assert_eq!(accounts(got[0].as_ref().unwrap().fault().unwrap()), vec![account(11)]);
        assert_eq!(got[1], Err(Reject::new(codes::FAULT_RECORDED)));
        assert_eq!(applied(&s, 5, &[first.clone(), second]).0.unwrap_err(), recorded(1));
        let (want, wd) = applied(&s, 5, std::slice::from_ref(&first));
        assert_eq!((want.unwrap().items, wd), (vec![got[0].clone().unwrap()], d));
    }

    #[test]
    fn a_refused_item_keeps_no_staged_mark() {
        // A block takes one kind-1 item citing a staged description. One
        // that cites one, passes its checks and then records nothing
        // (0x2C03) leaves the block without the mark, so a later staged
        // item is taken; then the block has its one, and a third is
        // refused 0x2C26 STAGED_LIMIT. apply on the first refuses the
        // block.
        let mut s = state();
        let (_, d, _) = build(&s, 4, &[&double_at(2, 11, &[11])]);
        s.apply(&d).unwrap();
        let again = staged_b(&mut s, double_at(1, 11, &[11]));
        let other = staged_b(&mut s, double_at(2, 9, &[9]));
        let third = staged_b(&mut s, double_at(2, 7, &[7]));
        let (got, d, cited) = build(&s, 5, &[&again, &other, &third]);
        assert_eq!(got[0], Err(Reject::new(codes::FAULT_RECORDED)));
        assert!(got[1].is_ok() && cited);
        assert_eq!(got[2], Err(Reject::new(codes::STAGED_LIMIT)));
        let (want, wd) = applied(&s, 5, std::slice::from_ref(&other));
        assert_eq!((want.unwrap().items, wd), (vec![got[1].clone().unwrap()], d));
        assert_eq!(applied(&s, 5, &[again, other]).0.unwrap_err(), recorded(0));
    }

    #[test]
    fn only_a_passed_runs_writes_are_kept() {
        // try_item's overlay: a run that writes and is then refused leaves
        // nothing in the block; one that passes leaves its writes, a
        // deletion among them.
        let s = state();
        let (k, gone) = (keys::fault_raise(), keys::roster(N0));
        let rec = FaultRaise { day: N0, next: 3 };
        let mut o = chain_state::Overlay::new(&s);
        let refused = kept_if_passed(&mut o, |w| {
            typed::put(w, &k, &rec)?;
            records::remove(w, &gone)?;
            Ok(Err::<u8, _>(Reject::new(codes::FAULT_RECORDED)))
        });
        assert_eq!(refused, Ok(Err(Reject::new(codes::FAULT_RECORDED))));
        assert!(o.diff().is_empty(), "nothing of a refused run");
        let passed = kept_if_passed(&mut o, |w| {
            typed::put(w, &k, &rec)?;
            records::remove(w, &gone)?;
            Ok(Ok(7))
        });
        assert_eq!(passed, Ok(Ok(7)));
        assert_eq!(typed::get::<FaultRaise, _>(&o, &k).unwrap(), rec);
        assert!(!records::exists(&o, &gone).unwrap());
        assert_eq!(o.diff().len(), 2);
    }

    #[test]
    fn a_block_is_built_at_its_own_slot() {
        // FaultsBlock holds its block's slot: an item tried, or the end
        // run, under another block's context stops, since the window, the
        // days and the expiry are the slot's.
        let (sc, r) = (sched(2), roster());
        let cx = |slot: u64| Cx8 {
            slot,
            parent_slot: slot - 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        };
        let s = state();
        let mut o = chain_state::Overlay::new(&s);
        let mut b = FaultsBlock::new(&cx(4)).unwrap();
        let ev = double_at(2, 11, &[11]);
        assert!(matches!(try_item(&mut o, &cx(5), &mut b, &ev), Err(ExecError::Invariant(_))));
        assert!(o.diff().is_empty());
        assert!(try_item(&mut o, &cx(4), &mut b, &ev).unwrap().is_ok());
        assert!(matches!(b.end(&mut o, &cx(5)), Err(ExecError::Invariant(_))));
        assert_eq!(FaultsBlock::new(&cx(4)).unwrap().end(&mut o, &cx(4)).map(|e| e.entries), Ok(0));
    }
}
