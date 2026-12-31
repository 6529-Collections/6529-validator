//! Replay the committee authorization for a voted payment.
//!
//! Each accepted 1112 receipt is immutable and names exactly one grant.
//! Revisions start at one and are contiguous, with at most one per term.
//! We can therefore prove the whole interval from the opening receipt to
//! the ordered pre-ACT state without accepting any list from the submitter.
//! Missing historical state is a replay error, never a skipped assignment.
use super::*;
use crate::{
    fees::Timeline,
    handlers::{
        champion_governance::{
            self as governance,
            decisions::{self, Committee},
        },
        standing::follow::{Checkpoint, History as _},
    },
    ordered::Evidence,
    typed::{self, Capability, ChampionRelease, ChampionTermKey, SessionKey},
};
use chain_state::keys;
use chain_tx::{champion_keys as clock, hash::Abi, ops::GRANTEE_KEY};
use successor::{Observed, Survey};

mod grant;
mod preview;
mod replay;
pub(in super::super::super::super) use preview::{draft, Draft};
#[cfg(test)]
mod tests;

// Build the signed opening preimage in an integration test. This returns
// a descriptor and assignment only. It never installs an accepted row.
#[cfg(any(test, feature = "test-clock"))]
pub(in super::super::super::super) fn fixture(
    c: &Committee,
    release: u64,
    installed: u64,
    g: &Capability,
    k: &ChampionTermKey,
) -> Result<(Session, B32), Fail> {
    let candidate = window(c, release, installed, g, k)?;
    Ok((candidate.row, candidate.assignment))
}

fn absent() -> Fail {
    Fail::field(codes::NOT_RELEASED, 0)
}

fn reads(cx: &Cx<'_>, n: u64) -> Result<(), Fail> {
    let price = cx.params.rules.prices().read();
    valid(price > 0)?;
    cx.meter.add(price.checked_mul(n).ok_or_else(invariant)?)
}

fn timeline<'a>(cx: &Cx<'a>) -> Result<&'a Timeline<'a>, Fail> {
    let at = cx.fee.and_then(|fee| fee.champion_position()).ok_or_else(absent)?;
    let t = at.timeline().ok_or_else(absent)?;
    valid(
        at.matches(cx)
            && at.ordinal == 0
            && !at.parent_state.is_witness()
            && t.bound(
                &at.parent_root,
                at.height.checked_sub(1).ok_or_else(invariant)?,
                at.time_ms,
                at.parent_state,
                t.schedule(),
            ),
    )?;
    Ok(t)
}

fn ordered<'a>(state: &State, cx: &Cx<'a>, e: &Evidence<'_>, d: &Domain) -> Result<&'a Timeline<'a>, Fail> {
    joint(cx)?;
    let t = timeline(cx)?;
    let at = cx.fee.and_then(|fee| fee.champion_position()).ok_or_else(absent)?;
    valid(
        !at.is_member_draft()
            && !at.is_wallet_preview()
            && !state.is_witness()
            && std::ptr::eq(e.timeline, t)
            && e.generation != 0
            && e.branch != ZERO32
            && e.step != ZERO32
            && !e.base.is_witness()
            && at.transaction == u32::from(e.item)
            && usize::from(e.item) == e.prior.len()
            && t.bound(&e.parent, e.parent_height, cx.block.time_ms, e.base, e.schedule)
            && t.network() == d.network
            && t.schedule().slot_start_ms(e.to) == Some(cx.block.time_ms)
            && cx.block.height == e.parent_height.checked_add(1).ok_or_else(invariant)?
            && d.binding.champion != ZERO32
            && d.kind == 1
            && d.binding.op == lifecycle::ACT,
    )?;
    Ok(t)
}

#[derive(Clone, Copy)]
struct Window {
    row: Session,
    assignment: B32,
}

// The assignment is available before the request is signed. It contains
// neither the ballot source (which itself commits the assignment), nor
// the eventual block, fee reserve, voter, winner, or incoming ACT.
fn window(
    receipt: &Committee,
    release: u64,
    installed: u64,
    grant: &Capability,
    term_key: &ChampionTermKey,
) -> Result<Window, Fail> {
    let c = receipt;
    let term = clock::term_start(release, c.term).ok_or_else(absent)?;
    let end = term.checked_add(clock::CHAMPION_TERM_MS).ok_or_else(absent)?;
    let starts = term.max(installed).max(grant.not_before);
    let ends = end.min(grant.expires_at);
    valid(
        c.term.checked_add(1) == Some(c.revision)
            && c.at.height > grant.created_height
            && grant.created_height != 0
            && c.at.ordinal == 0
            && c.source != ZERO32
            && c.authority != ZERO32
            && c.transcript != ZERO32
            && c.commitments != ZERO32
            && c.roster_root != ZERO32
            && c.grant_id != ZERO32
            && c.key_id != ZERO32
            && c.group_key != ZERO32
            && chain_tx::ids::key_id(2, &c.group_key) == c.key_id
            && c.grant_id == term_key.grant_id
            && c.key_id == term_key.key_id
            && term_key.time_ms <= installed
            && clock::in_reach(release, term_key.time_ms, c.term)
            && clock::term_of(release, grant.not_before) == Some(c.term)
            && grant.grantor == c.champion
            && grant.grantee == c.key_id
            && grant.grantee_kind == GRANTEE_KEY
            && grant.ops == [lifecycle::ACT]
            && starts == installed
            && starts < ends,
    )?;
    let assignment = Abi::tagged("6529.ChampionPaymentAssignment.v1")
        .bytes32(&c.network)
        .bytes32(&c.champion)
        .uint(c.term.into())
        .uint(c.revision.into())
        .bytes32(&c.source)
        .bytes32(&c.authority)
        .bytes32(&c.roster_root)
        .bytes32(&c.transcript)
        .bytes32(&c.commitments)
        .bytes32(&c.key_id)
        .bytes32(&c.grant_id)
        .uint(c.at.height.into())
        .uint(c.at.transaction.into())
        .uint(grant.created_height.into())
        .uint(grant.not_before.into())
        .uint(grant.expires_at.into())
        .uint(term_key.time_ms.into())
        .hash();
    let ordinal = u64::from(c.revision);
    let id = Abi::tagged("6529.ChampionPaymentSession.v1")
        .bytes32(&assignment)
        .uint(ordinal.into())
        .uint(starts.into())
        .uint(ends.into())
        .hash();
    valid(assignment != ZERO32 && id != ZERO32 && id != assignment)?;
    Ok(Window { row: Session { ordinal, id, starts, ends }, assignment })
}

// Validate the same deterministic appointment shape when indexing a
// branch. A malformed payment window cannot invalidate another ballot.
pub(crate) fn validate_session(
    c: &Committee,
    release: u64,
    installed: u64,
    grant: &Capability,
    key: &ChampionTermKey,
) -> Result<(), Fail> {
    window(c, release, installed, grant, key).map(drop).map_err(|_| Fail::field(codes::FIELD_RULE, 0))
}

fn checkpoint(t: &Timeline<'_>, height: u64) -> Result<Checkpoint, Fail> {
    let parent = t.parent();
    if height > parent.height {
        return Err(invariant());
    }
    let cp = t.view().checkpoint(&parent.root, height).ok_or_else(invariant)?;
    if cp.height != height || cp.network != parent.network || cp.root == ZERO32 || cp.time_ms > parent.time_ms {
        return Err(invariant());
    }
    Ok(cp)
}

fn release(state: &State, cx: &Cx<'_>, d: &Domain) -> Result<u64, Fail> {
    reads(cx, 1)?;
    let row = typed::get::<ChampionRelease, _>(state, &keys::champion_release(&d.binding.champion))?;
    valid(row.time_ms > 0 && row.time_ms <= cx.block.time_ms)?;
    Ok(row.time_ms)
}

fn live(state: &State, cx: &Cx<'_>, d: &Domain, expected: Option<&Committee>) -> Result<(Session, B32), Fail> {
    let t = timeline(cx)?;
    let at = cx.fee.and_then(|fee| fee.champion_position()).ok_or_else(absent)?;
    let champion = &d.binding.champion;
    let start = release(state, cx, d)?;
    let term = clock::term_of(start, cx.block.time_ms).ok_or_else(absent)?;
    let revision = term.checked_add(1).ok_or_else(absent)?;
    reads(cx, 2)?;
    let c = decisions::immutable_flex(at, champion, term, revision)?.ok_or_else(absent)?;
    valid(c.network == d.network && expected.is_none_or(|e| e == &c))?;
    reads(cx, 7)?;
    decisions::current_key(state, cx, &c)?;
    reads(cx, 3)?;
    let cp = checkpoint(t, c.at.height)?;
    let g = typed::get::<Capability, _>(state, &keys::capability(&c.grant_id))?;
    let key = typed::get::<ChampionTermKey, _>(state, &keys::champion_term_key(champion, term))?;
    let w = window(&c, start, cp.time_ms, &g, &key)?;
    valid(w.row.starts <= cx.block.time_ms && cx.block.time_ms < w.row.ends)?;
    Ok((w.row, w.assignment))
}

pub(in super::super::super::super) fn original(
    state: &State,
    cx: &Cx<'_>,
    e: &Evidence<'_>,
    d: &Domain,
) -> Result<(Session, B32), Fail> {
    ordered(state, cx, e, d)?;
    let (row, assignment) = live(state, cx, d, None)?;
    valid(row.starts <= d.binding.opens && d.binding.opens < row.ends)?;
    Ok((row, assignment))
}

pub(in super::super::super::super) fn current(
    state: &State,
    cx: &Cx<'_>,
    d: &Domain,
    c: &Committee,
) -> Result<(Session, B32), Fail> {
    live(state, cx, d, Some(c))
}

struct Certificate {
    mark: Watermark,
    vote: B32,
    parent: B32,
    item: u32,
}

impl History for Certificate {
    fn accepted(&self, cx: &Cx<'_>, d: &Domain) -> Result<Watermark, Fail> {
        let position = cx.fee.and_then(|fee| fee.champion_position()).ok_or_else(absent)?;
        let mark = self.mark;
        valid(
            position.matches(cx)
                && position.parent_root == self.parent
                && position.transaction == self.item
                && position.ordinal == 0
                && mark.tx == *cx.tx_id
                && mark.through.height == cx.block.height
                && mark.through.time == cx.block.time_ms
                && self.vote == digest(d)?
                && cx.params.network_id == d.network,
        )?;
        Ok(mark)
    }
}

pub(in super::super::super::super) struct Issued {
    certificate: Certificate,
    survey: Survey,
}
impl Issued {
    pub(in super::super::super::super) fn observe<'a>(
        &'a self,
        state: &'a State,
        cx: &Cx<'_>,
        d: &Domain,
    ) -> Result<Observed<'a>, Fail> {
        self.survey.bind(cx, d, state, Some(&self.certificate))
    }
}

pub(in super::super::super::super) fn issue(
    state: &State,
    cx: &Cx<'_>,
    e: &Evidence<'_>,
    d: &Domain,
    expected: Expected,
    winner: &B32,
) -> Result<Issued, Fail> {
    let t = ordered(state, cx, e, d)?;
    valid(
        cx.block.time_ms > d.binding.closes
            && *winner != ZERO32
            && e.base.prepare(e.entry.clone()).map_err(AccessError::State)?.roots() == state.roots(),
    )?;
    reads(cx, 2)?;
    let (opening, assignment) = approved::issuer::opening(state, d, winner)?;
    valid(opening.offer.winner == *winner && opening.offer.vote == expected.vote)?;
    replay::issue(state, cx, e, t, d, expected, (opening, assignment))
}
