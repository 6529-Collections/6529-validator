//! Fee-paying count operations. An accepted opening retains the original
//! transaction coordinates. Progress is driven solely by ordinary signed
//! transactions against a frozen close, with no ordering or block entitlement.
use super::super::membership::snapshot::Snapshot;
use super::admission::{indexed, issuance::live, Approved, Position, Reservation};
use super::*;

pub mod archive;
pub(super) mod price;
mod settlement;
pub use archive::{member_crossings, recover, required_crossings, ArchiveSource, Recovery};
pub(super) use settlement::{direct, liquid, release};

struct Ready {
    domain: Domain,
    plan: Plan,
    rate: Tariff,
    terms: Reservation,
    snapshot: Snapshot,
}

#[cfg(feature = "test-clock")]
pub(super) fn preview_count(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    archive: &Recovery<'_>,
) -> Result<Progress, Fail> {
    let ready = archive.open(s, cx, id, false)?;
    checkpoint(s, &ready.domain, &ready.snapshot.cut())
}

fn opening_key(id: &B32) -> Vec<u8> {
    subkey(id, 24)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Opening {
    position: Position,
    ordinal: u16,
    close: u64,
    receipt: B32,
}

impl Opening {
    fn bytes(self) -> Vec<u8> {
        let mut b = tag(PENDING).to_vec();
        b.push(24);
        b.extend(self.ordinal.to_be_bytes());
        for k in [self.position.branch, self.position.tx, self.position.principal, self.receipt] {
            b.extend(k);
        }
        for n in [self.position.height, self.position.at, self.close] {
            b.extend(n.to_be_bytes());
        }
        b
    }

    fn parse(raw: &[u8]) -> Result<Self, crate::ExecError> {
        const BAD: crate::ExecError = crate::ExecError::Invariant("invalid count opening");
        if raw.len() != 159 || raw[..4] != tag(PENDING) || raw[4] != 24 {
            return Err(BAD);
        }
        let word = |at: usize| -> Result<B32, crate::ExecError> { raw[at..at + 32].try_into().map_err(|_| BAD) };
        let number = |at: usize| -> Result<u64, crate::ExecError> {
            Ok(u64::from_be_bytes(raw[at..at + 8].try_into().map_err(|_| BAD)?))
        };
        let position =
            Position { branch: word(7)?, tx: word(39)?, principal: word(71)?, height: number(135)?, at: number(143)? };
        let receipt = word(103)?;
        let close = number(151)?;
        if position.height == 0
            || position.at >= close
            || [position.branch, position.tx, position.principal, receipt].contains(&ZERO32)
        {
            return Err(BAD);
        }
        Ok(Self { ordinal: u16::from_be_bytes([raw[5], raw[6]]), position, close, receipt })
    }
}

pub(super) fn register(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    d: &Domain,
    p: &Plan,
    r: Tariff,
    a: &Approved,
    ordinal: u16,
) -> Result<(), Fail> {
    joint(cx)?;
    require(direct(p) && a.receipt != ZERO32 && p.owner == cx.header.principal, codes::FIELD_RULE)?;
    atomic(s, |stage| {
        let id = admission::enroll_ordinary(stage, cx, a, d, p, r)?;
        let key = opening_key(&id);
        require(stage.get(&key).map_err(AccessError::State)?.is_none(), codes::ALREADY_EXISTS)?;
        let opening = Opening { position: a.position, ordinal, close: d.binding.closes, receipt: a.receipt };
        let raw = opening.bytes();
        if Opening::parse(&raw)? != opening {
            return Err(invariant());
        }
        stage.set(&key, raw).map_err(AccessError::State)?;
        Ok(())
    })
}

pub(super) fn paid(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    body: &Value,
    archive: &Recovery<'_>,
) -> Result<Progress, Fail> {
    joint(cx)?;
    check_fee(cx)?;
    let wanted = indexed::wanted(body)?;
    let ready = archive.open(s, cx, &wanted.vote, false)?;
    atomic(s, |stage| {
        let after = admission::advance(stage, cx, &ready.snapshot, ready.plan, ready.rate, &ready.terms, wanted)?;
        if after.finished {
            finish(stage, cx, &ready, &after.expected.vote)?;
        }
        Ok(after)
    })
}

fn finish(s: &mut dyn StateWrite, cx: &Cx<'_>, ready: &Ready, id: &B32) -> Result<(), Fail> {
    use crate::handlers::champion_governance::authority_history;

    // Authoritative terminal cursor plus duty header, direct index and
    // matching duty. These costs are outside the count-only release.
    let prices = cx.params.rules.prices();
    let work = prices
        .read()
        .max(prices.absent())
        .checked_mul(4)
        .and_then(|r| r.checked_add(prices.commit().checked_mul(2)?))
        .ok_or_else(invariant)?;
    cx.meter.add(work)?;
    let d = &ready.domain;
    let until = ready.terms.deadline.min(d.binding.expires).min(ready.terms.ends);
    let cursor = Cursor::read(s, d, id)?;
    if !matches!(cursor.outcome, Decision::Empty | Decision::Rejected | Decision::Winner(_)) {
        return Err(invariant());
    }
    if matches!(cursor.outcome, Decision::Winner(_)) && cx.block.time_ms < until {
        authority_history::winner(s, &d.network, &d.binding.champion, id, until)
    } else {
        authority_history::discharge(s, &d.network, &d.binding.champion, id)
    }
}

/// This only supplies a completed view. The terminal executor must still
/// check the winner, current source, roles, request deadline and session.
pub(super) fn completed(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    archive: &Recovery<'_>,
    id: &B32,
    cut: &B32,
) -> Result<Snapshot, Fail> {
    joint(cx)?;
    let ready = archive.open(s, cx, id, true)?;
    require(*cut != ZERO32 && ready.snapshot.cut() == *cut, codes::FIELD_RULE)?;
    let progress = checkpoint(s, &ready.domain, cut)?;
    require(
        progress.finished
            && progress.expected.cut == *cut
            && cx.block.time_ms < ready.terms.deadline
            && cx.block.time_ms < ready.domain.binding.expires
            && cx.block.time_ms < ready.terms.ends,
        codes::FIELD_RULE,
    )?;
    Ok(ready.snapshot)
}
