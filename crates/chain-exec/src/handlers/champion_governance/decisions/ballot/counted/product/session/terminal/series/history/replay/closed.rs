//! Only an accepted, complete term can replace separate historical
//! lookups. The opening, the term straddling close and the ordered
//! prefix still need their original receipts and point-in-time checks.
use super::*;
use governance::timeline::terms::{TermAnchor, TermProof};

pub(super) struct Interval {
    pub release: u64,
    pub close: u64,
    pub parent: Checkpoint,
}

impl Interval {
    // Use only the deterministic schedule. This choice must not depend
    // on the availability of evidence or on an untrusted window end.
    pub(super) fn indexed(&self, revision: u32) -> bool {
        let Some(start) = revision.checked_sub(1).and_then(|n| clock::term_start(self.release, n)) else {
            return false;
        };
        let Some(end) = clock::term_start(self.release, revision) else {
            return false;
        };
        end <= self.parent.time_ms && (end <= self.close || start >= self.close)
    }
}

fn anchor(a: TermAnchor) -> Anchor {
    Anchor { height: a.height, time: a.time, block: a.block, roots: a.roots }
}

fn canonical(a: Anchor, parent: Checkpoint) -> Result<(), Fail> {
    valid(
        a.block != ZERO32
            && a.roots != (ZERO32, ZERO32)
            && a.height > 0
            && a.time <= parent.time_ms
            && (a.height < parent.height && a.time < parent.time_ms
                || a.height == parent.height && a.time == parent.time_ms && a.block == parent.root),
    )
}

fn later(a: Anchor, installed: Anchor) -> bool {
    (a.height > installed.height && a.time > installed.time)
        || (a.height == installed.height
            && a.time == installed.time
            && a.block == installed.block
            && a.roots == installed.roots)
}

// Borrowed, unexported projection. Production construction is confined
// to the selected timeline's authenticated term index.
struct Facts<'a> {
    receipt: &'a Committee,
    key: &'a ChampionTermKey,
    grant: &'a Capability,
    installed: Anchor,
    revoked: Option<Anchor>,
    end: Option<Anchor>,
    veto: Option<u16>,
}

impl<'a> From<&'a TermProof> for Facts<'a> {
    fn from(p: &'a TermProof) -> Self {
        Self {
            receipt: p.receipt(),
            key: p.key(),
            grant: p.grant(),
            installed: anchor(p.installed()),
            revoked: p.revoked().map(anchor),
            end: p.end().map(anchor),
            veto: p.veto(),
        }
    }
}

impl Facts<'_> {
    fn resolve(self, interval: &Interval, champion: B32, revision: u32) -> Result<Authorization, Fail> {
        let c = self.receipt;
        decisions::Record { result: *c, members: Vec::new() }.check_shape()?;
        let installed = self.installed;
        canonical(installed, interval.parent)?;
        valid(
            interval.indexed(revision)
                && c.champion == champion
                && c.network == interval.parent.network
                && c.revision == revision
                && c.at.height == installed.height
                && matches!(self.grant.status, Capability::ACTIVE | Capability::REVOKED),
        )?;
        let window = window(c, interval.release, installed.time, self.grant, self.key)?;
        let row = window.row;
        valid(row.ends <= interval.parent.time_ms && (row.ends <= interval.close || row.starts >= interval.close))?;
        let end = self.end.ok_or_else(invariant)?;
        canonical(end, interval.parent)?;
        valid(later(end, installed) && end.time <= row.ends)?;
        if let Some(r) = self.revoked {
            canonical(r, interval.parent)?;
            valid(later(r, installed) && later(end, r) && r.time < row.ends)?;
        }
        let revoked_at_install = self.revoked.is_some_and(|r| r.height == installed.height);
        valid(revoked_at_install == (self.grant.status == Capability::REVOKED))?;
        Ok(Authorization {
            window,
            installed,
            revoked: self.revoked,
            eligible: !revoked_at_install && self.veto.is_none(),
        })
    }
}

// All fully elapsed terms except the opening and the one containing
// close can be covered by the two contiguous authenticated ranges.
// A parent may precede a skipped-slot transition into another term.
// Keep that last incomplete parent and the current prefix on direct reads.
pub(super) struct Bound {
    pub complete: u32,
    pub indexed: u32,
    at_close: u32,
    opening: u32,
}

impl Bound {
    pub(super) fn new(source: &Source<'_, '_>, interval: &Interval, opening: u32) -> Result<Self, Fail> {
        let complete = clock::term_of(interval.release, interval.parent.time_ms).unwrap_or(0);
        let at_close = clock::term_of(interval.release, interval.close).ok_or_else(absent)?;
        let indexed = if complete > opening {
            reads(source.cx, 1)?;
            source.timeline.last_completed(&source.champion)?.min(complete)
        } else {
            // Only the mandatory direct opening can precede this parent.
            complete
        };
        Ok(Self { complete, indexed, at_close, opening })
    }

    pub(super) fn span(&self, revision: u32) -> Option<(u32, bool)> {
        if revision <= self.opening || revision > self.indexed {
            return None;
        }
        if revision <= self.at_close {
            return Some((self.at_close.min(self.indexed), true));
        }
        (revision.checked_sub(1)? > self.at_close).then_some((self.indexed, false))
    }
}

impl Replay {
    fn bridge(&mut self, first: u32, last: u32, digest: B32, pre_close: bool) -> Result<(), Fail> {
        self.authority.bridge(first.into(), last.into(), digest)?;
        self.survey.bridge(first.into(), last.into(), digest, pre_close)
    }
}

pub(super) fn range(
    replay: &mut Replay,
    source: &Source<'_, '_>,
    interval: &Interval,
    first: u32,
    last: u32,
    pre_close: bool,
) -> Result<(), Fail> {
    // Bound, invalidity, both prefix endpoints, eligibility and receipt.
    // Charge before lookup even when absence or a malformed row is proved.
    reads(source.cx, 6)?;
    let (digest, candidate) = source.timeline.first_term(&source.champion, first, last)?;
    valid(digest != ZERO32 && first <= last)?;
    let Some(proof) = candidate.filter(|_| !pre_close) else {
        return replay.bridge(first, last, digest, pre_close);
    };
    // Every pre-close appointment in its range already ended by close.
    // In the later range the first eligible one is irrevocably selected
    // (or an earlier one remains pinned), even after lapse or revocation.
    let chosen = proof.receipt().revision;
    valid((first..=last).contains(&chosen))?;
    if first < chosen {
        replay.bridge(first, chosen - 1, digest, false)?;
    }
    let facts = Facts::from(proof);
    let end = facts.end;
    let auth = facts.resolve(interval, source.champion, chosen)?;
    valid(auth.eligible && auth.window.row.starts >= interval.close)?;
    replay.consume(auth, source.cx.block.time_ms, |_| end.ok_or_else(invariant))?;
    if chosen < last {
        replay.bridge(chosen + 1, last, digest, false)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
