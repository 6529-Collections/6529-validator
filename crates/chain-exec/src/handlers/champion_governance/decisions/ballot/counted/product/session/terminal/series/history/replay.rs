//! Validate canonical receipts independently of the caller's payment
//! projection. No API accepts a claimed ordinal, through position,
//! eligibility, or transcript. The sealed certificate is computed from
//! the accepted state, never from Survey's internal Journal or its mark.
use super::*;

#[cfg(test)]
mod recovery;
use grant::{Anchor, Authorization, Source};

mod closed;

fn successor(c: &Committee, prior: &Committee) -> Result<(), Fail> {
    valid(
        c.at.height > prior.at.height
            && c.grant_id != prior.grant_id
            && c.source != prior.source
            && c.key_id != prior.key_id
            && c.transcript != prior.transcript,
    )
}

struct Replay {
    authority: Journal,
    survey: Survey,
}

fn point(at: Anchor, index: u64, time: u64, assignment: B32) -> Position {
    let prefix = Abi::tagged("6529.ChampionSessionEvent.v1")
        .bytes32(&at.block)
        .uint(at.height.into())
        .uint(at.time.into())
        .uint(index.into())
        .uint(time.into())
        .bytes32(&assignment)
        .bytes32(&at.roots.0)
        .bytes32(&at.roots.1)
        .hash();
    Position { height: at.height, index, time, prefix, overlay: at.roots }
}

impl Replay {
    fn begin(
        d: &Domain,
        expected: Expected,
        opening: Opening,
        first: Authorization,
        assignment: B32,
    ) -> Result<Self, Fail> {
        let row = opening.original;
        valid(first.window.row == row && first.window.assignment == assignment && first.eligible)?;
        let creation = point(first.installed, 0, row.starts, assignment);
        let authority = Journal::begin(d, expected, opening, creation, row.ordinal)?;
        let survey = Survey::begin(d, expected, opening, creation, row.ordinal)?;
        Ok(Self { authority, survey })
    }

    fn emit(&mut self, w: Window, at: Anchor, time: u64, transition: Transition) -> Result<(), Fail> {
        let sequence = self.authority.sequence.checked_add(1).ok_or_else(invariant)?;
        let record = Record {
            sequence,
            at: point(at, sequence, time, w.assignment),
            row: w.row,
            assignment: w.assignment,
            transition,
        };
        self.authority.step(record)?;
        self.survey.step(record)
    }

    fn consume(
        &mut self,
        auth: Authorization,
        now: u64,
        covering: impl FnOnce(u64) -> Result<Anchor, Fail>,
    ) -> Result<(), Fail> {
        let w = auth.window;
        let at = auth.installed;
        valid(self.authority.started.is_none_or(|prior| prior.ends <= w.row.starts) && at.time == w.row.starts)?;
        self.emit(w, at, at.time, Transition::Assign)?;
        self.emit(w, at, at.time, Transition::Start(Some(auth.eligible)))?;
        if let Some(revoked) = auth.revoked {
            self.emit(w, revoked, revoked.time, Transition::Revoke)?;
        } else if w.row.ends <= now {
            let ends = covering(w.row.ends)?;
            self.emit(w, ends, w.row.ends, Transition::End)?;
        }
        Ok(())
    }
}

pub(super) fn issue(
    state: &State,
    cx: &Cx<'_>,
    e: &Evidence<'_>,
    timeline: &Timeline<'_>,
    d: &Domain,
    expected: Expected,
    opening: (Opening, B32),
) -> Result<Issued, Fail> {
    let source =
        Source { state, cx, timeline, champion: d.binding.champion, prefix: e.branch, index: u32::from(e.item) };
    let (survey, mark) = project(source, d, expected, opening)?;
    let certificate = Certificate { mark, vote: expected.vote, parent: e.parent, item: u32::from(e.item) };
    Ok(Issued { certificate, survey })
}

// The accepted path and unsigned check walk the same authenticated
// receipts. Only issue() binds the result to an ordered transaction.
pub(super) fn project(
    source: Source<'_, '_>,
    d: &Domain,
    expected: Expected,
    opening: (Opening, B32),
) -> Result<(Survey, Watermark), Fail> {
    let (opening, assignment) = opening;
    let (state, cx, champion) = (source.state, source.cx, source.champion);
    source.standing(d.binding.closes)?;
    let start = release(state, cx, d)?;
    let original = clock::term_of(start, d.binding.opens).ok_or_else(absent)?;
    let mut revision = original.checked_add(1).ok_or_else(absent)?;
    let term = clock::term_of(start, cx.block.time_ms).ok_or_else(absent)?;
    valid(revision != 0 && u64::from(revision) == opening.original.ordinal && term >= original)?;
    let interval = closed::Interval { release: start, close: d.binding.closes, parent: source.timeline.parent() };
    let bound = closed::Bound::new(&source, &interval, revision)?;
    let mut history: Option<Replay> = None;
    let mut prior: Option<Committee> = None;
    loop {
        if let (Some(replay), Some((end, pre_close))) = (history.as_mut(), bound.span(revision)) {
            closed::range(replay, &source, &interval, revision, end, pre_close)?;
            // The index proves every adjacent appointment transition.
            // No artificial adjacency test across two distant grants.
            prior = None;
            revision = end.checked_add(1).ok_or_else(absent)?;
            continue;
        }
        reads(cx, 2)?;
        let Some((receipt, members)) = decisions::previous(state, &champion, revision)? else {
            valid(revision > bound.indexed)?;
            // The committee history is append-only and its installer
            // rejects every gap. The first proven absent revision thus
            // covers the remaining unassigned part of the interval.
            break;
        };
        valid(
            (revision <= bound.indexed || revision > bound.complete)
                && members.is_empty()
                && receipt.term <= term
                && receipt.revision == revision
                && receipt.term.checked_add(1) == Some(revision),
        )?;
        if let Some(previous) = &prior {
            successor(&receipt, previous)?;
        }
        let row = source.resolve(&receipt, start, d.binding.closes, history.is_none())?;
        if history.is_none() {
            history = Some(Replay::begin(d, expected, opening, row, assignment)?);
        }
        history.as_mut().ok_or_else(invariant)?.consume(row, cx.block.time_ms, |time| source.covering(time))?;
        if receipt.term == term {
            break;
        }
        prior = Some(receipt);
        revision = revision.checked_add(1).ok_or_else(absent)?;
    }
    let replay = history.ok_or_else(absent)?;
    let index = replay.authority.sequence.checked_add(1).ok_or_else(invariant)?;
    let through = Position {
        height: cx.block.height,
        index,
        time: cx.block.time_ms,
        prefix: source.prefix,
        overlay: state.roots(),
    };
    let (_, mark) = replay.authority.project(through, *cx.tx_id)?;
    Ok((replay.survey, mark))
}
