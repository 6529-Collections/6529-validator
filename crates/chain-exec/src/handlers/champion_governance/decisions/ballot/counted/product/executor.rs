//! Private admission and settlement for use only at an authenticated
//! execution position. No entry point, authorization or dispatch is added.
use super::admission::CountInputs;
#[cfg(test)]
use super::admission::{
    calendar::limits::observed::interval::demand::{Accepted as Protection, Boundary},
    issuance::{self, registry::Verified},
    OpeningInputs,
};
use super::session::terminal::{self, approved, series::successor::Observed};
use super::*;
use crate::{handlers::champion_governance::decisions::Action, tx::Executed};
use chain_state::{Diff, Overlay, State};
use chain_tx::{envelope::Admitted, schedule::Schedule};

// Supplied independently by the ordered executor. These coordinates do
// not certify a branch or confer any rights.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    BeforeEnvelope,
    #[cfg(test)]
    Charged,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Position {
    pub parent: B32,
    pub branch: B32,
    pub item: u16,
    pub tx: B32,
    pub height: u64,
    pub at: u64,
    pub roots: (B32, B32),
    pub stage: Stage,
}
impl Position {
    fn check(&self, state: &State, cx: &Cx<'_>, stage: Stage) -> Result<(), Fail> {
        self.point(!state.is_witness(), state.roots(), *cx.tx_id, cx.block.height, cx.block.time_ms, stage)?;
        require(cx.fee.is_some(), codes::FIELD_RULE)
    }
    fn point(&self, full: bool, roots: (B32, B32), tx: B32, height: u64, at: u64, stage: Stage) -> Result<(), Fail> {
        require(
            full && self.branch != ZERO32
                && self.parent != ZERO32
                && tx != ZERO32
                && self.tx == tx
                && self.stage == stage
                && self.height == height
                && self.at == at
                && self.roots == roots,
            codes::FIELD_RULE,
        )
    }
    // AcceptedPosition uses the zero-based TXS item. The ambient history
    // cursor has a different index and may also include scheduled work.
    fn payment_item(&self, height: u64, transaction: u32, ordinal: u32) -> Result<(), Fail> {
        require(
            self.stage == Stage::BeforeEnvelope
                && self.height == height
                && u32::from(self.item) == transaction
                && ordinal == 0,
            codes::FIELD_RULE,
        )
    }
    #[cfg(test)]
    fn opening(&self, parent: B32, ordinal: u64, branch: B32, prefix: B32, index: u32) -> Result<(), Fail> {
        require(
            self.parent == parent
                && self.branch == branch
                && branch == prefix
                && u64::from(self.item) == ordinal
                && u32::from(self.item) == index,
            codes::FIELD_RULE,
        )
    }
}

// Only the inner action diff is returned. All reads and writes share
// the same charged state immediately after nonce and fee reservation.
#[cfg(test)]
fn opening_protection(
    state: &State,
    cx: &Cx<'_>,
    opening: OpeningInputs<'_>,
    position: Position,
    numbered: Verified,
    boundary: &Boundary<'_>,
    expected: Option<&B32>,
) -> Result<Protection, Fail> {
    let OpeningInputs { approved: a, domain: d, plan: p, rate: r, schedule } = opening;
    position.check(state, cx, Stage::Charged)?;
    require(!boundary.parent.is_witness() && !boundary.post.is_witness(), codes::FIELD_RULE)?;
    position.opening(numbered.parent(), numbered.ordinal(), a.position.branch, boundary.branch, boundary.index)?;
    numbered.validates(state, cx, a, d, schedule)?;
    let pin = numbered.pin();
    let growth = issuance::verify(state, cx, opening, Some(numbered.inventory()), Some(&pin))?;
    if growth.maximum > p.bound {
        return Err(invariant());
    }
    let protected = Protection::open(state, cx, a, d, p, r, schedule, boundary, expected)?;
    protected.verify_at(state)?;
    Ok(protected)
}

// Reserve a pair for the opening row and two reads per successor.
// Order charges the real meter before each lookup.
fn successors(budget: u64, read: u64, mut advance: impl FnMut() -> Result<bool, Fail>) -> Result<(), Fail> {
    let remaining = budget
        .checked_div(read.checked_mul(2).ok_or_else(invariant)?)
        .and_then(|v| v.checked_sub(1))
        .ok_or_else(invariant)?;
    for _ in 0..remaining {
        if advance()? {
            return Ok(());
        }
    }
    Err(Fail::field(codes::LIMIT, 0))
}

#[must_use]
pub(super) struct Payment<'a, 'ctx> {
    position: Position,
    permit: terminal::Permit<'a, 'ctx>,
    action: Action,
}

// After ordinary fee cover, before nonce or funds move.
pub(super) fn payment<'a, 'ctx>(
    state: &'a State,
    item: &'a Admitted,
    cx: &'a Cx<'ctx>,
    position: Position,
    count: CountInputs<'_, '_>,
    observed: &Observed<'_>,
    proof: Option<&approved::VerifiedVote>,
) -> Result<Payment<'a, 'ctx>, Fail> {
    let CountInputs { domain: d, plan: p, rate: r, reservation: terms, .. } = count;
    position.check(state, cx, Stage::BeforeEnvelope)?;
    let authority = approved::accepted_at(state, item, cx, position.branch, d, proof)?;
    let at = authority.action().request.at;
    position.payment_item(at.height, at.transaction, at.ordinal)?;
    let mut order = observed.order_at(state, position.branch, cx, d, (p, r), terms)?;
    if !order.already_pinned() {
        successors(cx.header.max_work, cx.params.rules.prices().read(), || order.advance())?;
    }
    let permit = terminal::prepare(state, item, cx, count, &order, authority.original(), &authority)?;
    Ok(Payment { position, permit, action: authority.action().clone() })
}
impl Payment<'_, '_> {
    pub(super) fn action(&self) -> &Action {
        &self.action
    }
    pub(super) fn envelope_bytes(&self, envelope: &Diff) -> Result<u64, Fail> {
        self.permit.envelope_bytes(envelope)
    }
    // Replace the final fee call once. An error discards the entire attempt.
    pub(super) fn settle(self, head: &Position, baseline: &Diff, done: Executed) -> Result<Executed, Fail> {
        require(&self.position == head, codes::FIELD_RULE)?;
        terminal::settle(self.permit, baseline, done)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn point() -> Position {
        Position {
            parent: [1; 32],
            branch: [2; 32],
            item: 7,
            tx: [3; 32],
            height: 12,
            at: 99,
            roots: ([4; 32], [5; 32]),
            stage: Stage::Charged,
        }
    }
    #[test]
    fn voted_act_requires_the_same_txs_item_before_the_envelope() {
        let mut p = point();
        assert!(p.payment_item(p.height, 7, 0).is_err());
        p.stage = Stage::BeforeEnvelope;
        assert!(p.payment_item(p.height, 7, 0).is_ok());
        for (height, transaction, ordinal) in
            [(p.height + 1, 7, 0), (p.height, 6, 0), (p.height, 7 + 65536, 0), (p.height, 7, 1)]
        {
            assert!(p.payment_item(height, transaction, ordinal).is_err());
        }
        p.item = u16::MAX;
        assert!(p.payment_item(p.height, u32::from(u16::MAX), 0).is_ok());
        assert!(p.payment_item(p.height, u32::MAX, 0).is_err());
    }
    #[test]
    fn opener_must_match_the_numbering_and_protected_work_positions() {
        let p = point();
        assert!(p.opening(p.parent, 7, p.branch, p.branch, 7).is_ok());
        for (a, n, b, c, i) in [
            ([6; 32], 7, p.branch, p.branch, 7),
            (p.parent, 7 + 65536, p.branch, p.branch, 7),
            (p.parent, 7, [6; 32], p.branch, 7),
            (p.parent, 7, p.branch, [6; 32], 7),
            (p.parent, 7, p.branch, p.branch, 7 + 65536),
        ] {
            assert!(p.opening(a, n, b, c, i).is_err());
        }
    }
    #[test]
    fn precharge_roots_or_equal_positions_on_a_witness_are_insufficient() {
        let p = point();
        let good = |full, roots, stage| p.point(full, roots, p.tx, p.height, p.at, stage).is_ok();
        assert!(good(true, p.roots, Stage::Charged));
        assert!(!good(false, p.roots, Stage::Charged));
        assert!(!good(true, p.roots, Stage::BeforeEnvelope));
        assert!(!good(true, ([6; 32], p.roots.1), Stage::Charged));
        assert!(!good(true, (p.roots.0, [6; 32]), Stage::Charged));
        for (tx, height, at) in [([6; 32], 12, 99), (p.tx, 13, 99), (p.tx, 12, 100)] {
            assert!(p.point(true, p.roots, tx, height, at, Stage::Charged).is_err());
        }
    }
    #[test]
    fn session_budget_includes_the_original_pair_and_cannot_wrap() {
        for (budget, read) in [(0, 1), (39, 10), (u64::MAX, 0), (u64::MAX, u64::MAX)] {
            assert!(successors(budget, read, || panic!("unpaid successor")).is_err());
        }
        let mut n = 0;
        assert!(successors(59, 10, || {
            n += 1;
            Ok(false)
        })
        .is_err());
        assert_eq!(n, 1);
        assert!(successors(40, 10, || Ok(true)).is_ok());
    }
    #[test]
    fn first_proven_successor_or_unresolved_row_ends_the_walk() {
        for unresolved in [false, true] {
            let mut n = 0;
            let answer = successors(800, 10, || {
                n += 1;
                match n {
                    1 => Ok(false),
                    2 if unresolved => Err(invariant()),
                    2 => Ok(true),
                    _ => panic!("replacement session"),
                }
            });
            assert_eq!(n, 2);
            assert_eq!(answer.is_err(), unresolved);
        }
    }
}

pub(crate) mod voted;
pub(crate) use charged::vote_at;
pub use charged::with_batch;
mod charged;
#[cfg(test)]
pub(super) use charged::assert_no_selection;
