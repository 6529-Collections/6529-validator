//! Ordered actions in a received, checked block. Selection is delayed
//! until the real execution prefix exists. This module accepts no public
//! callback, caller-supplied branch or independently decoded journal row.
use crate::handlers::champion_governance::decisions::voted;
pub use crate::handlers::champion_governance::decisions::with_batch;
use crate::{fees, handlers::Cx, system::SystemRun, ExecError, Executed, Fail};
use chain_state::{Diff, Prepared, State};
use chain_tx::{
    champion_lifecycle::{voted as wire, ACT},
    codes,
    envelope::Admitted,
    hash::{B32, ZERO32},
    ops::Op,
    schedule::{schedule_root, Schedule},
};

mod draft;
pub use crate::handlers::champion_governance::authority::{MemberCheck, WalletCheck, WalletRole};
pub use draft::{check_member, check_wallet};

pub mod history;
mod numbered;
pub use numbered::Numbered;

// The selection owner must pin its current journal through the synchronous
// frame call. It must issue this independently of the stored authorization.
// A slot digest cannot be inferred from a final set of key-value writes.
struct Selection {
    generation: u64,
    branch: B32,
    parent: B32,
    parent_height: u64,
    from: u64,
    to: u64,
    body: B32,
    txs: B32,
    context: B32,
    active_schedule: B32,
    step: B32,
    slots: Diff,
    prior: Vec<(B32, Executed)>,
    prior_ru: u64,
    anchor: Prepared,
    item: u16,
    tx: B32,
}

/// The only externally visible handle is consumed. No public constructor,
/// deserialization, clone or caller-supplied continuation is supported.
#[must_use]
pub struct Opening<'a> {
    journal: &'a mut history::Journal,
    issuer: Box<dyn Issuer + 'a>,
    last: Option<u16>,
}

/// Observations, never a grant. Every phase is cumulative over the very
/// same parent, including the entry after all preceding settled transactions.
pub struct Frame<'a> {
    pub base: &'a State,
    pub parent: B32,
    pub parent_height: u64,
    pub from: u64,
    pub to: u64,
    pub body: B32,
    pub txs: B32,
    pub context: B32,
    pub item: u16,
    pub schedule: &'a Schedule,
    pub slots: &'a Diff,
    pub system: &'a Diff,
    pub votes: &'a Diff,
    pub auth: &'a Diff,
    pub faults: &'a Diff,
    pub ran: &'a SystemRun,
    pub items_work: u64,
    pub archive: Option<&'a crate::count_service::Recovery<'a>>,
    pub entry: &'a Diff,
    pub prior: &'a [(B32, Executed)],
    pub prior_ru: u64,
}

pub(crate) struct Evidence<'a> {
    pub(crate) generation: u64,
    pub(crate) branch: B32,
    pub(crate) step: B32,
    pub(crate) timeline: &'a fees::Timeline<'a>,
    pub(crate) numbered: Option<Numbered>,
    frame: Frame<'a>,
}

impl<'a> std::ops::Deref for Evidence<'a> {
    type Target = Frame<'a>;
    fn deref(&self) -> &Self::Target {
        &self.frame
    }
}

pub(crate) trait Continuation {
    fn accepts(&self, item: &Admitted) -> bool;
    fn attempt(
        self: Box<Self>,
        evidence: &Evidence<'_>,
        item: &Admitted,
        cx: &Cx<'_>,
        envelope: &Diff,
        reserved: &Diff,
    ) -> Result<Diff, Fail>;
}

// Admission authority is looked up only after the checked prefix is
// observed. Each borrow is confined to that transaction, including settle.
pub(crate) trait Issuer {
    fn open<'a>(
        &'a mut self,
        evidence: &'a Evidence<'a>,
        item: &'a Admitted,
    ) -> Result<Box<dyn Continuation + 'a>, Fail>;

    fn terminal<'a>(&'a mut self, evidence: &'a Evidence<'a>, item: &'a Admitted) -> Result<voted::Terminal<'a>, Fail>;
}

pub(crate) fn is_ballot(item: &Admitted) -> bool {
    // The private committee rehearsal has an older, independent ballot.
    item.tx.network_id == chain_tx::ids::NETWORK_ID_CHAIN_1
        && matches!((item.tx.op_type, item.tx.op_version), (0x1113, 1 | 2))
}

pub(crate) fn is_ballot_in(item: &Admitted, rules: &chain_tx::Rules) -> bool {
    is_ballot(item)
        || (matches!((item.tx.op_type, item.tx.op_version), (0x1113, 1 | 2))
            && item.tx.network_id == rules.network_id
            && item.tx.header.rule_version == rules.version
            && chain_tx::actions::active(rules))
}

/// Select with the complete execution profile on both block and pool paths.
/// Older private committee ballots do not use the paid count journal.
pub fn needs_in(item: &Admitted, rules: &chain_tx::Rules) -> bool {
    matches!((item.tx.op_type, item.tx.op_version), (ACT, 4)) || is_ballot_in(item, rules)
}

/// Whether a protected position is mandatory. Admission still validates
/// the wire version and the complete declared envelope before dispatch.
pub fn needs(item: &Admitted) -> bool {
    matches!((item.tx.op_type, item.tx.op_version), (ACT, 4)) || is_ballot(item)
}

fn advance_position(last: &mut Option<u16>, item: u16, prior: usize) -> Result<(), Fail> {
    if prior != usize::from(item) || last.is_some_and(|n| n >= item) {
        return Err(Fail::Stop(ExecError::Invariant("discontinuous ordered position")));
    }
    *last = Some(item);
    Ok(())
}

enum Action<'a> {
    Open(Box<dyn Continuation + 'a>),
    Vote,
    Terminal(Box<voted::Terminal<'a>>),
}

impl Action<'_> {
    fn accepts(&self, item: &Admitted, rules: &chain_tx::Rules) -> bool {
        match self {
            Self::Open(open) => open.accepts(item),
            Self::Terminal(owner) => owner.accepts(item),
            Self::Vote => {
                let h = &item.tx.header;
                is_ballot_in(item, rules)
                    && item.op.code() == item.tx.op_type
                    && item.op.version() == item.tx.op_version
                    && h.key_type == 1
                    && h.auth_ref == ZERO32
                    && matches!(item.tx.signatures.as_slice(), [sig] if sig.key_type == 1 && sig.role == 0)
            }
        }
    }
}

pub(crate) struct Dispatch<'a> {
    evidence: &'a Evidence<'a>,
    action: Action<'a>,
    terminal_entry: Option<Box<State>>,
}

impl<'a> Opening<'a> {
    // The journal lives with the active lease. It is exclusively borrowed
    // while this frame executes and while any issued action is alive.
    pub(crate) fn batch(journal: &'a mut history::Journal, issuer: impl Issuer + 'a) -> Self {
        Self { journal, issuer: Box::new(issuer), last: None }
    }

    /// A copy carries only the verified principal numbering for the
    /// projected parent. Every trial must independently bind a fresh lease.
    pub fn numbered(&self) -> Option<Numbered> {
        self.journal.numbered()
    }

    pub(crate) fn enter<R>(
        &mut self,
        frame: Frame<'_>,
        item: &Admitted,
        prior_ru: u64,
        timeline: &fees::Timeline<'_>,
        run: impl FnOnce(Dispatch<'_>) -> Result<R, ExecError>,
    ) -> Result<R, Fail> {
        advance_position(&mut self.last, frame.item, frame.prior.len())?;
        let version = self.journal.advance()?;
        let numbered = self.journal.numbered();
        let selected = self.journal.select(timeline, &frame, item)?.selected()?;
        if frame.base.is_witness()
            || !frame.base.is_base_of(&selected.anchor)
            || selected.parent == ZERO32
            || selected.branch == ZERO32
            || selected.step == ZERO32
            || selected.body == ZERO32
            || selected.tx == ZERO32
            || selected.parent != frame.parent
            || selected.parent_height != frame.parent_height
            || frame
                .archive
                .is_some_and(|archive| !archive.matches(&frame.parent, frame.parent_height, frame.to, frame.schedule))
            || selected.from != frame.from
            || selected.to != frame.to
            || frame.from >= frame.to
            || selected.body != frame.body
            || selected.txs != frame.txs
            || selected.context != frame.context
            || selected.active_schedule != schedule_root(frame.schedule.activated(frame.to))
            || &selected.slots != frame.slots
            || selected.item != frame.item
            || usize::from(frame.item) != frame.prior.len()
            || selected.tx != item.tx_id
            || selected.prior.as_slice() != frame.prior
            || selected.prior_ru != frame.prior_ru
            || prior_ru != frame.prior_ru
            || selected.generation != version
            || version == 0
        {
            return Err(Fail::Stop(ExecError::Invariant("ordered position changed at dispatch")));
        }
        // This seam never replaces an alternative envelope or a composite
        // handler. Its consumer must recognize exactly the approved opening.
        let h = &item.tx.header;
        let rules = frame.schedule.rules_at(frame.to).ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))?;
        if !needs_in(item, rules)
            || h.is_epoch_key()
            || h.principal == ZERO32
            || h.fee_mode != 3
            || h.sponsor_ref != ZERO32
            || (!is_ballot_in(item, rules) && h.tip_per_ru != 0)
            || fees::is_personal_act(item)
            || crate::wallet::handles(item)
            || matches!(&item.op, Op::MixedRequest(_) | Op::ProposalApprove3(_))
        {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
        }
        let evidence = Evidence {
            generation: selected.generation,
            branch: selected.branch,
            step: selected.step,
            timeline,
            numbered,
            frame,
        };
        let action = if item.tx.op_type == ACT {
            if item.tx.signatures.len() != 1 {
                return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0));
            }
            match wire::parse(&item.tx.body).map_err(Fail::Rule)?.phase {
                wire::OPEN if h.key_type == 1 && h.auth_ref == ZERO32 => {
                    Action::Open(self.issuer.open(&evidence, item)?)
                }
                wire::PAY if h.key_type == 2 && h.auth_ref != ZERO32 => {
                    Action::Terminal(Box::new(self.issuer.terminal(&evidence, item)?))
                }
                wire::OPEN | wire::PAY => return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0)),
                _ => return Err(Fail::field(codes::NOT_RELEASED, 0)),
            }
        } else {
            Action::Vote
        };
        if !action.accepts(item, rules) {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
        }
        // A terminal must prepare at the immutable state before any
        // envelope. A cumulative prefix is applied exactly once.
        let terminal_entry = if matches!(&action, Action::Terminal(_)) {
            let mut before = evidence.base.fork();
            before
                .apply(evidence.entry)
                .map_err(|_| Fail::Stop(ExecError::Invariant("ordered terminal prefix did not apply")))?;
            Some(Box::new(before))
        } else {
            None
        };
        run(Dispatch { evidence: &evidence, action, terminal_entry }).map_err(Fail::Stop)
    }
}

impl Dispatch<'_> {
    pub(crate) fn is_terminal(&self) -> bool {
        matches!(&self.action, Action::Terminal(_))
    }

    pub(crate) fn terminal_inputs(&self) -> Result<voted::Inputs<'_>, Fail> {
        match (&self.action, self.terminal_entry.as_deref()) {
            (Action::Terminal(owner), Some(entry)) => owner.inputs(self.evidence, entry),
            _ => Err(Fail::field(codes::NOT_RELEASED, 0)),
        }
    }

    pub(crate) fn is_vote(&self) -> bool {
        matches!(&self.action, Action::Vote)
    }

    pub(crate) fn check(&self, item: &Admitted, cx: &Cx<'_>) -> Result<(), Fail> {
        let fail = || Fail::field(codes::NOT_RELEASED, 0);
        let e = self.evidence;
        if !std::ptr::eq(cx.header, &item.tx.header)
            || *cx.tx_id != item.tx_id
            || e.parent_height.checked_add(1) != Some(cx.block.height)
            || cx.block.time_ms < cx.header.not_before
            || cx.block.time_ms >= cx.header.expires_at
            || e.schedule.slot_start_ms(e.to) != Some(cx.block.time_ms)
            || e.schedule.rules_at(e.to) != Some(&cx.params.rules)
            || cx.meter.out_of_work()
        {
            return Err(fail());
        }
        let fee = cx.fee.ok_or_else(fail)?;
        if fee.block.ru_so_far != e.prior_ru {
            return Err(fail());
        }
        if self.is_vote() {
            fees::ballot_reserve(fee, item)?;
        } else {
            fees::personal_reserve(fee, cx.header)?;
        }
        Ok(())
    }

    pub(crate) fn vote_at(
        self,
        state: &mut dyn chain_state::state::StateWrite,
        item: &Admitted,
        cx: &Cx<'_>,
    ) -> Result<(), Fail> {
        if !self.is_vote() || !self.action.accepts(item, &cx.params.rules) {
            return Err(Fail::field(codes::NOT_RELEASED, 0));
        }
        self.check(item, cx)?;
        crate::handlers::champion_governance::vote_at(state, cx, item, self.evidence)
    }

    pub(crate) fn attempt(self, item: &Admitted, cx: &Cx<'_>, envelope: &Diff, reserved: &Diff) -> Result<Diff, Fail> {
        self.check(item, cx)?;
        match self.action {
            Action::Open(open) => open.attempt(self.evidence, item, cx, envelope, reserved),
            _ => Err(Fail::field(codes::NOT_RELEASED, 0)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_queue_accepts_interleaving_but_never_replays_or_skips_a_prior_row() {
        let mut last = None;
        advance_position(&mut last, 0, 0).unwrap();
        advance_position(&mut last, 2, 2).unwrap();
        assert!(advance_position(&mut last, 2, 2).is_err());
        assert!(advance_position(&mut last, 1, 1).is_err());
        assert!(advance_position(&mut last, 3, 2).is_err());
        assert!(advance_position(&mut last, 3, 4).is_err());
        assert_eq!(last, Some(2));
        advance_position(&mut last, 3, 3).unwrap();
        advance_position(&mut last, u16::MAX, usize::from(u16::MAX)).unwrap();
        assert!(advance_position(&mut last, 0, 0).is_err());
    }
}
