//! Frame-borrowed ballot actions. The enclosing charged execution owns
//! nonce and fee settlement. An unsuccessful attempt drops all inner effects.
use super::super::super::{
    admission::{
        issuance::{live, registry},
        issuer,
    },
    ordinary,
};
use super::super::voted;
use super::*;
use crate::handlers::champion_governance::authority_history;
use crate::ordered::{self, Continuation, Evidence, Issuer};
use chain_tx::champion_lifecycle::{voted as wire, ACT};
struct Batch;
struct Open<'a> {
    evidence: &'a Evidence<'a>,
    item: &'a Admitted,
}
pub fn with_batch<'a>(lease: &'a mut ordered::history::Lease<'_>) -> Result<ordered::Opening<'a>, Fail> {
    Ok(ordered::Opening::batch(lease.journal(), Batch))
}
impl Issuer for Batch {
    fn open<'a>(
        &'a mut self,
        evidence: &'a Evidence<'a>,
        item: &'a Admitted,
    ) -> Result<Box<dyn Continuation + 'a>, Fail> {
        let open = Open { evidence, item };
        exact(open.accepts(item))?;
        Ok(Box::new(open))
    }
    fn terminal<'a>(&'a mut self, e: &'a Evidence<'a>, item: &'a Admitted) -> Result<voted::Terminal<'a>, Fail> {
        voted::bind(e, item)
    }
}
impl Continuation for Open<'_> {
    fn accepts(&self, item: &Admitted) -> bool {
        std::ptr::eq(item, self.item)
            && item.tx_id != ZERO32
            && (item.tx.op_type, item.tx.op_version) == (ACT, 4)
            && wire::parse(&item.tx.body).is_ok_and(|body| body.phase == wire::OPEN)
    }
    fn attempt(
        self: Box<Self>,
        e: &Evidence<'_>,
        item: &Admitted,
        cx: &Cx<'_>,
        envelope: &Diff,
        reserved: &Diff,
    ) -> Result<Diff, Fail> {
        exact(
            self.accepts(item)
                && std::ptr::eq(self.evidence, e)
                && std::ptr::eq(cx.header, &item.tx.header)
                && *cx.tx_id == item.tx_id
                && exact_time(e.schedule, e.to, cx.block.time_ms)
                && e.generation != 0
                && e.parent_height.checked_add(1) == Some(cx.block.height)
                && e.prior.len() == usize::from(e.item),
        )?;
        // Derive both views here from the accepted ordered prefix once.
        // The charter uses before, while issuance uses the verified reserve.
        let before = rooted(e.base, e.entry)?;
        let views = Views { price: rooted(&before, envelope)?, handler: rooted(&before, reserved)? };
        let reserve = fees::personal_reserve(cx.fee.ok_or_else(invariant)?, cx.header)?;
        reserve_matches(&before, &views, item, &cx.params.currency_asset, reserve)?;
        exact(work::new_state_bytes(&before, envelope)? == cx.meter.envelope_bytes() && cx.meter.handler_bytes() == 0)?;
        let (plan, rate, capacity) = ordinary::price::plan(cx, item, e.schedule)?;
        let (d, terms) = issuer::assemble(e.base, cx, item, &plan, capacity)?;
        let numbers = registry::Numbered::accepted(e)?;
        let (a, verified, parties) =
            live::approve((&views.handler, &before), cx, e, item, reserved, (&d, &plan, rate, &terms), &numbers)?;
        exact(verified.parent() == e.parent && verified.ordinal() == u64::from(e.item))?;
        verified.validates(&views.handler, cx, &a, &d, e.schedule)?;
        let id = digest(&d)?;
        let (_, diff) = attempt(&views, cx.meter, |s| {
            ordinary::register(s, cx, &d, &plan, rate, &a, e.item)?;
            issuer::record(s, &d, &parties)?;
            authority_history::admit_all(s, &d.network, &d.binding.champion, &id, &parties.pairs(), cx.block.time_ms)?;
            validate_receipt(s, &d, &a.receipt)
        })?;
        Ok(diff)
    }
}
pub(crate) fn vote_at(s: &mut dyn StateWrite, cx: &Cx<'_>, item: &Admitted, e: &Evidence<'_>) -> Result<(), Fail> {
    exact(item.tx.op_type == chain_tx::champion_governance::VOTE && *cx.tx_id == item.tx_id)?;
    match item.tx.op_version {
        1 => super::super::super::admission::indexed::cast(s, cx, &item.tx.body, e.branch),
        2 => ordinary::paid(s, cx, &item.tx.body, e.archive.ok_or_else(invariant)?).map(|_| ()),
        _ => Err(Fail::field(codes::NOT_RELEASED, 0)),
    }
}
