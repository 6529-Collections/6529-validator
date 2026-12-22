//! A member may review a proposed first payment before signing it.
//! The state includes the current slot's system work, before any reserve
//! or transaction. This view can neither authorize nor execute a payment.
use super::*;
use successor::{Finding, Prefix};

pub(in super::super::super::super::super) struct Draft<'a> {
    state: &'a State,
    timeline: &'a Timeline<'a>,
    context: B32,
    seal: Seal,
    prefix: Prefix,
    finding: Finding,
}

fn context(state: &State, cx: &Cx<'_>, parent: &B32) -> Result<B32, Fail> {
    let at = cx.fee.and_then(|fee| fee.champion_position()).ok_or_else(absent)?;
    joint(cx)?;
    valid(
        at.is_member_draft()
            && at.matches(cx)
            && at.op == lifecycle::ACT
            && at.op_version() == chain_tx::champion_lifecycle::voted::VERSION
            && at.transaction == 0
            && at.ordinal == 0
            && at.tx_id != ZERO32
            && at.parent_root == *parent
            && *parent != ZERO32
            && cx.header.key_type == 2
            && cx.header.auth_ref != ZERO32
            && !state.is_witness(),
    )?;
    let roots = state.roots();
    let prefix = Abi::tagged("6529.ChampionPaymentPreview.v1")
        .bytes32(&at.network)
        .bytes32(parent)
        .bytes32(&at.tx_id)
        .uint(at.height.into())
        .uint(at.time_ms.into())
        .bytes32(&roots.0)
        .bytes32(&roots.1)
        .hash();
    valid(prefix != ZERO32)?;
    Ok(prefix)
}

impl Draft<'_> {
    pub(in super::super::super::super::super) fn same_draft(&self, state: &State, cx: &Cx<'_>) -> Result<(), Fail> {
        let t = timeline(cx)?;
        valid(
            std::ptr::eq(self.state, state)
                && std::ptr::eq(self.timeline, t)
                && context(state, cx, &t.parent().root)? == self.context,
        )
    }
    pub(in super::super::super::super::super) fn report(
        &self,
        cx: &Cx<'_>,
        d: &Domain,
    ) -> Result<(Prefix, Finding), Fail> {
        self.same_draft(self.state, cx)?;
        valid(d.network == cx.params.network_id && digest(d)? == self.seal.expected.vote)?;
        Ok((self.prefix, self.finding))
    }
    pub(in super::super::super::super::super) fn seal(&self) -> Seal {
        self.seal
    }
}

pub(in super::super::super::super::super) fn draft<'s>(
    state: &'s State,
    cx: &Cx<'s>,
    d: &Domain,
    expected: Expected,
    winner: &B32,
) -> Result<Draft<'s>, Fail> {
    let t = timeline(cx)?;
    let context = context(state, cx, &t.parent().root)?;
    valid(
        d.kind == 1
            && d.binding.op == lifecycle::ACT
            && d.network == t.network()
            && d.binding.champion == cx.header.principal
            && d.binding.champion != ZERO32
            && cx.block.time_ms > d.binding.closes
            && *winner != ZERO32,
    )?;
    reads(cx, 2)?;
    let opening = approved::issuer::opening(state, d, winner)?;
    valid(opening.0.offer.winner == *winner && opening.0.offer.vote == expected.vote)?;
    let source = grant::Source { state, cx, timeline: t, champion: d.binding.champion, prefix: context, index: 0 };
    let (survey, mark) = replay::project(source, d, expected, opening)?;
    let (seal, prefix, finding) = survey.preview(state, cx, d, mark)?;
    Ok(Draft { state, timeline: t, context, seal, prefix, finding })
}
