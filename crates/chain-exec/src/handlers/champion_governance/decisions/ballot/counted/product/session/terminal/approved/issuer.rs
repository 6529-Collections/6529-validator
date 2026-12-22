//! Bind the original voted spending authority to a separately authorized
//! payment in the first eligible session. This only observes the state
//! before the fee envelope. Settlement consumes both identifiers atomically.
use super::super::series::{
    history,
    successor::{Finding, Observed, Pick},
};
use super::*;
use chain_tx::champion_lifecycle::voted;

mod draft;
pub(in super::super::super::super) use draft::draft_pay;

pub(in super::super::super::super) struct Inputs<'a, 'ctx> {
    pub observed: &'a Observed<'ctx>,
    pub current: Action,
    pub body: &'a voted::Body,
}

struct Prior {
    opening: Opening,
    assignment: B32,
    act: lifecycle::Act,
    spending: SpendingSource,
    terms: life::vote_terms::Terms,
}

// Rebuild the offer from the approved opening record. An ACT submitted
// for payment cannot supply the old recipient, allowances or document.
fn prior(s: &State, d: &Domain, winner: &B32) -> Result<Prior, Fail> {
    let approved = admission::issuer::original(s, d, winner)?;
    reconstruct(d, winner, approved)
}

fn reconstruct(d: &Domain, winner: &B32, old: admission::issuer::Original) -> Result<Prior, Fail> {
    let vote = digest(d)?;
    let b = &d.binding;
    valid(
        d.kind == 1
            && match d.mode {
                1 | 2 => d.action == *winner,
                3 => d.ranked.contains(winner),
                _ => false,
            },
    )?;
    let act = old.act;
    let limits = old.limits;
    let terms = old.terms;
    let offer = Offer {
        network: d.network,
        champion: b.champion,
        revision: b.version,
        policy: d.policy,
        vote,
        winner: *winner,
        asset: old.asset,
        payment: Payment { recipient: act.recipient, amount: act.amount, mandate: act.mandate },
    };
    same_effect(&offer, &act)?;
    valid(
        old.source == b.source
            && old.asset != ZERO32
            && act.digest(&d.network, &old.asset, &b.champion, b.version) == *winner
            && old.protected == 1
            && old.founder != ZERO32
            && old.founder != b.champion
            && old.charter != ZERO32
            && old.assignment != ZERO32
            && old.original.id != ZERO32
            && old.original.starts <= b.opens
            && b.opens < old.original.ends
            && b.closes < old.deadline
            && old.deadline != u64::MAX
            && old.deadline <= old.envelope_expires
            && old.deadline <= b.expires
            && b.expires <= act.expires,
    )?;
    let document =
        terms.document(&d.network, &old.founder, &old.asset, &act.recipient, limits.per_act, limits.per_day)?;
    let policy = membership::ClosePolicy {
        terms: document,
        exclude_shared: terms.exclude_shared,
        exclude_champions: terms.exclude_champions,
    };
    valid(
        document != ZERO32
            && policy.commitment() == d.policy
            && terms.mode == d.mode
            && terms.quorum_bps == d.quorum_bps
            && b.opens.checked_add(terms.duration_ms) == Some(b.closes),
    )?;
    Ok(Prior {
        opening: Opening {
            offer,
            original: old.original,
            deadline: old.deadline,
            envelope_expires: old.envelope_expires,
            limits,
        },
        assignment: old.assignment,
        act,
        spending: SpendingSource { founder: old.founder, protected: old.protected, charter: old.charter, document },
        terms,
    })
}

// The session history reader meters the two original-record reads.
pub(in super::super::super::super) fn opening(s: &State, d: &Domain, winner: &B32) -> Result<(Opening, B32), Fail> {
    let old = prior(s, d, winner)?;
    Ok((old.opening, old.assignment))
}

fn bind_vote(d: &Domain, old: &Prior, seal: Seal, b: &voted::Body) -> Result<(), Fail> {
    let opening = old.opening;
    same_seal(&seal, &Seal { opening, ..seal })?;
    let offer = opening.offer;
    let terms = &old.terms;
    valid(
        b.phase == voted::PAY
            && b.champion == offer.champion
            && b.version == offer.revision
            && b.asset == offer.asset
            && b.winner == offer.winner
            && b.vote == offer.vote
            && b.vote == seal.expected.vote
            && b.cut == seal.expected.cut
            && b.policy == offer.policy
            && b.plan == d.plan
            && (1..u64::MAX).contains(&b.bound)
            && b.action == d.action
            && b.opens == d.binding.opens
            && b.closes == d.binding.closes
            && b.expires == d.binding.expires
            && b.deadline == opening.deadline
            && b.mode == d.mode
            && b.quorum_bps == d.quorum_bps
            && b.group == terms.group
            && b.group_version == terms.version
            && b.exclude_shared == terms.exclude_shared
            && b.exclude_champions == terms.exclude_champions,
    )
}

fn bind_action(cx: &Cx<'_>, item: &Admitted, offer: &Offer, current: &Action, b: &voted::Body) -> Result<(), Fail> {
    let h = cx.header;
    let now = cx.block.time_ms;
    let pos = cx.fee.and_then(|fee| fee.champion_position()).ok_or_else(invariant)?;
    valid(
        pos.matches(cx)
            && pos.op == lifecycle::ACT
            && pos.op_version() == voted::VERSION
            && pos.admitted_body() == &item.tx.body
            && pos.wire_size() == item.size
            && std::ptr::eq(h, &item.tx.header)
            && item.tx_id == *cx.tx_id
            && item.tx.op_type == pos.op
            && item.op.code() == pos.op
            && item.tx.op_version == pos.op_version()
            && item.op.version() == pos.op_version()
            && item.tx.network_id == offer.network
            && cx.params.network_id == offer.network
            && cx.params.currency_asset == offer.asset
            && h.principal == offer.champion
            && h.not_before <= now
            && now < h.expires_at
            && h.expires_at == b.fee_expires
            && h.tip_per_ru == 0
            && h.max_fee == b.max_fee
            && h.max_work == b.max_work
            && item.size != 0
            && u32::try_from(item.size).is_ok_and(|n| n <= b.max_bytes),
    )?;
    valid(voted::parse(&item.tx.body).map_err(Fail::Rule)? == *b && b.expect_source(&offer.network, h) == b.source)?;
    let at = decisions::Point { height: pos.height, transaction: pos.transaction, ordinal: 0 };
    bind_request(offer, current, b, at, now)
}

fn bind_request(offer: &Offer, current: &Action, b: &voted::Body, at: decisions::Point, now: u64) -> Result<(), Fail> {
    let [proof] = b.proofs.as_slice() else {
        return Err(Fail::field(codes::FIELD_RULE, 0));
    };
    let r = &current.request;
    same_effect(offer, &proof.act)?;
    valid(
        current.asset == offer.asset
            && current.payments.as_slice() == [offer.payment]
            && r.network == offer.network
            && r.champion == offer.champion
            && r.version == offer.revision
            && r.source == b.source
            && r.committee_source == b.committee_source
            && r.term == b.term
            && r.revision == b.revision
            && r.roster_root == b.roster_root
            && r.at == at
            && r.authority_at.height == b.authority_height
            && r.authority_at.transaction == b.authority_item
            && r.authority_at.ordinal == 0
            && r.authority_at.height < r.at.height
            && r.wake == now / DAY_MS
            && r.expires <= b.fee_expires
            && r.digest != ZERO32
            && r.digest == proof.act.digest(&r.network, &offer.asset, &r.champion, r.version)
            && decisions::payment::body(r, &offer.payment) == proof.act,
    )?;
    let charge = decisions::budget::Charge {
        champion: r.champion,
        budget: ZERO32,
        quote: ZERO32,
        op: lifecycle::ACT,
        term: r.term,
        revision: r.revision,
        subject: r.digest,
        amount: b.max_fee,
    };
    let hold = decisions::budget::Charge { op: decisions::APPLY, amount: 0, ..charge };
    valid(current.charge == charge && current.hold == hold)
}

fn bind_session(
    binding: &Binding,
    old: &Prior,
    first: Pick,
    current: (Session, B32),
    body: &voted::Body,
) -> Result<(), Fail> {
    let row = first.row;
    let opening = &old.opening;
    // A session that spans the vote close keeps its exact assignment.
    // Rotation can only supply a later row in the verified series.
    if row == opening.original {
        valid(first.assignment == old.assignment && binding.closes < row.ends)?;
    } else {
        valid(row.id != opening.original.id && row.ordinal > opening.original.ordinal)?;
    }
    valid(
        current == (row, first.assignment)
            && first.assignment != ZERO32
            && first.assignment == body.assignment
            && row.id == body.session
            && row.ordinal == body.session_ordinal
            && row.starts == body.session_start
            && row.ends == body.session_end
            && first.from == binding.closes.max(row.starts)
            && first.until == opening.deadline.min(row.ends),
    )
}

// The approved principal is single-use. Unused daily room cannot expand it.
// Only the actual fee reserve has to fit. Other daily outflows reduce room
// even when the dedicated principal and fee counters have a smaller sum.
fn remaining(prior: Limits, live: Limits, amount: u128, spent: u128, paid: u128, out: u128) -> Result<u128, Fail> {
    let limit = || Fail::field(codes::LIMIT, 0);
    require(
        amount != 0
            && amount <= prior.per_act.min(live.per_act)
            && spent.checked_add(amount).is_some_and(|n| n <= prior.per_day.min(live.per_day))
            && spent.checked_add(paid).is_some_and(|n| n <= out)
            && live.max_fee != 0
            && live.max_fee <= prior.max_fee
            && live.bytes != 0
            && live.bytes <= prior.bytes
            && live.work != 0
            && live.work <= prior.work,
        codes::LIMIT,
    )?;
    let headroom =
        prior.total_out.min(live.total_out).checked_sub(out).and_then(|n| n.checked_sub(amount)).ok_or_else(limit)?;
    amount.checked_add(headroom.min(live.max_fee)).ok_or_else(limit)
}

pub(in super::super::super::super) fn issue(
    s: &State,
    item: &Admitted,
    cx: &Cx<'_>,
    branch: B32,
    d: &Domain,
    supplied: Inputs<'_, '_>,
) -> Result<VerifiedVote, Fail> {
    let Inputs { observed, current, body } = supplied;
    observed.same_head(s, branch)?;
    let (_, Finding::Current(first)) = observed.report(cx, d)? else {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
    };
    let seal = observed.seal();
    // Two origin reads, three spend keys and the completed count, two
    // seven-record charter views, the live grant, four counters and payer.
    // The session reader meters its own records. The operation's base
    // work must cover the independent committee approval.
    cx.meter.add(cx.params.rules.prices().read().checked_mul(26).ok_or_else(invariant)?)?;
    let old = prior(s, d, &body.winner)?;
    bind_vote(d, &old, seal, body)?;
    let offer = &old.opening.offer;
    bind_action(cx, item, offer, &current, body)?;
    available(s, d, seal.expected, body.source, body.winner)?;
    let committee = decisions::approved_voted(s, cx, body)?;
    let r = &current.request;
    let crate::Signer::SessionKey { key_id, grant_id, grant } = cx.signer else {
        return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0));
    };
    valid(
        committee.network == r.network
            && committee.champion == r.champion
            && committee.term == r.term
            && committee.revision == r.revision
            && committee.source == r.committee_source
            && committee.roster_root == r.roster_root
            && committee.at == r.authority_at
            && committee.key_id == *key_id
            && committee.grant_id == *grant_id
            && cx.header.key_id == *key_id
            && cx.header.auth_ref == *grant_id,
    )?;
    let now = cx.block.time_ms;
    let issued = body.issued_at;
    let live = typed::get::<crate::typed::Capability, _>(s, &keys::capability(grant_id))?;
    let expires = grant_window(&live, grant, issued, now)?;
    let session = history::current(s, cx, d, &committee)?;
    bind_session(&d.binding, &old, first, session, body)?;
    window(&d.binding, &old.opening, first.row, session.0, issued, now, (r.expires, expires))?;
    let pos = cx.fee.and_then(|fee| fee.champion_position()).ok_or_else(invariant)?;
    let (per_act, per_day) = old.spending.limits(pos.parent_state, s, offer)?;
    let (spent, paid) = Before::load(s, &r.champion, now, &offer.asset)?.totals();
    let payer = typed::get::<crate::typed::Champion, _>(s, &keys::champion(&r.champion))?;
    let out = chain_tx::champions::out_today(payer.out_day, payer.out_today, now);
    let live = Limits {
        per_act,
        per_day,
        total_out: payer.daily_out_cap,
        max_fee: body.max_fee,
        bytes: body.max_bytes,
        work: body.max_work,
    };
    let remaining = remaining(old.opening.limits, live, offer.payment.amount, spent, paid, out)?;
    Ok(VerifiedVote {
        point: PointOfUse {
            position: admission::Position {
                branch,
                height: cx.block.height,
                at: now,
                tx: item.tx_id,
                principal: cx.header.principal,
            },
            roots: s.roots(),
        },
        seal,
        first: first.row,
        original: old.act,
        action: current,
        committee,
        spending: old.spending,
        issued,
        remaining,
    })
}

#[cfg(test)]
mod tests;
