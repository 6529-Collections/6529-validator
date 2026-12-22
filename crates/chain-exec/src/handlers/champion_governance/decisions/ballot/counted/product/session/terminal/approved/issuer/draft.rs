//! Read-only member review before signing a voted payment. The submitted
//! message, the winner and the first eligible committee are independent
//! evidence. This path never produces executable authority.
use super::*;
use crate::handlers::champion_governance::authority::MemberCheck;
use chain_tx::envelope::MemberDraft;

fn projected(cx: &Cx<'_>, draft: &MemberDraft, b: &voted::Body, check: &MemberCheck) -> Result<Action, Fail> {
    let tx = draft.signed_tx();
    let p = cx.fee.and_then(|f| f.champion_position()).ok_or_else(invariant)?;
    let h = cx.header;
    let wire = draft.projected_size();
    valid(
        p.is_member_draft()
            && p.matches(cx)
            && p.op == lifecycle::ACT
            && p.op_version() == voted::VERSION
            && p.ordinal == 0
            && p.admitted_body() == &tx.body
            && p.wire_size() == wire
            && wire != 0
            && tx.header == *h
            && tx.signatures.is_empty()
            && tx.network_id == p.network
            && tx.op_type == p.op
            && tx.op_version == p.op_version()
            && draft.op().code() == p.op
            && draft.op().version() == p.op_version()
            && draft.tx_id() == *cx.tx_id
            && b.phase == voted::PAY
            && b.champion == h.principal
            && h.fee_mode == 3
            && h.key_type == 2
            && h.sponsor_ref == ZERO32
            && h.tip_per_ru == 0
            && h.not_before <= p.time_ms
            && p.time_ms < h.expires_at
            && h.expires_at == b.fee_expires
            && h.max_fee == b.max_fee
            && h.max_work == b.max_work
            && h.max_work == cx.meter.max_work()
            && u32::try_from(wire).is_ok_and(|len| len <= b.max_bytes)
            && check.role() == 3
            && check.candidate() == p.tx_id
            && check.parent_root() == p.parent_root
            && check.digest() == b.source
            && check.action().is_none()
            && b.source == b.expect_source(&p.network, h),
    )?;
    voted::check_draft(&tx.body, h, &cx.params.rules).map_err(Fail::Rule)?;
    valid(voted::parse_draft(&tx.body).map_err(Fail::Rule)? == *b)?;
    let item = u16::try_from(p.transaction).map_err(|_| Fail::field(codes::LIMIT, 0))?;
    super::super::super::super::super::executor::voted::current(p.network, p.height, item, b)
}

fn funds_and_fees(
    s: &State,
    cx: &Cx<'_>,
    old: &Prior,
    b: &voted::Body,
    current: &Action,
    expires: u64,
    reserve: u128,
) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let r = &current.request;
    let offer = old.opening.offer;
    let id = &r.champion;
    let step = cx.fee.ok_or_else(invariant)?;
    let pos = step.champion_position().ok_or_else(invariant)?;
    let (per_act, per_day) = old.spending.limits(pos.parent_state, s, &offer)?;
    check_fee(cx)?;
    valid(crate::fees::personal_reserve(step, cx.header)? == reserve)?;
    let fee = step.terms().ok_or_else(invariant)?;
    let env = crate::Env { block: *cx.block, params: cx.params, tdh: cx.tdh, entry_ordinal: cx.entry_ordinal };
    let (spent, paid) = Before::load(s, id, now, &offer.asset)?.totals();
    decisions::payment::direct(s, cx, &env, current, spent, paid, reserve)?;
    let payer = typed::get::<crate::typed::Champion, _>(s, &keys::champion(id))?;
    let out = chain_tx::champions::out_today(payer.out_day, payer.out_today, now);
    let limits = Limits {
        per_act,
        per_day,
        total_out: payer.daily_out_cap,
        max_fee: b.max_fee,
        bytes: b.max_bytes,
        work: b.max_work,
    };
    let amount = offer.payment.amount;
    let left = remaining(old.opening.limits, limits, amount, spent, paid, out)?;
    let from = typed::get::<Principal, _>(s, &keys::principal(id))?;
    let to = typed::get::<Principal, _>(s, &keys::principal(&offer.payment.recipient))?;
    let balance =
        |actor: &Principal| money::balance(s, HolderKind::Address, &address_word(&actor.anchor), &offer.asset);
    let fee_funds = money::balance(s, HolderKind::Principal, id, &offer.asset)?;
    valid(
        fee_funds == fee.payer_balance()
            && balance(&to)?.checked_add(amount).is_some()
            && (cx.params.held_transfers || (cx.params.native_membership() && !cx.params.pending_credits)),
    )?;
    let fresh = Current {
        offer,
        source: b.source,
        session: b.session,
        issued: b.issued_at,
        wake: r.wake,
        expires: r.expires,
        grant_expires: expires,
        payer: *id,
        limits,
        spent,
        fees: paid,
        remaining: left,
        address_funds: balance(&from)?,
        fee_funds,
        wire_bytes: u32::try_from(pos.wire_size()).map_err(|_| invariant())?,
        byte_price: fee.b1(),
        ru_price: fee.b2(),
        tip: cx.header.tip_per_ru,
        service_charge: 0,
    };
    valid(super::super::super::super::exposure(old.opening.limits, &fresh)? == reserve)
}

pub(in super::super::super::super::super) fn draft_pay(
    s: &State,
    cx: &Cx<'_>,
    draft: &MemberDraft,
    b: &voted::Body,
    check: &MemberCheck,
    reserve: u128,
    (d, observed): (&Domain, &history::Draft<'_>),
) -> Result<(), Fail> {
    let action = projected(cx, draft, b, check)?;
    let h = cx.header;
    valid(h.nonce != u64::MAX && h.nonce == nonce::expected(s, &h.principal, &h.key_id, h.nonce_lane)?)?;
    observed.same_draft(s, cx)?;
    let (_, Finding::Current(first)) = observed.report(cx, d)? else {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
    };
    let seal = observed.seal();
    // Match both the original issuer and the final charter recheck.
    cx.meter.add(cx.params.rules.prices().read().checked_mul(26 + 14).ok_or_else(invariant)?)?;
    let old = prior(s, d, &b.winner)?;
    bind_vote(d, &old, seal, b)?;
    let offer = &old.opening.offer;
    let now = cx.block.time_ms;
    let r = &action.request;
    bind_request(offer, &action, b, r.at, now)?;
    available(s, d, seal.expected, b.source, b.winner)?;
    let committee = check.committee();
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
            && cx.header.auth_ref == *grant_id
            && cx.params.currency_asset == offer.asset
            && cx.params.network_id == offer.network,
    )?;
    let live = typed::get::<crate::typed::Capability, _>(s, &keys::capability(grant_id))?;
    let expires = grant_window(&live, grant, b.issued_at, now)?;
    let session = history::current(s, cx, d, committee)?;
    bind_session(&d.binding, &old, first, session, b)?;
    window(&d.binding, &old.opening, first.row, session.0, b.issued_at, now, (r.expires, expires))?;
    life::admission(s, cx.header, &cx.params.rules, now)?;
    decisions::personal::session(cx)?;
    decisions::execution::live(s, cx, &r.champion)?;
    decisions::committee::term_at(s, r, committee)?;
    decisions::current_key(s, cx, committee)?;
    disposable(s, &action)?;
    let pairs = decisions::verdicts::check(s, cx, &action, decisions::verdicts::Evidence::Verdicts(&b.proofs))?;
    let [pair] = pairs.as_slice() else { return Err(invariant()) };
    let env = crate::Env { block: *cx.block, params: cx.params, tdh: cx.tdh, entry_ordinal: cx.entry_ordinal };
    life::service::recheck(s, &env, &r.champion, &decisions::payment::body(r, &offer.payment), pair)?;
    funds_and_fees(s, cx, &old, b, &action, expires, reserve)
}
