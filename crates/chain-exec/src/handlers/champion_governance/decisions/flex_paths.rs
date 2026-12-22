//! A term appointment and each action have independent 1136 authority.
//! Both are projections for verification. Neither installs a term,
//! spends a balance or authorizes the enclosing transaction.
use super::super::p61_flex as profile;
use super::*;
use crate::{fees::AcceptedPosition, handlers::champion_lifecycle as life, Signer};
use chain_tx::hash::address_word;

fn point(p: &AcceptedPosition<'_>) -> Point {
    Point { height: p.height, transaction: p.transaction, ordinal: p.ordinal }
}

pub(crate) fn preflight_key(s: &dyn StateWrite, cx: &Cx<'_>) -> Result<Committee, Fail> {
    let (p, source) = flex_position(cx)?;
    let statement = flex_wire::statement(p, &source)?;
    let columns =
        p.admitted_body().as_struct().and_then(|row| row.get(..6)).ok_or_else(|| Fail::field(codes::MALFORMED, 0))?;
    wire::check(wire::RESHARE, &Value::Struct(columns.to_vec()), cx.header, &cx.params.rules).map_err(Fail::Rule)?;
    let signer = match cx.signer {
        Signer::Wallet { address } | Signer::Member { address } => address,
        _ => return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0)),
    };
    require(address_word(signer) == cx.header.key_id, codes::KEY_TYPE_NOT_ALLOWED)?;
    let t = &statement;
    require(
        p.height > t.anchor_height
            && t.rule == cx.params.rules.version
            && t.valid_from_ms <= p.time_ms
            && p.time_ms < t.expires_ms
            && t.expires_ms <= t.terms.expires_at,
        codes::FIELD_RULE,
    )?;
    let d = Committee {
        network: p.network,
        champion: t.champion,
        term: t.term,
        revision: t.revision,
        day: t.draw_day,
        draw_seats: t.seats,
        floor: t.floor,
        threshold: t.threshold,
        roster_root: t.draw_root,
        group_key: t.group_key,
        key_id: t.key_id,
        grant_id: t.grant_id,
        authority: t.authority,
        transcript: t.transcript,
        commitments: t.round1s,
        source,
        at: point(p),
        bill: budget::Charge {
            champion: t.champion,
            subject: source,
            budget: ZERO32,
            quote: ZERO32,
            amount: t.terms.max_fee,
            term: t.term,
            revision: t.revision,
            op: wire::RESHARE,
        },
    };
    execution::live(s, cx, &d.champion)?;
    committee::new_term(s, &d)?;
    immutable_key(p, &d)?;
    current_key(s, cx, &d)?;
    Ok(d)
}

pub(crate) fn preflight_act(s: &dyn StateWrite, cx: &Cx<'_>) -> Result<(Action, Committee, Option<Ballot>), Fail> {
    let (p, source) = flex_position(cx)?;
    require(p.op == lifecycle::ACT, codes::UNKNOWN_OP)?;
    let limits = flex_terms(p, &source)?;
    life::admission(s, cx.header, &cx.params.rules, p.time_ms)?;
    let Signer::SessionKey { key_id, grant_id, grant } = cx.signer else {
        return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0));
    };
    require(
        *key_id == cx.header.key_id
            && *grant_id == cx.header.auth_ref
            && grant.grantor == cx.header.principal
            && grant.grantee == *key_id
            && grant.ops == [lifecycle::ACT]
            && grant.live_at(p.time_ms),
        codes::OP_NOT_GRANTED,
    )?;
    execution::live(s, cx, &cx.header.principal)?;
    let (a, proposal) = actions::resolve_flex(s, cx, &source, &limits)?;
    let r = &a.request;
    // Only direct execution with independently proven prior permission.
    // Absence of a ballot or an unused hold field confers no authority.
    require(
        proposal.is_none()
            && r.champion == cx.header.principal
            && r.network == p.network
            && r.source == source
            && r.at == point(p)
            && r.authority_at.height < p.height
            && a.asset == limits.asset
            && r.expires <= limits.expires_at
            && r.expires > p.time_ms
            && r.version != 0
            && r.digest != ZERO32
            && r.champion != ZERO32,
        codes::FIELD_RULE,
    )?;
    payment::choices(&a, None)?;
    let bill = budget::Charge {
        op: lifecycle::ACT,
        term: r.term,
        revision: r.revision,
        champion: r.champion,
        budget: ZERO32,
        quote: ZERO32,
        subject: r.digest,
        amount: limits.max_fee,
    };
    let hold = budget::Charge { op: APPLY, amount: 0, ..bill };
    require(a.charge == bill && a.hold == hold, codes::FIELD_RULE)?;
    let raw = actions::flex_preimage(&a)?;
    require(raw.as_slice() == flex_decision_bytes(p, &source)?, codes::MALFORMED)?;
    require(profile::action_source(cx.params.rules.version, &a, None, &limits) == Ok(source), codes::FIELD_RULE)?;
    let old = immutable_flex(p, &r.champion, r.term, r.revision)?.ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))?;
    require(old.key_id == *key_id && old.grant_id == *grant_id, codes::GRANT_INACTIVE)?;
    committee::term_at(s, r, &old)?;
    immutable_key(p, &old)?;
    current_key(s, cx, &old)?;
    Ok((a, old, None))
}
