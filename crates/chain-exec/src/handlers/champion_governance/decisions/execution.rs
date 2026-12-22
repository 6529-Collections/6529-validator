//! Private V2 entry points. Only the executor can supply a position.
//! Each path rereads the actual admitted body. No bridge from a naked
//! session grant, supplied committee or inferred voting permission.
#[cfg(test)]
use super::super::p61;
use super::*;
#[cfg(test)]
use crate::{fees::AcceptedPosition, Signer};
use crate::{
    handlers::champion_lifecycle as life,
    typed::{self, Champion},
};
use chain_state::keys;
#[cfg(test)]
use chain_tx::hash::address_word;

#[cfg(test)]
fn point(p: &AcceptedPosition<'_>) -> Point {
    Point { height: p.height, transaction: p.transaction, ordinal: p.ordinal }
}

/// A typed projection of the authenticated body, still awaiting independent
/// verification of the draw, appointment, fee approval and live authorities.
#[cfg(test)]
pub(super) fn request(s: &p61::Statement, source: &B32, at: Point, rule: u32, now: u64) -> Result<Committee, Fail> {
    require(
        at.height > s.anchor_height
            && at.ordinal == 0
            && s.rule == rule
            && s.valid_from_ms <= now
            && now < s.expires_ms
            && *source != ZERO32
            && s.source() == Ok(*source),
        codes::FIELD_RULE,
    )?;
    let bill = budget::Charge {
        champion: s.champion,
        budget: s.budget,
        quote: s.quote,
        op: wire::RESHARE,
        term: s.term,
        revision: s.revision,
        subject: *source,
        amount: s.amount,
    };
    Ok(Committee {
        network: s.network,
        champion: s.champion,
        term: s.term,
        revision: s.revision,
        day: s.day,
        draw_seats: s.seats,
        floor: s.floor,
        threshold: s.threshold,
        roster_root: s.root,
        group_key: s.group_key,
        key_id: s.key_id,
        grant_id: s.grant_id,
        authority: s.authority,
        transcript: s.transcript,
        commitments: s.round1s,
        source: *source,
        at,
        bill,
    })
}

pub(super) fn live(s: &dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<(), Fail> {
    let rec = typed::get::<Champion, _>(s, &keys::champion(id))?;
    let current = life::current(s, id)?;
    let now = cx.block.time_ms;
    require(!current.dissolved && current.version > 0 && rec.paused == 0, 0x3109)?;
    require(!rec.frozen_at(now) && !frozen(s, id, now)?, 0x3108)?;
    if current.charter != rec.charter_hash {
        return Err(invariant());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn accept_key(s: &mut dyn StateWrite, cx: &Cx<'_>) -> Result<Point, Fail> {
    let (p, source) = ingress::position(cx, wire::RESHARE)?;
    let terms = ingress::terms(p, &source)?;
    let columns =
        p.admitted_body().as_struct().and_then(|row| row.get(..6)).ok_or_else(|| Fail::field(codes::MALFORMED, 0))?;
    wire::check(wire::RESHARE, &Value::Struct(columns.to_vec()), cx.header, &cx.params.rules).map_err(Fail::Rule)?;
    let signer = match cx.signer {
        Signer::Wallet { address } | Signer::Member { address } => address,
        _ => return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0)),
    };
    require(address_word(signer) == cx.header.key_id, codes::KEY_TYPE_NOT_ALLOWED)?;
    let d = request(&terms, &source, point(p), cx.params.rules.version, p.time_ms)?;
    live(s, cx, &d.champion)?;
    // A duplicate may not borrow the internal readback path to approve
    // another inclusion or charge the same quote a second time.
    require(previous(s, &d.champion, d.revision)?.is_none(), codes::ALREADY_EXISTS)?;
    install(s, cx, &d)
}

#[cfg(test)]
pub(super) fn action_at(
    a: &Action,
    proposal: Option<&Proposal>,
    source: &B32,
    at: Point,
    rule: u32,
) -> Result<(), Fail> {
    let r = &a.request;
    require(
        *source != ZERO32 && r.source == *source && r.at == at && at.ordinal == 0 && r.authority_at.height < at.height,
        codes::NOT_RELEASED,
    )?;
    let ballot = proposal.map(|p| &p.ballot);
    if let Some(p) = proposal {
        require(p.version == r.version && p.source == *source && p.op == lifecycle::ACT, codes::FIELD_RULE)?;
        ballot::check(r, p)?;
    } else {
        // The independent producer must have proved explicit direct
        // authority. Omission is never evidence of such a permission.
        let h = &a.hold;
        require(
            h.op == APPLY
                && h.champion == r.champion
                && h.subject == r.digest
                && h.term == r.term
                && h.revision == r.revision
                && h.budget == ZERO32
                && h.quote == ZERO32
                && h.amount == 0,
            codes::FIELD_RULE,
        )?;
    }
    require(p61::action_source(rule, a, ballot) == Ok(*source), codes::FIELD_RULE)?;
    payment::choices(a, ballot)
}

#[cfg(test)]
pub(crate) fn accept_action(s: &mut dyn StateWrite, cx: &Cx<'_>) -> Result<(), Fail> {
    let (p, source) = ingress::position(cx, lifecycle::ACT)?;
    // Preserve release, effective grant and key checks from the current
    // signer path. A successful grant check alone authorizes no action.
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
    live(s, cx, &cx.header.principal)?;
    let (a, proposal) = actions::resolve(s, cx, &source)?;
    let r = &a.request;
    require(
        r.champion == cx.header.principal
            && r.network == p.network
            && a.asset == cx.params.rules.currency_asset
            && r.expires <= cx.header.expires_at
            && r.expires > p.time_ms,
        codes::FIELD_RULE,
    )?;
    action_at(&a, proposal.as_ref(), &source, point(p), cx.params.rules.version)?;
    let ballot = proposal.as_ref().map(|p| &p.ballot);
    let compact = actions::preimage(&a, ballot)?;
    require(compact.as_slice() == decision_bytes(p, &source)?, codes::MALFORMED)?;
    let proofs = ingress::matched(p, &source, &a)?;
    budget::check_charge(s, cx, &a.charge)?;
    if ballot.is_some() {
        require(budget::hold_cap(s, cx, &a.hold)? == a.hold.amount, codes::FIELD_RULE)?;
    }
    // Existing submission verifies independent endorsement, the live
    // electorate and service evidence before the one atomic transition.
    submit(s, cx, &a, proposal.as_ref(), &proofs)
}
