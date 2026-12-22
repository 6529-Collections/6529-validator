//! Read only the body attached to the accepted standalone operation.
//! Parsing identifies the request. It never approves a draw, a new term,
//! a service verdict, an action, a budget or a vote.
use super::super::p61;
use super::*;
use crate::fees::AcceptedPosition;
use chain_tx::schema::{Fields, Ty};

const VERSION: u16 = 2;
const MAX_ACTION: usize = 194 + 3 + 64 * 49;
// Historical draws may include 128 distinct holders. The current
// identity roster is independently bounded to 64 in roster::select.
const MAX_BITMAP: usize = 128 / 8;
const MAX_KEY: usize = 975 + 2 * (MAX_BITMAP + 96);

/// Proposed schemas, detached from version and operation registries.
/// The nested verdict is the full version-one ACT payment schema.
pub(crate) fn fields(op: u16) -> Option<Fields> {
    match op {
        wire::RESHARE => {
            let mut f = wire::fields(op)?;
            f.extend([("source", Ty::BytesN(32)), ("approval", Ty::Bytes(MAX_KEY as u32))]);
            Some(f)
        }
        lifecycle::ACT => Some(vec![
            ("source", Ty::BytesN(32)),
            ("serviceVerdicts", Ty::List(Box::new(Ty::Struct("ChampionActVerdict")), 8)),
            ("bitmap", Ty::Bytes(MAX_BITMAP as u32)),
            ("aggregate", Ty::Bytes(96)),
            ("decision", Ty::Bytes(MAX_ACTION as u32)),
        ]),
        _ => None,
    }
}

pub(crate) fn verdict_fields() -> Option<Fields> {
    lifecycle::fields(lifecycle::ACT)
}

fn malformed() -> Fail {
    Fail::field(codes::MALFORMED, 0)
}

fn unavailable() -> Fail {
    Fail::field(codes::NOT_RELEASED, 0)
}

fn routing(op: u16, version: u16, ordinal: u32, expected: u16) -> Result<(), Fail> {
    require(op == expected && version == VERSION && ordinal == 0, codes::UNKNOWN_VERSION)
}

fn source_id(body: &Value, op: u16) -> Result<B32, Fail> {
    let values = body.as_struct().ok_or_else(malformed)?;
    let id = match (op, values) {
        (wire::RESHARE, [_, _, _, _, _, _, id, _]) => id,
        (lifecycle::ACT, [id, _, _, _, _]) => id,
        _ => return Err(malformed()),
    };
    id.as_b32().filter(|id| *id != ZERO32).ok_or_else(malformed)
}

pub(super) fn position<'a, 'r>(cx: &'a Cx<'r>, expected: u16) -> Result<(&'a AcceptedPosition<'r>, B32), Fail> {
    joint(cx)?;
    let p = cx.fee.and_then(|fee| fee.champion_position()).ok_or_else(unavailable)?;
    routing(p.op, p.op_version(), p.ordinal, expected)?;
    require(
        p.matches(cx) && p.parent_root != ZERO32 && p.network != ZERO32 && p.tx_id != ZERO32 && p.height > 0,
        codes::NOT_RELEASED,
    )?;
    let signed = p.wire_size();
    let body = p.admitted_body();
    let size = body_size(body, expected)?;
    check_size(size, signed, cx.params.rules.max_tx_bytes)?;
    Ok((p, source_id(body, expected)?))
}

fn check_size(body: usize, signed: usize, cap: usize) -> Result<(), Fail> {
    require(signed > body && signed <= cap, codes::LIMIT)
}

/// Compare every carried field, including the six old fields. The prefix
/// reader bounds the proof size. Only the verifier knows the independently
/// established holder counts and can finish decoding the exact proof.
fn appointment<'a>(body: &'a Value, source: &B32) -> Result<(p61::Statement, &'a [u8]), Fail> {
    let Some([id, term, revision, day, key, commitments, _, proof]) = body.as_struct() else {
        return Err(malformed());
    };
    require(source_id(body, wire::RESHARE)? == *source, codes::FIELD_RULE)?;
    let raw = proof.as_bytes().filter(|raw| raw.len() <= MAX_KEY).ok_or_else(malformed)?;
    let s = p61::prefix(raw).map_err(|code| Fail::field(code, 8))?;
    require(
        id.as_b32() == Some(s.champion)
            && term.as_uint() == Some(s.term.into())
            && revision.as_uint() == Some(s.revision.into())
            && day.as_uint() == Some(s.day.into())
            && key.as_b32() == Some(s.key_id)
            && commitments.as_b32() == Some(s.round1s)
            && s.source() == Ok(*source),
        codes::FIELD_RULE,
    )?;
    Ok((s, raw))
}

/// History callers independently check operation version, index, parent,
/// accepted result and finality before consuming a prior appointment.
pub(crate) fn appointment_wire(body: &Value, source: &B32) -> Result<Vec<u8>, Fail> {
    Ok(appointment(body, source)?.1.to_vec())
}

pub(crate) fn key_wire(p: &AcceptedPosition<'_>, source: &B32) -> Result<Vec<u8>, Fail> {
    routing(p.op, p.op_version(), p.ordinal, wire::RESHARE)?;
    appointment_wire(p.admitted_body(), source)
}

pub(super) fn terms(p: &AcceptedPosition<'_>, source: &B32) -> Result<p61::Statement, Fail> {
    routing(p.op, p.op_version(), p.ordinal, wire::RESHARE)?;
    let s = appointment(p.admitted_body(), source)?.0;
    require(s.network == p.network, codes::FIELD_RULE)?;
    Ok(s)
}

struct Input<'a> {
    verdicts: &'a [Value],
    bits: &'a [u8],
    aggregate: &'a [u8; 96],
    decision: &'a [u8],
}

fn input<'a>(body: &'a Value, source: &B32) -> Result<Input<'a>, Fail> {
    let Some([_, rows, bitmap, aggregate, decision]) = body.as_struct() else {
        return Err(malformed());
    };
    require(source_id(body, lifecycle::ACT)? == *source, codes::FIELD_RULE)?;
    let verdicts = rows.as_list().filter(|v| (1..=8).contains(&v.len())).ok_or_else(malformed)?;
    let bits = bitmap.as_bytes().filter(|v| (1..=MAX_BITMAP).contains(&v.len())).ok_or_else(malformed)?;
    let aggregate: &[u8; 96] = aggregate.as_bytes().and_then(|v| v.try_into().ok()).ok_or_else(malformed)?;
    let decision = decision.as_bytes().filter(|v| (170..=MAX_ACTION).contains(&v.len())).ok_or_else(malformed)?;
    require(bits.iter().any(|&b| b != 0) && *aggregate != [0; 96], codes::FIELD_RULE)?;
    Ok(Input { verdicts, bits, aggregate, decision })
}

// All variable vectors carry a four-byte CE length. The outer signed
// transaction is subject to the original, independently checked cap.
// The component maxima are never a licence to exceed it in combination.
fn body_size(body: &Value, op: u16) -> Result<usize, Fail> {
    let id = source_id(body, op)?;
    match op {
        wire::RESHARE => {
            let (_, raw) = appointment(body, &id)?;
            Ok(144 + raw.len())
        }
        lifecycle::ACT => {
            let a = input(body, &id)?;
            Ok(144 + a.bits.len() + 344 * a.verdicts.len() + a.decision.len())
        }
        _ => Err(malformed()),
    }
}

fn signed<'a>(p: &'a AcceptedPosition<'_>, source: &B32) -> Result<Input<'a>, Fail> {
    routing(p.op, p.op_version(), p.ordinal, lifecycle::ACT)?;
    input(p.admitted_body(), source)
}

pub(crate) fn decision_bytes<'p>(p: &'p AcceptedPosition<'_>, source: &B32) -> Result<&'p [u8], Fail> {
    Ok(signed(p, source)?.decision)
}

pub(crate) fn act_proof(p: &AcceptedPosition<'_>, source: &B32) -> Result<p61::Proof, Fail> {
    let raw = signed(p, source)?;
    Ok(p61::Proof { bits: raw.bits.to_vec(), aggregate: *raw.aggregate })
}

// Historical paired rows retain their nonempty proof. The current trusted
// profile omits the optional service in all three fields together.
fn service_fields(runner: &[u8; 64], auditor: &B32, zero_index: bool, signature: &[u8; 64]) -> bool {
    *runner != [0; 64] && if *auditor == ZERO32 { zero_index && *signature == [0; 64] } else { *signature != [0; 64] }
}

#[test]
fn trusted_act_omits_only_the_whole_optional_service() {
    let runner = [1; 64];
    let empty = [0; 64];
    assert!(service_fields(&runner, &ZERO32, true, &empty));
    assert!(!service_fields(&empty, &ZERO32, true, &empty));
    assert!(!service_fields(&runner, &ZERO32, false, &empty));
    assert!(!service_fields(&runner, &ZERO32, true, &runner));
    assert!(!service_fields(&runner, &[1; 32], true, &empty));
    assert!(service_fields(&runner, &[1; 32], true, &runner));
}

pub(super) fn parse_verdicts(rows: &[Value]) -> Result<(B32, u32, Vec<lifecycle::Proof>), Fail> {
    require((1..=8).contains(&rows.len()), codes::FIELD_RULE)?;
    let mut proofs: Vec<lifecycle::Proof> = Vec::with_capacity(rows.len());
    let mut identity = None;
    for row in rows {
        let parsed = lifecycle::parse(lifecycle::ACT, row).map_err(Fail::Rule)?;
        let lifecycle::Change::Act(proof) = parsed.change else { return Err(malformed()) };
        let a = &proof.act;
        let pair = (parsed.id, parsed.version);
        require(
            parsed.version > 0
                && identity.is_none_or(|prior| prior == pair)
                && service_fields(&proof.runner_sig, &a.auditor, proof.auditor_key == 0, &proof.auditor_sig),
            codes::FIELD_RULE,
        )?;
        if let Some(first) = proofs.first() {
            let b = &first.act;
            require(
                a.wake == b.wake
                    && a.index == b.index
                    && a.leaf == b.leaf
                    && a.runner == b.runner
                    && a.auditor == b.auditor
                    && a.expires == b.expires
                    && proofs.iter().all(|p| p.act != *a),
                codes::FIELD_RULE,
            )?;
        }
        identity = Some(pair);
        proofs.push(*proof);
    }
    let (id, version) = identity.ok_or_else(malformed)?;
    Ok((id, version, proofs))
}

pub(crate) fn act_rows(p: &AcceptedPosition<'_>, source: &B32) -> Result<(B32, u32, Vec<lifecycle::Proof>), Fail> {
    parse_verdicts(signed(p, source)?.verdicts)
}

pub(crate) fn act_verdicts(p: &AcceptedPosition<'_>, source: &B32) -> Result<Vec<lifecycle::Proof>, Fail> {
    Ok(act_rows(p, source)?.2)
}

pub(super) fn matched(p: &AcceptedPosition<'_>, source: &B32, a: &Action) -> Result<Vec<lifecycle::Proof>, Fail> {
    let (id, version, proofs) = act_rows(p, source)?;
    let r = &a.request;
    require(
        id == r.champion
            && version == r.version
            && proofs.len() == a.payments.len()
            && proofs.iter().zip(&a.payments).all(|(item, pay)| item.act == payment::body(r, pay)),
        codes::FIELD_RULE,
    )?;
    Ok(proofs)
}

#[cfg(test)]
mod tests;
