//! Draft declaration order and creator signatures.
//! The temporary index bounds the work of reading sparse accounts. It
//! belongs to the draft and expires when its creators open the work.
use super::{authority, classes, court, fund, roles, Cx};
use crate::{
    error::{ExecError, Fail},
    typed::{self, Work},
};
use chain_state::{
    keys::{self, KeyBuilder},
    records::{self, AccessError},
    state::{StateView, StateWrite},
};
use chain_tx::{
    codes,
    hash::{keccak256, Abi, B32, ZERO32},
    ids,
    schema::Value,
};

use authority::index;

fn count(ix: &[u8; 33]) -> u8 {
    // Index zero is reserved. The remaining 255 bits name accounts.
    ix[1..].iter().map(|b| b.count_ones() as u8).sum()
}

pub(super) fn note(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    let phase = match code {
        0x1407 => 1,
        0x1804 => 2,
        0x1432 => 3,
        0x1880 | 0x1884 => 4,
        0x1411 => 5,
        0x188b => 6,
        0x1840 => 7,
        _ => return Ok(()),
    };
    let fields = body.as_struct().ok_or(ExecError::Invariant("missing declaration fields"))?;
    let w = if phase == 1 {
        let id = ids::object_id(cx.tx_id, 0, ids::kind::WORK);
        if !records::exists(s, &authority::terms_key(&id))? {
            return Ok(());
        }
        id
    } else {
        fields.first().and_then(Value::as_b32).ok_or(ExecError::Invariant("missing declaration work"))?
    };
    let account = if matches!(phase, 4 | 6) {
        let i = fields
            .get(1)
            .and_then(Value::as_uint)
            .and_then(|i| u8::try_from(i).ok())
            .filter(|i| *i != 0)
            .ok_or_else(|| Fail::field(codes::FIELD_RULE, 2))?;
        Some(i)
    } else {
        None
    };
    advance(s, &w, phase, account)
}

fn advance(s: &mut dyn StateWrite, w: &B32, phase: u8, account: Option<u8>) -> Result<(), Fail> {
    let k = keys::work(w);
    let mut work: Work = typed::get(s, &k)?;
    if work.status != Work::DRAFT {
        return Ok(());
    }
    let mut ix = index(s, w)?;
    // A legacy class can precede the first extension. It is still a class.
    if phase < ix[0] || (phase < 5 && work.class_count != 0) {
        return Err(Fail::field(codes::STALE_VERSION, 1));
    }
    ix[0] = phase;
    if let Some(i) = account {
        ix[1 + usize::from(i / 8)] |= 1 << (i % 8);
    }
    authority::set_index(s, w, ix)?;
    if work.accepted != 0 {
        work.accepted = 0;
        typed::put(s, &k, &work)?;
    }
    Ok(())
}

pub(crate) fn legacy(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &B32) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) || !extended(s, w)? {
        return Ok(());
    }
    let work: Work = typed::get(s, &keys::work(w))?;
    classes::legacy(s, cx, w, work.class_count)?;
    fund::class_created(s, cx, w, work.class_count)?;
    advance(s, w, 5, None)
}

pub(crate) fn extended(s: &dyn StateView, w: &B32) -> Result<bool, Fail> {
    Ok(records::exists(s, &authority::terms_key(w))?)
}

fn digest(s: &dyn StateView, k: &[u8]) -> Result<B32, Fail> {
    Ok(s.get(k).map_err(AccessError::State)?.map_or(ZERO32, |v| keccak256(&v)))
}

/// Recompute from canonical leaves in a fixed order. Acceptance bits, event
/// roots, the signing principal and the order of signatures never enter it.
pub fn draft_commitment(s: &dyn StateView, w: &B32) -> Result<B32, Fail> {
    if !records::exists(s, &keys::work(w))? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let work: Work = typed::get(s, &keys::work(w))?;
    if work.status != Work::DRAFT {
        return Err(Fail::field(codes::WORK_NOT_OPEN, 1));
    }
    let ix = index(s, w)?;
    let mut hash = Abi::tagged("6529.TrialWorkDeclarations.v1")
        .bytes32(w)
        .bytes32(&authority::terms_hash(s, w)?)
        .bytes32(&classes::commitment(s, w, work.class_count)?);
    for k in [
        roles::records::work_fields(w),
        roles::records::machine_terms(w),
        keys::nft_machine(w),
        court::records::key(court::records::REACH, w).build(),
        KeyBuilder::new(0x1b4b).b32(w).build(),
        keys::compose(w),
        keys::citations(w),
    ] {
        hash = hash.bytes32(&digest(s, &k)?);
    }
    hash = hash.uint(count(&ix).into());
    for i in 1..=u8::MAX {
        if ix[1 + usize::from(i / 8)] & (1 << (i % 8)) == 0 {
            continue;
        }
        hash = hash.uint(i.into());
        for id in [0x1b40, 0x1b41, 0x1b43] {
            hash = hash.bytes32(&digest(s, &KeyBuilder::new(id).b32(w).u8(i).build())?);
        }
    }
    Ok(hash.hash())
}

pub(super) fn accept(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Value) -> Result<(), Fail> {
    let (o, expected) = chain_tx::beyond::acceptance(body).ok_or_else(|| Fail::field(codes::MALFORMED, 1))?;
    let w = &o.work_id;
    if !records::exists(s, &keys::work(w))? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let work: Work = typed::get(s, &keys::work(w))?;
    cx.meter.add(chain_tx::beyond::draft_extra(work.class_count, count(&index(s, w)?)))?;
    if expected != draft_commitment(s, w)? {
        return Err(Fail::field(codes::STALE_VERSION, 6));
    }
    super::super::nft::accept_checked(s, cx, &o)
}

pub(crate) fn open(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &B32) -> Result<(), Fail> {
    if !extended(s, w)? {
        return Ok(());
    }
    authority::check_accept(s, cx, w)?;
    let now = cx.block.time_ms;
    roles::accept(s, w, now)?;
    fund::accept(s, w, now)?;
    court::accept(s, w, now)?;
    authority::finish_draft(s, w)
}

pub(crate) fn discard(s: &mut dyn StateWrite, w: &B32, n: u8) -> Result<(), Fail> {
    if !extended(s, w)? {
        return Ok(());
    }
    fund::draft_refused(s, w)?;
    roles::draft_refused(s, w)?;
    court::draft_refused(s, w)?;
    classes::discard(s, w, n)?;
    authority::discard(s, w)
}
