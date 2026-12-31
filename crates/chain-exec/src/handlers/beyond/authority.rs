//! Authority for acts on a work, its classes and its units.
//!
//! A non-personal approval names one fully specified act. The grant, the
//! ballot (where used) and its provenance event are saved together with the
//! operation. The transaction's overlay drops all three if a later check fails.
use super::{court, machine, roles};
use crate::{
    error::Fail,
    handlers::{nft, Cx},
    heirs, money,
    typed::{self, Covenant, Principal, Unit, Work},
    waves::membership::Reader,
};
use chain_state::{
    keys, records as state_records,
    state::{Overlay, StateView, StateWrite},
};
use chain_tx::{
    beyond::authority::{act_hash, from_body, version, Auth},
    codes::{self, Reject},
    hash::{uint_word, word_address, B32, ZERO32},
    schema::Value,
    wave_ops::GroupRef,
};

mod approvals;
pub mod office;
mod records;
mod work;
pub use records::{declared, discard, party, put_terms, spent_key, terms, terms_hash, terms_key, Party, WorkTerms};
pub(super) use records::{finish_draft, index, set_index};
pub use work::{check_accept, work_create};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Who {
    Holder(u8),
    Party(u8),
    Court,
}

struct Office {
    index: u8,
    holder: u8,
    power: u8,
    party: Party,
}

fn current_work(s: &dyn StateView, w: &B32) -> Result<Work, Fail> {
    let key = keys::work(w);
    if !state_records::exists(s, &key)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    Ok(typed::get(s, &key)?)
}

fn court_party(s: &dyn StateView, w: &B32, now: u64) -> Result<(u8, Party), Fail> {
    let i = court::court_of(s, w)?;
    if i == 0 {
        return Err(Fail::field(0x3840, 1));
    }
    let party = party(s, w, i, now)?;
    if !matches!(party.kind, 1 | 2 | 3 | 5 | 8) {
        return Err(Fail::field(0x3840, 1));
    }
    Ok((i, party))
}

fn resolve(s: &dyn StateView, cx: &Cx<'_>, w: &B32, who: Who, meter: bool) -> Result<Office, Fail> {
    let now = cx.block.time_ms;
    let missing = || Fail::field(codes::POWER_NOT_HELD, 1);
    let mut holder = 0;
    let mut power = 0;
    let mut covenant = None;
    let (mut index, mut subject) = match who {
        Who::Party(i) => (i, party(s, w, i, now)?),
        Who::Court => (0, Party { kind: 4, ..Party::default() }),
        Who::Holder(k) => {
            power = k;
            let work = current_work(s, w)?;
            let cov: Covenant = typed::get(s, &keys::covenant(w))?;
            let term = cov.powers.iter().find(|p| p.power == k).ok_or_else(missing)?;
            holder = term.holder;
            let resolved = match holder {
                1 | 2 => {
                    let reference = nft::holder_principal(term, &work);
                    if reference == ZERO32 {
                        return Err(missing());
                    }
                    (0, Party { kind: 1, reference, ..Party::default() })
                }
                // Value 4 is checked against every named unit by the caller's
                // target decoder. It is distinct from party kind 4 (court).
                4 => (0, Party::default()),
                7 => (0, Party { kind: 4, ..Party::default() }),
                3 | 5 | 6 | 8 | 9 => {
                    let index = term.reference[31];
                    if index == 0 || term.reference != uint_word(index.into()) {
                        return Err(Fail::field(0x3802, 1));
                    }
                    let subject = party(s, w, index, now)?;
                    if !matches!((holder, subject.kind), (3, 3) | (5, 2) | (6, 6) | (8, 5) | (9, 1)) {
                        return Err(Fail::field(0x3802, 1));
                    }
                    (index, subject)
                }
                _ => return Err(missing()),
            };
            covenant = Some((cov, work));
            resolved
        }
    };
    if subject.kind == 4 {
        if meter {
            cx.meter.add(1_000)?;
        }
        (index, subject) = court_party(s, w, now)?;
    }
    if matches!(subject.kind, 1 | 2 | 3 | 7 | 8 | 10) && subject.reference == ZERO32 {
        return Err(Fail::field(0x3802, 1));
    }
    if let Some((cov, work)) = covenant {
        let collection = nft::collection_of(s, &work)?;
        if nft::in_force(&cov, collection.as_ref(), power, now).is_none() {
            return Err(missing());
        }
        if work.state_root != ZERO32 {
            if meter {
                roles::read_states(s, cx, &work, w, 0)?;
            }
            if roles::work_flags(s, w, now)? & (1 << 5) != 0 {
                return Err(missing());
            }
        }
    }
    Ok(Office { index, holder, power, party: subject })
}

/// Check whether the power is still available. Operations such as running
/// a fixed recipe test the power without exercising the holder's authority.
pub fn in_force(s: &dyn StateView, cx: &Cx<'_>, w: &B32, k: u8) -> Result<(), Fail> {
    resolve(s, cx, w, Who::Holder(k), true).map(|_| ())
}

/// The person who can act for the wallet holding a particular live unit.
/// An unbound wallet has no principal that may act in its place.
fn unit_owner(s: &dyn StateView, w: &B32, class: u8, serial: u64, now: u64) -> Result<Option<B32>, Fail> {
    if serial == 0 {
        return Ok(None);
    }
    let unit: Unit = typed::get(s, &keys::unit(w, class, serial))?;
    if unit.status != Unit::HELD || !roles::unit_live(s, w, class, serial, now)? {
        return Ok(None);
    }
    let Some(address) = word_address(&unit.holder) else { return Ok(None) };
    Ok(Some(money::bound_to(s, &address)?.unwrap_or(ZERO32)))
}

pub fn party_principal(s: &dyn StateView, w: &B32, i: u8, now: u64) -> Result<B32, Fail> {
    let p = party(s, w, i, now)?;
    let id = match p.kind {
        1 => p.reference,
        6 => unit_owner(s, w, p.class_index, p.serial, now)?.unwrap_or(ZERO32),
        _ => ZERO32,
    };
    if id == ZERO32 {
        return Ok(ZERO32);
    }
    Ok(heirs::heir(s, &id)?.0)
}

/// A pinned group is evaluated with the same exclusions, wallets, TDH and
/// ratings as the group that a wave names. The row price includes its reads.
pub fn member(s: &dyn StateView, cx: &Cx<'_>, group: &B32, version: u32, p: &B32) -> Result<bool, Fail> {
    cx.meter.add(67_000)?;
    if *group == ZERO32 || version == 0 || !state_records::exists(s, &keys::group_def(group, version))? {
        return Ok(false);
    }
    Reader::for_principal(*p, cx.block.time_ms, 0, cx.tdh, cx.meter).is_member(
        s,
        &GroupRef { group_id: *group, version },
        false,
    )
}

pub fn own(body: &Value, field: u32) -> Result<(), Fail> {
    if from_body(body, field)?.kind != 0 {
        return Err(Fail::field(0x3803, field));
    }
    Ok(())
}

/// After authorization, store the acting identity for a personal power and
/// the reference in force for a collective power. A courier is never its owner.
pub fn actor(s: &dyn StateView, cx: &Cx<'_>, w: &B32, who: Who) -> Result<(B32, B32), Fail> {
    let office = resolve(s, cx, w, who, false)?;
    if matches!(office.party.kind, 2 | 3 | 5 | 8) {
        return Ok((office.party.reference, ZERO32));
    }
    let p = cx.header.principal;
    let principal: Principal = typed::get(s, &keys::principal(&p))?;
    Ok((p, if principal.kind == Principal::PERSON { cx.header.key_id } else { ZERO32 }))
}

fn personal(
    s: &dyn StateView,
    cx: &Cx<'_>,
    w: &B32,
    office: &Office,
    a: &Auth,
    code: u16,
    body: &Value,
) -> Result<(), Fail> {
    let p = &cx.header.principal;
    let subject = &office.party;
    let target = match subject.kind {
        0 if office.holder == 4 => {
            return match code {
                0x1431 => machine::holder_units(s, w, p, code, body),
                0x1849..=0x184b => court::holder_units(s, w, p, code, body),
                _ => Err(Fail::field(0x1004, 1)),
            }
        }
        1 => subject.reference,
        6 | 9 => {
            cx.meter.add(2_000)?;
            let serial = if subject.kind == 6 { subject.serial } else { a.time };
            roles::read_states(s, cx, &current_work(s, w)?, w, u64::from(serial != 0))?;
            unit_owner(s, w, subject.class_index, serial, cx.block.time_ms)?.ok_or_else(|| Fail::field(0x3807, 1))?
        }
        10 => {
            return if member(s, cx, &subject.reference, subject.group_version(), p)? {
                Ok(())
            } else {
                Err(Fail::field(0x1004, 1))
            }
        }
        _ => return Err(Fail::field(0x3803, 1)),
    };
    if !heirs::acts_for(s, cx.params, p, &target)? {
        return Err(Fail::field(if office.power == 0 { 0x1004 } else { codes::POWER_NOT_HELD }, 1));
    }
    Ok(())
}

struct Act<'a> {
    code: u16,
    body: &'a Value,
    field: u32,
    fired: Option<&'a [u64]>,
}

pub fn authorize(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    w: &B32,
    who: Who,
    code: u16,
    body: &Value,
    field: u32,
) -> Result<(), Fail> {
    if code == 0x1431 {
        return Err(Fail::field(0x3803, field));
    }
    check_act(s, cx, w, who, Act { code, body, field, fired: None })
}

/// The firer has checked each target. Sign and spend the entire request
/// once, but only extend the history of subjects that will change state.
pub(super) fn authorize_fire(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    w: &B32,
    who: Who,
    body: &Value,
    fired: impl Iterator<Item = u64>,
) -> Result<(), Fail> {
    let serials = fired.collect::<Vec<_>>();
    check_act(s, cx, w, who, Act { code: 0x1431, body, field: 9, fired: Some(&serials) })
}

/// A ballot use is provisional until the expiry, spent record and
/// subjects all check out. The outer transaction can still fail later.
fn check_act(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &B32, who: Who, act: Act<'_>) -> Result<(), Fail> {
    let Act { code, body, field, fired } = act;
    let a = from_body(body, field)?;
    let office = resolve(s, cx, w, who, true)?;
    let wrong = || Fail::field(0x3803, field);
    let required = match office.party.kind {
        0 if office.holder == 4 => 0,
        1 | 6 | 10 => 0,
        2 | 3 | 5 | 8 | 9 => office.party.kind,
        _ => return Err(wrong()),
    };
    if required != a.kind {
        return Err(wrong());
    }
    if matches!(a.kind, 0 | 9) {
        return personal(s, cx, w, &office, &a, code, body);
    }
    let now = cx.block.time_ms;
    let act = act_hash(w, code, version(code), office.power, body, field)?;
    let mut pending = Overlay::new(&*s);
    match a.kind {
        2 => approvals::quorum(s, cx, &office.party.reference, w, &act, &a, field)?,
        3 => {
            let p = &office.party;
            let mint = code == 0x1408 && office.power == 1;
            // The guard's reads are priced with resultYes, before either test.
            cx.meter.add(if mint { 4_000 } else { 2_000 })?;
            if !crate::decisions::main_stage::result_yes(s, &p.reference, a.time, &a.item, &act, p.a, p.min_score)? {
                return Err(Fail::field(0x3805, field));
            }
            if mint {
                let class = body
                    .as_struct()
                    .and_then(|f| f.get(1))
                    .and_then(Value::as_uint)
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| Reject::field(codes::FIELD_RULE, 2, 0))?;
                court::network_guard(s, w, class, &p.reference, now)?;
            }
        }
        5 => {
            cx.meter.add(2_000)?;
            roles::ballot_use(&mut pending, w, office.index, &a.item, &act, now)?;
        }
        _ => return Err(wrong()),
    }
    if now >= a.valid_until_ms {
        return Err(Fail::field(0x100e, field));
    }
    let key = spent_key(w, &act);
    if state_records::exists(s, &key)? {
        return Err(Fail::field(0x3804, field));
    }
    records::spend(&mut pending, &key, now, code, &cx.header.principal)?;
    let marker = office.index as u64 + 256 * office.holder as u64;
    let event =
        |root: &B32| nft::event_root(root, 83, now, cx.tx_id, &office.party.reference, &act, marker, a.kind.into());
    let subjects = unit_targets(w, code, body, fired)?;
    if subjects.is_empty() {
        let mut work = current_work(s, w)?;
        work.provenance_root = event(&work.provenance_root);
        typed::put(&mut pending, &keys::work(w), &work)?;
    }
    for (class, serial) in subjects {
        let k = keys::unit(w, class, serial);
        if !state_records::exists(s, &k)? {
            return Err(Fail::field(codes::NOT_FOUND, 1));
        }
        let mut unit: Unit = typed::get(s, &k)?;
        unit.history_root = event(&unit.history_root);
        typed::put(&mut pending, &k, &unit)?;
    }
    for (k, v) in pending.into_diff() {
        match v {
            Some(bytes) => s.set(&k, bytes),
            None => s.delete(&k),
        }
        .map_err(state_records::AccessError::State)?;
    }
    Ok(())
}

fn unit_targets(w: &B32, code: u16, body: &Value, fired: Option<&[u64]>) -> Result<Vec<(u8, u64)>, Fail> {
    if let Some(kept) = fired {
        let fire = chain_tx::beyond::machine::fire(body)?;
        if fire.work != *w
            || kept.is_empty() != (fire.class == 0)
            || kept.windows(2).any(|p| p[0] >= p[1])
            || kept.iter().any(|q| *q == 0 || fire.serials.binary_search(q).is_err())
        {
            return Err(Fail::field(0x3803, 8));
        }
        return Ok(kept.iter().map(|q| (fire.class, *q)).collect());
    }
    let offset = match code {
        0x1805 => 2,
        0x1806 => 1,
        _ => return Ok(vec![]),
    };
    let bad = || Reject::field(codes::FIELD_RULE, offset as u32 + 1, 0);
    let args = body.as_struct().ok_or_else(bad)?;
    let number = |i| args.get(i).and_then(Value::as_uint).ok_or_else(bad);
    let class: u8 = number(offset)?.try_into().map_err(|_| bad())?;
    let serial: u64 = number(offset + 1)?.try_into().map_err(|_| bad())?;
    Ok(if serial == 0 { vec![] } else { vec![(class, serial)] })
}
