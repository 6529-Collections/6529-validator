//! A work and its units can have separate states. The stored entry time
//! determines when a transition falls due, even if nobody settles it.
use super::{
    authority::{self, Who},
    court,
    roles::{self, records::*},
};
use crate::{
    error::{ExecError, Fail},
    handlers::{nft, Cx},
    heirs, money,
    typed::{self, Unit, Work},
};
use chain_state::{
    keys,
    records::{exists, AccessError},
    state::{Overlay, StateView, StateWrite},
};
use chain_tx::{
    beyond::machine::{self as body, Declaration, Fire},
    codes::{self, Reject},
    hash::{keccak256, word_address, word_u64, Abi, B32, ZERO32},
    ids::derived_id,
    nft_works::{MACHINE_SET, STATE_FIRE},
    schema::Value,
};

mod clock;
mod facts;
mod fire;
mod write;
pub use clock::{
    effective_root, lien_exempt, renew_clear, renew_target, unit_flags, unit_shows, unit_state_at, work_flags,
    work_state_at,
};
pub use fire::{fire_as, holder_units};
pub use write::{freeze_lazy, renew_edge, state_settle};

const NO_STATE: u8 = 0xff;
const VACANT: u8 = 8;
const VAULTED: u8 = 5;
fn bit(i: u8) -> u32 {
    1u32.checked_shl(u32::from(i)).unwrap_or(0)
}
fn require(ok: bool, code: u16, f: u32) -> Result<(), Fail> {
    if ok {
        Ok(())
    } else {
        Err(Fail::field(code, f))
    }
}
fn work(s: &dyn StateView, cx: &Cx<'_>, id: &B32, status: u8) -> Result<Work, Fail> {
    let work: Work = typed::get(s, &keys::work(id))?;
    require(work.status != 0, codes::NOT_FOUND, 1)?;
    require(work.birth_currency == cx.params.currency_asset, codes::WORK_RETIRED, 1)?;
    require(work.status == status, codes::WORK_NOT_OPEN, 1)?;
    Ok(work)
}

fn state_root(machine: &Machine) -> B32 {
    Abi::tagged("6529.NftState.v1").bytes32(&machine.machine_hash).uint(machine.work_state.into()).hash()
}

struct Table {
    machine: Machine,
    terms: MachineTerms,
}
impl Table {
    fn from_body(x: Declaration, cx: &Cx<'_>) -> Self {
        let mut m = Self {
            machine: Machine {
                scope: x.scope,
                states: x
                    .states
                    .into_iter()
                    .map(|(manifest, content, flags)| State { manifest, content, flags })
                    .collect(),
                transitions: x
                    .edges
                    .into_iter()
                    .map(|e| Transition {
                        from: e.from,
                        to: e.to,
                        trigger: e.trigger,
                        arg: e.arg,
                        reference: e.reference,
                    })
                    .collect(),
                maker: cx.header.principal,
                ..Default::default()
            },
            terms: MachineTerms {
                work_states: x.work_states,
                work_since_ms: cx.block.time_ms,
                content_state: NO_STATE,
                from_masks: x.sources,
                while_masks: x.guards,
                edge_flags: x.flags,
                derive: x
                    .derive
                    .into_iter()
                    .map(|(work_state, unit_state, shows)| Derive { work_state, unit_state, shows })
                    .collect(),
                ..Default::default()
            },
        };
        m.machine.machine_hash = m.hash();
        m
    }
    fn hash(&self) -> B32 {
        let m = &self.machine;
        let t = &self.terms;
        // ABI offsets count from the domain word and include each list length.
        let states = 9 * 32;
        let edges = states + 32 + 96 * m.states.len();
        let sources = edges + 32 + 160 * m.transitions.len();
        let guards = sources + 32 + 32 * t.from_masks.len();
        let flags = guards + 32 + 32 * t.while_masks.len();
        let derive = flags + 32 + 32 * t.edge_flags.len();
        let mut hash = Abi::tagged("6529.NftMachine.v2")
            .uint(m.scope.into())
            .uint(states as u128)
            .uint(edges as u128)
            .uint(t.work_states.into())
            .uint(sources as u128)
            .uint(guards as u128)
            .uint(flags as u128)
            .uint(derive as u128)
            .uint(m.states.len() as u128);
        for a in &m.states {
            hash = hash.bytes32(&a.manifest).bytes32(&a.content).uint(a.flags.into());
        }
        hash = hash.uint(m.transitions.len() as u128);
        for e in &m.transitions {
            hash = hash
                .uint(e.from.into())
                .uint(e.to.into())
                .uint(e.trigger.into())
                .uint(e.arg.into())
                .bytes32(&e.reference);
        }
        for entries in [&t.from_masks, &t.while_masks] {
            hash = hash.uint(entries.len() as u128);
            for n in entries {
                hash = hash.uint((*n).into());
            }
        }
        hash = hash.uint(t.edge_flags.len() as u128);
        for n in &t.edge_flags {
            hash = hash.uint((*n).into());
        }
        hash = hash.uint(t.derive.len() as u128);
        for d in &t.derive {
            hash = hash.uint(d.work_state.into()).uint(d.unit_state.into()).uint(d.shows.into());
        }
        hash.hash()
    }
    fn flags(&self, i: u8) -> u8 {
        self.machine.states.get(usize::from(i)).map_or(0, |x| x.flags)
    }
    fn shown(&self, ws: u8, us: u8) -> Option<u8> {
        self.terms.derive.iter().find(|r| (r.work_state, r.unit_state) == (ws, us)).map(|r| r.shows)
    }
    fn read(s: &dyn StateView, w: &B32) -> Result<Option<Self>, Fail> {
        let Some(terms) = load::<MachineTerms>(s, &machine_terms(w))? else { return Ok(None) };
        // Fields can bind a price even when the draft has no machine.
        if terms.from_masks.is_empty() && terms.work_states == 0 {
            return Ok(None);
        }
        let bad = || ExecError::Invariant("invalid work state table");
        let m = load::<Machine>(s, &keys::nft_machine(w))?.ok_or_else(bad)?;
        let n = m.transitions.len();
        let count = m.states.len();
        if count < 2
            || n == 0
            || usize::from(terms.work_states) > count
            || [terms.from_masks.len(), terms.while_masks.len(), terms.edge_flags.len()].iter().any(|x| *x != n)
            || m.transitions.iter().any(|e| usize::from(e.to.max(e.from)) >= count || e.trigger == 13 && e.arg > 3)
            || terms.work_states > 0 && m.work_state >= terms.work_states
        {
            return Err(bad().into());
        }
        Ok(Some(Self { machine: m, terms }))
    }
    fn write(&self, s: &mut dyn StateWrite, w: &B32) -> Result<(), Fail> {
        save(s, &keys::nft_machine(w), &self.machine)?;
        save(s, &machine_terms(w), &self.terms)
    }
}

fn declare(s: &mut dyn StateWrite, cx: &Cx<'_>, x: Declaration) -> Result<(), Fail> {
    let id = x.work;
    let tau = cx.block.time_ms;
    let mut work = work(s, cx, &id, Work::DRAFT)?;
    require(tau < work.expires_ms, codes::DRAFT_EXPIRED, 1)?;
    require(heirs::acts_for(s, cx.params, &cx.header.principal, &work.maker)?, codes::NOT_AUTHORIZED_FOR_OBJECT, 1)?;
    require(work.class_count == 0, 0x3456, 1)?;
    let mut table = Table::from_body(x, cx);
    for (i, row) in table.machine.states.iter().enumerate() {
        let ok = if work.mutability == 2 {
            row.manifest != ZERO32
                && row.content != ZERO32
                && (i != 0 || (row.manifest, row.content) == (work.manifest_hash, work.content_root))
        } else {
            row.manifest == ZERO32 && row.content == ZERO32
        };
        if !ok {
            return Err(Reject::field(0x3453, 3, i as u32 + 1).into());
        }
    }
    cx.meter.add(2_000)?;
    let terms = authority::terms(s, &id)?;
    require(terms.features & (1 << 10) != 0, 0x3801, 1)?;
    for (i, e) in table.machine.transitions.iter().enumerate() {
        let err = |code| Reject::field(code, 4, i as u32 + 1);
        if matches!(e.trigger, 5 | 6) {
            cx.meter.add(1_000)?;
        }
        match e.trigger {
            4 if !nft::covenant_of(s, &id)?.powers.iter().any(|p| p.power == 6) => return Err(err(0x3453).into()),
            5 if !exists(s, &keys::decision(&e.reference))? => return Err(err(codes::NOT_FOUND).into()),
            6 if !exists(s, &keys::group(&e.reference))? => return Err(err(codes::NOT_FOUND).into()),
            7 if e.arg > terms.parties.len() as u64 => return Err(err(0x3802).into()),
            9 if work.controller == ZERO32 => return Err(err(0x3453).into()),
            13 | 15 => {
                let fields = load::<WorkFields>(s, &work_fields(&id))?.ok_or_else(|| err(0x3453))?;
                let f = fields.fields.get(e.reference[31] as usize).ok_or_else(|| err(0x3453))?;
                let scope = if e.from < table.terms.work_states { 1 } else { 2 };
                let ok = if e.trigger == 13 {
                    matches!(f.kind, 1 | 2) && f.scope == scope && f.reset_by == 0 && e.arg < u64::from(f.mark_count)
                } else {
                    f.kind == 4 && f.scope == 1 && f.min >= 0 && f.max <= i128::from(u64::MAX)
                };
                if !ok {
                    return Err(err(0x3453).into());
                }
            }
            _ => {}
        }
    }
    cx.meter.add(10_000)?;
    table.compute(&terms.parties);
    if terms.features & (1 << 13) == 0 {
        if let Some(f) = table.terms.freezing.iter().find(|x| x.firer_kind != 3) {
            return Err(Reject::field(0x3801, 4, if f.edge == NO_STATE { 0 } else { u32::from(f.edge) + 1 }).into());
        }
    }
    work.state_root = state_root(&table.machine);
    work.provenance_root =
        nft::event_root(&work.provenance_root, 45, tau, cx.tx_id, &cx.header.principal, &work.state_root, 2, 0);
    table.write(s, &id)?;
    typed::put(s, &keys::work(&id), &work)?;
    Ok(())
}

impl Table {
    fn reading_cost(&self, units: u64) -> u64 {
        let mut fields = 0;
        for edge in &self.machine.transitions {
            if edge.from >= self.terms.work_states && edge.trigger == 13 {
                fields |= bit(edge.reference[31]);
            }
        }
        let work = u64::from(self.terms.lazy_fields);
        let unit = u64::from(fields.count_ones());
        let count = work.saturating_add(units.saturating_sub(1)).saturating_add(units.saturating_mul(unit));
        5_000u64.saturating_add(count.saturating_mul(1_000))
    }
}

/// Reserve the scheduled work field limit before reading the machine.
/// Once its edges are known, charge actual work and unit fields before use.
pub(super) fn preflight(cx: &Cx<'_>) -> Result<(), Fail> {
    let ceiling = chain_tx::actions::nft_limits::field_reserve(cx.params);
    if cx.meter.max_work().saturating_sub(cx.meter.ru_used()) < ceiling {
        return cx.meter.add(ceiling);
    }
    Ok(())
}

/// A bare BINDS record costs the base reading. An ordinary work has no
/// MachineTerms, so the caller need not reserve a new machine reading.
pub fn reading_ru(s: &dyn StateView, w: &B32, serial: u64) -> Result<u64, Fail> {
    reading_units_ru(s, w, u64::from(serial != 0))
}

/// Read the work once and each named unit separately. A bare commitment
/// has no lazy unit fields, but each additional unit still costs one read.
pub fn reading_units_ru(s: &dyn StateView, w: &B32, units: u64) -> Result<u64, Fail> {
    if let Some(table) = Table::read(s, w)? {
        Ok(table.reading_cost(units))
    } else {
        Ok(if exists(s, &machine_terms(w))? {
            5_000u64.saturating_add(units.saturating_sub(1).saturating_mul(1_000))
        } else {
            0
        })
    }
}

pub fn work_masks(s: &dyn StateView, w: &B32) -> Result<(u32, u32), Fail> {
    let terms = load::<MachineTerms>(s, &machine_terms(w))?.unwrap_or_default();
    if terms.work_states > 20 {
        return Err(ExecError::Invariant("invalid work state count").into());
    }
    Ok((bit(terms.work_states) - 1, terms.terminal_mask))
}

pub fn refund_edge(s: &dyn StateView, w: &B32, transition: u8, index: u8) -> Result<u8, Fail> {
    let invalid = || Fail::field(0x388c, 17);
    let t = Table::read(s, w)?.ok_or_else(invalid)?;
    let e = t.machine.transitions.get(transition as usize).ok_or_else(invalid)?;
    if e.trigger != 7
        || e.to <= t.terms.work_states
        || t.machine.transitions.iter().filter(|x| x.to == e.to).count() != 1
        || t.terms.from_masks.iter().any(|m| m & bit(e.to) != 0)
    {
        return Err(invalid());
    }
    let terms = authority::terms(s, w)?;
    let p = terms.parties.get(e.arg.wrapping_sub(1) as usize).ok_or_else(invalid)?;
    require(index != 0 && p.kind == 7 && p.reference[31] == index, 0x388c, 17)?;
    Ok(e.to)
}

pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, value: &Value) -> Result<(), Fail> {
    match code {
        MACHINE_SET => declare(s, cx, body::declaration(value, cx.params)?),
        STATE_FIRE => fire::apply(s, cx, &body::fire(value)?, fire::Origin::Signed(value)),
        _ => Err(ExecError::unsupported_op(code).into()),
    }
}
