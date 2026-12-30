//! Class options after activation. All three declaration versions consult
//! the work's feature mask while keeping their respective wire formats.
use super::{
    authority::{self, WorkTerms},
    court, fund,
    roles::records as life,
};
use crate::{
    error::{ExecError, Fail},
    handlers::{
        market::class_id,
        nft,
        nft_rights::{identity, pot, vault},
        Cx,
    },
    typed::{self, NftClass, Work},
};
use chain_state::{
    keys::{self, KeyBuilder},
    records::{self, AccessError},
    state::{StateView, StateWrite},
};
use chain_tx::{
    beyond::classes::{Declaration, Life, ISSUE},
    hash::{keccak256, Abi, B32, ZERO32},
    nft_ops as no,
    schema::Value,
};

const LIFE: u16 = 2;
const LIMITS: u16 = 4;
const ANCHORED: u16 = 8;
const VOTES: u8 = 2;

fn require(ok: bool, code: u16, field: u32) -> Result<(), Fail> {
    if ok {
        Ok(())
    } else {
        Err(Fail::field(code, field))
    }
}
fn features(t: &WorkTerms, c: &NftClass, l: &Life, composition: bool) -> Result<(), Fail> {
    let party = matches!(l.renew_by, 1..=16);
    let taking = l.expired_flags & 3 != 0 || (l.expired_flags & 4 != 0 && party);
    for (bit, used, field) in [
        (0, c.role <= 9, 2),
        (1, c.resale.base != no::resale_base::NONE, 17),
        (2, c.gift_rule != no::gift::FREE, 14),
        (2, c.sale_floor != 0, 16),
        (3, c.patron_bps != 0, 36),
        (5, c.endow_fee != 0, 26),
        (6, c.variation == 2, 3),
        (8, composition || c.supply_rule == no::supply::RECIPE, 24),
        (12, l.term_ms != 0 || l.term_end_ms != 0, 42),
        (13, taking, 51),
    ] {
        require(!used || t.features & (1 << bit) != 0, 0x3801, field)?;
    }
    Ok(())
}

fn votes(t: &WorkTerms, c: u8) -> bool {
    t.parties.iter().any(|p| p.kind == 5 && p.class_index == c)
}

fn finish(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &B32, ci: u8, mut compose: u16, no_grant: u8) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let class: NftClass = typed::get(s, &keys::nft_class(w, ci))?;
    let cov = nft::covenant_of(s, w)?;
    court::network_guard(s, w, ci, &ZERO32, now)?;
    court::guard_class(s, w, ci, &class, &cov, now)?;
    if court::anchored(s, w, ci, now)? {
        compose |= ANCHORED
    }
    if compose != 0 || no_grant != 0 {
        identity::extend(s, w, ci, compose, no_grant)?;
    }
    Ok(())
}

/// Called after an earlier declaration has created its own records.
/// A class named by an electorate tracks live units even with no term.
pub fn legacy(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &B32, c: u8) -> Result<(), Fail> {
    require(chain_tx::actions::active(cx.params), 0x0106, 0)?;
    cx.meter.add(1_000)?;
    let t = authority::terms(s, w)?;
    let class: NftClass = typed::get(s, &keys::nft_class(w, c))?;
    features(&t, &class, &Life::default(), vault::class_enabled(s, w, c)?)?;
    let compose = if votes(&t, c) {
        let record = life::ClassLife {
            term_on_state: ISSUE,
            life_flags: VOTES,
            period_anchor_ms: cx.block.time_ms,
            ..Default::default()
        };
        life::save(s, &life::class_life(w, c), &record)?;
        LIFE
    } else {
        0
    };
    finish(s, cx, w, c, compose, 0)
}

/// Include every class and its optional records in the creator's view.
/// A missing record has a zero digest. The ordered index and work are
/// part of the hash, even for two otherwise identical classes. ClassTerms
/// already commits to the VAULTABLE bit in compose.
pub fn commitment(s: &dyn StateView, w: &B32, count: u8) -> Result<B32, Fail> {
    let mut digest = Abi::tagged("6529.TrialClassDeclarations.v1").bytes32(w).uint(count.into());
    for c in 1..=count {
        let id = class_id(w, c);
        digest = digest.uint(c.into());
        for key in [
            keys::nft_class(w, c),
            keys::class_terms(w, c),
            life::class_life(w, c),
            KeyBuilder::new(0x1b44).b32(&id).build(),
            KeyBuilder::new(0x1b47).b32(&id).build(),
            KeyBuilder::new(0x1750).b32(&id).build(),
        ] {
            let h = s.get(&key).map_err(AccessError::State)?.map_or(ZERO32, |v| keccak256(&v));
            digest = digest.bytes32(&h);
        }
    }
    Ok(digest.hash())
}

/// Runs before the older static-mask cleanup. Account and pot records
/// each have their own cleanup and list rules.
pub fn discard(s: &mut dyn StateWrite, w: &B32, count: u8) -> Result<(), Fail> {
    for c in 1..=count {
        let k = life::class_life(w, c);
        if records::exists(s, &k)? {
            life::remove(s, &k)?;
        }
        let tk = keys::class_terms(w, c);
        if let Some(b) = s.get(&tk).map_err(AccessError::State)? {
            if identity::extended(&b) {
                identity::static_mask(&b)?;
                life::remove(s, &tk)?;
            }
        }
    }
    Ok(())
}

pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) {
        return Err(ExecError::unsupported_op(code).into());
    }
    let mut pending = chain_state::state::Overlay::new(&*s);
    apply(&mut pending, cx, code, body)?;
    for (k, v) in pending.into_diff() {
        match v {
            Some(b) => s.set(&k, b),
            None => s.delete(&k),
        }
        .map_err(AccessError::State)?;
    }
    Ok(())
}

fn apply(pending: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    if code == chain_tx::nft_works::CLASS_CLOSE {
        let (id, index) = chain_tx::beyond::classes::closing(body, &cx.params.rules)?;
        return nft::works::close_authorized(pending, cx, id, index, body);
    }
    if code == chain_tx::ops::code::POWER_CANCEL {
        let o = chain_tx::beyond::classes::cancellation(body, &cx.params.rules)?;
        if matches!(o.slot, chain_tx::content_ops::slot::POWER | chain_tx::content_ops::slot::MODE_FREEZE) {
            return nft::content::cancel_authorized(pending, cx, body);
        }
        if o.slot == 7 {
            return super::binding::cancel(pending, cx, &o.object_id, o.index, body);
        }
        if o.slot == 8 {
            return court::cancel(pending, cx, &o.object_id, o.index, body);
        }
        return nft::works::cancel_authorized(pending, cx, &o, body);
    }
    if code != 0x1411 {
        return Err(ExecError::unsupported_op(code).into());
    }
    let d = Declaration::parse(body, &cx.params.rules)?;
    let w = &d.common.work_id;
    // Authorizations and all declaration records are one atomic change.
    nft::extended_class_add(pending, cx, &d, body)?;
    let work: Work = typed::get(&*pending, &keys::work(w))?;
    let ci = work.class_count;
    let class: NftClass = typed::get(&*pending, &keys::nft_class(w, ci))?;
    super::super::nft_rights::gate::declare(pending, cx, &class)?;
    cx.meter.add(1_000)?;
    let terms = authority::terms(&*pending, w)?;
    features(&terms, &class, &d.life, d.compose != 0)?;
    // declare_vaultable sets bit 0 on ClassTerms for both declaration
    // versions. Only add the flags that arise from this class's other terms.
    let mut compose = 0;
    if d.life != Life::default() || votes(&terms, ci) {
        let row = declaration_life(&*pending, cx, w, ci, &terms, &d.life)?;
        life::save(pending, &life::class_life(w, ci), &row)?;
        compose |= LIFE;
    }
    if d.life.renew_to != 0 {
        fund::renew_to(pending, cx, w, ci, d.life.renew_to)?;
    }
    if fund::class_limits(pending, cx, w, ci, d.limits)? {
        compose |= LIMITS | ANCHORED;
    }
    if d.pot != 0 {
        pot::declare_with_mode(pending, cx, *w, ci, d.terms_hash, d.pot)?;
    }
    if d.compose != 0 {
        vault::declare_vaultable(pending, cx, *w, ci)?;
    }
    finish(pending, cx, w, ci, compose, d.no_grant)?;
    if let Some(allowance) = d.fee_cap {
        identity::set_fee_cap(pending, w, ci, allowance)?;
    }
    Ok(())
}

fn declaration_life(
    s: &dyn StateView,
    cx: &Cx<'_>,
    w: &B32,
    c: u8,
    t: &WorkTerms,
    l: &Life,
) -> Result<life::ClassLife, Fail> {
    let now = cx.block.time_ms;
    let mut flags = l.life_flags;
    let mut state = l.term_on_state;
    if state != ISSUE || l.earn.kind == 3 {
        cx.meter.add(2_000)?;
        let field = if state != ISSUE { 50 } else { 55 };
        let m = life::load::<life::Machine>(s, &keys::nft_machine(w))?.ok_or(Fail::field(0x3453, field))?;
        let mt = life::load::<life::MachineTerms>(s, &life::machine_terms(w))?.ok_or(Fail::field(0x3453, field))?;
        if state != ISSUE {
            match term_entry(&m, &mt, state)? {
                Entry::Issue => state = ISSUE,
                Entry::Other => flags |= 4,
                Entry::Holder => {}
            }
        }
        if l.earn.kind == 3 {
            require(unit_state(&m, &mt, l.earn.state), 0x3453, 55)?;
        }
    }
    require(l.grid_anchor_ms <= now, 0x380c, 56)?;
    if (1..=16).contains(&l.renew_by) {
        let p = t.parties.get(usize::from(l.renew_by - 1)).ok_or(Fail::field(0x3802, 47))?;
        require(!matches!(p.kind, 4 | 7), 0x3802, 47)?;
    }
    match l.earn.kind {
        1 => {
            cx.meter.add(1_000)?;
            require(records::exists(s, &keys::group_def(&l.earn.reference, l.earn.arg as u32))?, 0x1002, 55)?;
        }
        2 => {
            let p = t.parties.get(usize::from(l.earn.party - 1)).ok_or(Fail::field(0x3802, 55))?;
            require(matches!(p.kind, 2 | 3 | 5 | 8), 0x3802, 55)?;
        }
        3 => {
            let key = keys::nft_class(w, l.earn.class);
            require(l.earn.class < c && records::exists(s, &key)?, 0x1002, 55)?;
            let previous: NftClass = typed::get(s, &key)?;
            require(previous.numbering != no::numbering::NONE, 0x1002, 55)?;
        }
        _ => {}
    }
    if votes(t, c) {
        require(l.term_ms == 0 || l.grid_ms != 0, 0x3802, 44)?;
        flags |= VOTES;
    }
    Ok(life::ClassLife {
        term_ms: l.term_ms,
        term_end_ms: l.term_end_ms,
        grid_ms: l.grid_ms,
        grid_anchor_ms: l.grid_anchor_ms,
        grace_ms: l.grace_ms,
        renew_price: l.renew_price,
        renew_by: l.renew_by,
        renew_to: l.renew_to,
        max_renewals: l.max_renewals,
        term_on_state: state,
        expired_flags: l.expired_flags,
        life_flags: flags,
        seats: l.seats,
        period_ms: l.period_ms,
        period_anchor_ms: now,
        max_per_period: l.max_per_period,
        earn_kind: l.earn.kind,
        earn_ref: l.earn.reference,
        earn_arg: l.earn.arg,
        earn_class: l.earn.class,
        earn_state: l.earn.state,
        earn_party: l.earn.party,
        ..Default::default()
    })
}

fn unit_state(m: &life::Machine, mt: &life::MachineTerms, state: u8) -> bool {
    matches!(m.scope, 2 | 3) && state >= mt.work_states && usize::from(state) < m.states.len() && state < 32
}

#[derive(PartialEq, Eq, Debug)]
enum Entry {
    Issue,
    Holder,
    Other,
}

// Stop the walk at the named state. Later visits cannot start the term.
fn term_entry(m: &life::Machine, mt: &life::MachineTerms, target: u8) -> Result<Entry, Fail> {
    require(unit_state(m, mt, target), 0x3453, 50)?;
    require(mt.self_block_mask & (1 << target) == 0, 0x3453, 50)?;
    let start = mt.work_states;
    if target == start {
        return Ok(Entry::Issue);
    }
    require(mt.from_masks.len() == m.transitions.len() && m.transitions.len() <= 40, 0x3453, 50)?;
    let mut reached = 1u32 << start;
    let mut entry = Entry::Holder;
    let mut edges: u64 = 0;
    loop {
        let before = reached;
        for (i, e) in m.transitions.iter().enumerate() {
            let edge = 1u64 << i;
            if edges & edge != 0 || mt.from_masks[i] & reached == 0 {
                continue;
            }
            edges |= edge;
            require(unit_state(m, mt, e.to), 0x3453, 50)?;
            if e.to == target {
                require(!matches!(e.trigger, 10..=13 | 15), 0x3453, 50)?;
                if e.trigger != 3 {
                    entry = Entry::Other
                }
            } else {
                reached |= 1u32 << e.to;
            }
        }
        if reached == before {
            return Ok(entry);
        }
    }
}
