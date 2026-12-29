//! Settlement checks shared by the market handlers on the private clock.
use super::*;
use crate::handlers::{
    beyond::{
        court::{self, Leave},
        fund, machine,
        roles::records as role,
    },
    nft_rights::pot,
};
use chain_state::records::AccessError;
use chain_tx::actions::active;

pub(super) fn fold(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &B32, c: u8) -> Result<(), Fail> {
    if active(cx.params) {
        pot::fold(s, cx, w, c)?;
    }
    Ok(())
}

pub(super) fn has_machine(s: &dyn StateView, w: &B32) -> Result<bool, Fail> {
    Ok(role::load::<role::MachineTerms>(s, &role::machine_terms(w))?.is_some())
}

fn reading(s: &dyn StateView, id: &B32, work: &Work, serial: u64) -> Result<u64, Fail> {
    if work.state_root == ZERO32 {
        return Ok(0);
    }
    machine::reading_ru(s, id, serial)
}

pub(super) fn binding(s: &dyn StateView, cx: &Cx<'_>, id: &B32, work: &Work, ci: u8, serial: u64) -> Result<B32, Fail> {
    cx.meter.add(reading(s, id, work, serial)?)?;
    binding_at(s, cx.block.time_ms, id, work, ci, serial)
}

fn binding_at(s: &dyn StateView, now: u64, id: &B32, work: &Work, ci: u8, serial: u64) -> Result<B32, Fail> {
    let current = work.state_root != ZERO32 && has_machine(s, id)?;
    let wb = if current {
        let mut shown = work.clone();
        shown.state_root = machine::effective_root(s, id, now)?;
        work_bind(id, &shown)
    } else {
        work_bind(id, work)
    };
    if serial == 0 {
        return Ok(wb);
    }
    let mut u = typed::get::<Unit, _>(s, &keys::unit(id, ci, serial))?;
    if !current {
        return Ok(unit_bind(&wb, ci, serial, &u));
    }
    u.state_index = machine::unit_shows(s, id, ci, serial, now)?;
    let count = role::load::<role::UnitTerm>(s, &role::unit_term(id, ci, serial))?.map_or(0, |t| t.bind_count);
    Ok(unit_preimage(&wb, ci, serial, &u).uint(count.into()).hash())
}

pub(super) fn list(
    s: &dyn StateView,
    cx: &Cx<'_>,
    w: &B32,
    c: u8,
    serial: u64,
    maker: &B32,
    q: u64,
) -> Result<(), Fail> {
    if active(cx.params) {
        court::checked_leave(s, cx, w, c, serial, maker, q, cx.block.time_ms, Leave::List)?;
    }
    Ok(())
}

pub(super) fn bid(s: &dyn StateView, cx: &Cx<'_>, o: &Order, buyer: &B32) -> Result<(), Fail> {
    if active(cx.params) {
        let mut journal = chain_state::Overlay::new(s);
        fund::limit_ordinary(&mut journal, cx, &o.work_id, o.class_index, Some(&o.maker), Some(buyer), o.quantity)?;
    }
    Ok(())
}

pub(super) fn preview(s: &dyn StateView, cx: &Cx<'_>, o: &Order, w: &Work, buyer: &B32, q: u64) -> Result<(), Fail> {
    if active(cx.params) {
        let mut journal = chain_state::Overlay::new(s);
        let before = cx.meter.op_work();
        // A numbered reservation checks LIST. The vault walk belongs to
        // DELIVER, when the buyer takes the unit. Prepay each candidate
        // under the vault hash that the order binds. For pooled sellers
        // the preview also checks the floor against this quantity.
        let act = if o.serial == 0 { Leave::Deliver } else { Leave::List };
        movement(&mut journal, cx, o, buyer, q, act)?;
        let children = court::anchored_count(s, &o.work_id, o.class_index, o.serial)?;
        // Pooled bids can meet another seller of the class. There are
        // fewer than two pairs per fill on average.
        let sides = if o.serial == 0 { 2 } else { 1 };
        let delivery = cx.meter.op_work().saturating_sub(before);
        cx.meter.add(sides * (delivery + reading(s, &o.work_id, w, o.serial)?) + 3_000 * children)?;
    }
    Ok(())
}

pub(super) fn deliver(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &Order, buyer: &B32, q: u64) -> Result<(), Fail> {
    if active(cx.params) {
        movement(s, cx, o, buyer, q, Leave::Deliver)?;
    }
    Ok(())
}

fn movement(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &Order, buyer: &B32, q: u64, act: Leave) -> Result<(), Fail> {
    court::checked_leave(s, cx, &o.work_id, o.class_index, o.serial, &o.maker, q, cx.block.time_ms, act)?;
    fund::limit_ordinary(s, cx, &o.work_id, o.class_index, Some(&o.maker), Some(buyer), q)
}

// The book can pair a bid with several sellers. Recheck the actual rows,
// including any changes after reservation. Keep the whole allocation in
// one journal so a later refusal returns this bid without a partial sale.
#[allow(clippy::too_many_arguments)]
pub(super) fn clear_bid(
    s: &mut dyn StateWrite,
    params: &Params,
    block: &Block,
    ctx: &mut Settle,
    asks: &[Ask],
    pairs: &[(usize, usize, u64)],
    b: &Bid,
    price: u128,
) -> Result<bool, ExecError> {
    if !caps::covers(params, &ctx.class, price) {
        return Ok(false);
    }
    let mut journal = chain_state::Overlay::new(&*s);
    let mut next = ctx.clone();
    for &(_, ak, n) in pairs {
        let a = &asks[ak];
        let o = &a.order;
        let now = block.time_ms;
        let allow = || -> Result<bool, Fail> {
            // Check the vault hash in the unit binding before walking
            // the children. A different tree needs a new reservation.
            if binding_at(&journal, now, &o.work_id, &next.work, o.class_index, o.serial)? != o.bind {
                return Ok(false);
            }
            if o.serial != 0 {
                let u = typed::get::<Unit, _>(&journal, &keys::unit(&o.work_id, o.class_index, o.serial))?;
                if u.status != Unit::HELD
                    || u.holder != o.maker
                    || u.lock_ref != a.id
                    || lock_flags(params, u.flags) & Unit::LOCKS != LOCKED
                {
                    return Ok(false);
                }
            }
            court::may_leave(&journal, &o.work_id, o.class_index, o.serial, &o.maker, n, now, Leave::Deliver)?;
            Ok(true)
        };
        let checked = allow().and_then(|ok| {
            if ok {
                fund::limit_ordinary_at(
                    &mut journal,
                    now,
                    &o.work_id,
                    o.class_index,
                    Some(&o.maker),
                    Some(&b.buyer),
                    n,
                )?;
            }
            Ok(ok)
        });
        match checked {
            Err(Fail::Stop(e)) => return Err(e),
            Err(Fail::Rule(_)) | Ok(false) => return Ok(false),
            Ok(true) => (),
        }
        settle(&mut journal, params, block, &mut next, &a.id, o, b, n, price, fill_id(&b.fill.tx_id))?;
    }
    for (k, v) in journal.into_diff() {
        match v {
            Some(bytes) => s.set(&k, bytes),
            None => s.delete(&k),
        }
        .map_err(AccessError::State)?;
    }
    *ctx = next;
    Ok(true)
}
