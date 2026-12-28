//! Operations on fields, roles and terms.
use super::{
    authority::{self, Who},
    machine,
};
use crate::{
    error::{ExecError, Fail},
    handlers::{nft, Cx},
    heirs,
    typed::{self, NftClass, Principal, Unit, Work},
};
use chain_state::{
    keys,
    records::exists,
    state::{StateView, StateWrite},
};
use chain_tx::{
    beyond::{
        authority::from_body,
        roles::{parse, Action},
    },
    codes::Reject,
    hash::{int_word, Abi, B32, ZERO32},
    schema::Value,
};

mod ballots;
pub use ballots::{ballot_use, pooled_strip, pooled_vote_lock, pooled_vote_quantity, unlock_vote};
pub use life::{before_burn, burn_pending, checked_issue, noted_issue, unit_gone, vacate};
mod earn;
mod fields;
mod issue;
pub use issue::{limited_mint, script_ready};
mod life;
pub use life::{blockable, flags_of, flags_of_lien, issue_check, issue_note, term_start, unit_live};
pub mod records;
pub use fields::{accept, draft_refused, fields_hash};
pub use machine::{fire_as, work_masks, work_state_at};
use records::*;

pub fn work_flags(s: &dyn StateView, w: &B32, now: u64) -> Result<u8, Fail> {
    let a = typed::get::<Work, _>(s, &keys::work(w))?;
    if a.state_root == ZERO32 || a.state_root == fields::bare_root() {
        return Ok(0);
    }
    machine::work_flags(s, w, now)
}
fn ensure(condition: bool, code: u16, field: u32) -> Result<(), Fail> {
    if condition {
        Ok(())
    } else {
        Err(Fail::field(code, field))
    }
}
fn overflow() -> Fail {
    Fail::field(0x1008, 0)
}
fn add(n: u64, q: u64) -> Result<u64, Fail> {
    n.checked_add(q).ok_or_else(overflow)
}
fn sub(n: u64, q: u64) -> Result<u64, Fail> {
    n.checked_sub(q).ok_or_else(overflow)
}
fn work(s: &dyn StateView, cx: &Cx, w: &B32, status: u8) -> Result<Work, Fail> {
    let a = typed::get::<Work, _>(s, &keys::work(w))?;
    ensure(a.status != 0, 0x1002, 1)?;
    ensure(a.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
    ensure(a.status == status, 0x3410, 1)?;
    Ok(a)
}
/// Price a work once, then its distinct unit readings. A work without
/// a state root has neither a machine nor a bare field commitment.
pub(super) fn read_states(s: &dyn StateView, cx: &Cx, a: &Work, w: &B32, n: u64) -> Result<(), Fail> {
    if a.state_root == ZERO32 {
        return Ok(());
    }
    machine::preflight(cx)?;
    cx.meter.add(machine::reading_units_ru(s, w, n)?)
}

fn class(s: &dyn StateView, w: &B32, c: u8) -> Result<NftClass, Fail> {
    let a = typed::get::<NftClass, _>(s, &keys::nft_class(w, c))?;
    ensure(a.numbering != 0, 0x1002, 2)?;
    Ok(a)
}
fn unit(s: &dyn StateView, w: &B32, c: u8, q: u64, field: u32) -> Result<Unit, Fail> {
    let u = typed::get::<Unit, _>(s, &keys::unit(w, c, q))?;
    ensure(u.status != 0, 0x1002, field)?;
    Ok(u)
}
fn event(cx: &Cx, root: &mut B32, kind: u8, a: &B32, b: &B32, n: u64, v: u128) {
    *root = nft::event_root(root, kind, cx.block.time_ms, cx.tx_id, a, b, n, v)
}
#[allow(clippy::too_many_arguments)]
fn note(s: &mut dyn StateWrite, cx: &Cx, w: &B32, kind: u8, a: &B32, b: &B32, n: u64, v: u128) -> Result<(), Fail> {
    // Reload the root to retain any authority event from the same request.
    let mut old = typed::get::<Work, _>(s, &keys::work(w))?;
    event(cx, &mut old.provenance_root, kind, a, b, n, v);
    typed::put(s, &keys::work(w), &old)?;
    Ok(())
}

fn cancel_check(s: &dyn StateView, cx: &Cx, body: &Value, wallet: &B32) -> Result<(), Fail> {
    if matches!(from_body(body, 6)?.kind, 0 | 9) && cx.header.key_id == *wallet {
        let principal = typed::get::<Principal, _>(s, &keys::principal(&cx.header.principal))?;
        ensure(principal.kind != Principal::PERSON, 0x3420, 5)?;
    }
    Ok(())
}

fn delayed(cx: &Cx, days: u8) -> Result<u64, Fail> {
    add(cx.block.time_ms, u64::from(days) * 86_400_000)
}

fn check_reference(s: &dyn StateView, kind: u8, reference: &B32, version: u32) -> Result<(), Fail> {
    if *reference == ZERO32 {
        return Ok(());
    }
    ensure((kind == 10) == (version != 0), 0x3802, 4)?;
    let key = match kind {
        1 => {
            ensure(*reference != chain_tx::network::account(), 0x3802, 3)?;
            let p = typed::get::<Principal, _>(s, &keys::principal(reference))?;
            ensure(p.kind != 0, 0x1002, 3)?;
            return ensure(matches!(p.kind, Principal::PERSON | Principal::SHARED) && p.counts_as_active(), 0x100f, 3);
        }
        2 => keys::attestor_set(reference),
        3 => keys::decision(reference),
        10 => keys::group_def(reference, version),
        _ => return Err(Fail::field(0x3802, 2)),
    };
    ensure(exists(s, &key)?, 0x1002, 3)
}

#[allow(clippy::too_many_arguments)]
fn replace(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    body: &Value,
    i: u8,
    new_ref: B32,
    version: u32,
    cancel: bool,
) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let a = work(s, cx, w, Work::OPEN)?;
    let mut t = authority::terms(s, w)?;
    let row = t.parties.get_mut(usize::from(i) - 1).ok_or(Fail::field(0x3802, 2))?;
    ensure(row.flags & 1 != 0 && matches!(row.kind, 1 | 2 | 3 | 10), 0x3802, 2)?;
    if row.next_ms != 0 && now >= row.next_ms {
        row.reference = row.next_ref;
        if row.kind == 10 {
            row.a = row.next_version as u16;
            row.b = (row.next_version >> 16) as u16;
        }
        row.next_ms = 0;
    }
    ensure(row.reference != ZERO32, 0x3802, 2)?;
    let who = Who::Holder(13);
    authority::authorize(s, cx, w, who, 0x1801, body, 6)?;
    let (by, wallet) = authority::actor(s, cx, w, who)?;
    let due = if cancel {
        cancel_check(s, cx, body, &row.act_wallet)?;
        ensure(row.next_ms > now, 0x3802, 5)?;
        0
    } else {
        ensure(row.next_ms == 0, 0x3802, 2)?;
        if new_ref != ZERO32 && matches!(row.kind, 2 | 3 | 10) {
            cx.meter.add(1_000)?;
        }
        check_reference(s, row.kind, &new_ref, version)?;
        let active_version = if row.kind == 10 { u32::from(row.a) | (u32::from(row.b) << 16) } else { 0 };
        ensure(new_ref != row.reference || version != active_version, 0x3802, 3)?;
        let cov = nft::covenant_of(s, w)?;
        if new_ref == ZERO32 {
            let coll = nft::collection_of(s, &a)?;
            if nft::in_force(&cov, coll.as_ref(), 1, now)
                .is_some_and(|p| matches!(p.holder, 3 | 5 | 6 | 8 | 9) && p.reference[31] == i)
            {
                cx.meter.add(1_000)?;
                ensure(!exists(s, &keys::open_sales(w))?, 0x343d, 1)?;
            }
        }
        delayed(cx, cov.delay_days)?
    };
    row.next_ref = new_ref;
    row.next_version = version;
    row.next_ms = due;
    row.act_by = if cancel { ZERO32 } else { by };
    row.act_wallet = if cancel { ZERO32 } else { wallet };
    authority::put_terms(s, w, &t)?;
    note(s, cx, w, 80, &by, &new_ref, i.into(), due.into())
}

impl ClassLife {
    fn fold(&mut self, now: u64) {
        if self.next_ms != 0 && now >= self.next_ms {
            match self.next_which {
                1 => self.seats = self.next_value,
                2 => self.max_per_period = self.next_value,
                _ => return,
            }
            self.next_which = 0;
            self.next_value = 0;
            self.next_ms = 0;
            self.act_by = ZERO32;
            self.act_wallet = ZERO32;
        }
    }
}
#[allow(clippy::too_many_arguments)]
fn lower(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    body: &Value,
    c: u8,
    which: u8,
    value: u64,
    cancel: bool,
) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    work(s, cx, w, Work::OPEN)?;
    let key = class_life(w, c);
    let mut l = load::<ClassLife>(s, &key)?.ok_or(Fail::field(0x3810, 3))?;
    l.fold(now);
    let current = if which == 1 { l.seats } else { l.max_per_period };
    ensure(current > 0, 0x3810, 3)?;
    let who = Who::Holder(1);
    authority::authorize(s, cx, w, who, 0x1807, body, 6)?;
    let (by, wallet) = authority::actor(s, cx, w, who)?;
    if cancel {
        cancel_check(s, cx, body, &l.act_wallet)?;
        ensure(l.next_ms > now && l.next_which == which, 0x3810, 5)?;
        l.next_which = 0;
        l.next_ms = 0;
        l.act_by = ZERO32;
        l.act_wallet = ZERO32;
    } else {
        ensure(l.next_ms == 0, 0x3810, 5)?;
        ensure(value < current, 0x3810, 4)?;
        l.next_which = which;
        l.next_ms = delayed(cx, nft::covenant_of(s, w)?.delay_days)?;
        l.act_by = by;
        l.act_wallet = wallet;
    }
    l.next_value = value;
    save(s, &key, &l)?;
    note(s, cx, w, 86, &by, &ZERO32, u64::from(c) * 256 + u64::from(which), value.into())
}

pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    use Action::*;
    let (w, action) = parse(code, body, cx.params)?;
    match action {
        Replace { party, reference, version, cancel } => replace(s, cx, &w, body, party, reference, version, cancel),
        Open { party, act, serial } => ballots::open(s, cx, &w, party, act, serial),
        Vote { side, quantity, serials } => ballots::vote(s, cx, &w, side, quantity, serials),
        Declare(specs) => fields::declare(s, cx, &w, specs),
        Write { field, c, serial, role, value, hash, expect } => {
            fields::write(s, cx, &w, body, field, c, serial, role, value, hash, expect)
        }
        Renew { c, serial, max_pay } => life::renew(s, cx, &w, body, c, serial, max_pay),
        Lower { c, which, value, cancel } => lower(s, cx, &w, body, c, which, value, cancel),
        Settle { c, serial } => {
            let a = work(s, cx, &w, Work::OPEN)?;
            read_states(s, cx, &a, &w, u64::from(serial != 0))?;
            machine::state_settle(s, cx, &w, c, serial)
        }
        Claim { c, claimer, source } => earn::claim(s, cx, &w, c, claimer, source, body),
    }
}
