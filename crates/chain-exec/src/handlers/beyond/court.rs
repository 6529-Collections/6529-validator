//! Court reach, stops and takings.
//!
//! Authority names identities. Custody names wallets. A recovery needs an
//! exact destination wallet, and must leave the source wallet's books whole.
use super::{
    authority::{self, authorize, Who},
    fund, roles,
};
use crate::{
    error::{ExecError, Fail},
    handlers::{nft, Cx},
    heirs, money,
    typed::{self, Covenant, Holding, NftClass, Principal, Receipt, Unit, Work},
};
use chain_state::{
    keys,
    records::exists,
    state::{StateView, StateWrite},
};
use chain_tx::{
    codes::Reject,
    hash::{address_word, word_address, B32, ZERO32},
    ids,
    schema::Value,
};

mod guard;
mod orders;
mod reach;
pub mod records;
mod stops;
mod strip;
mod take;
pub use guard::{
    anchored, anchored_count, checked_leave, dormant_work, guard_class, holder_units, may_leave, network_guard,
    stop_dormant, Leave,
};
pub(crate) use guard::{refresh_hints, vault_change};
use reach::effective;
pub use reach::{accept, cancel, court_may, court_of, day_mark, day_mark_work, draft_refused, issue_paused};
use records::*;
use stops::Target;

const DAY: u64 = 86_400_000;
const FINAL: u8 = 1 << 5;
const COURT: u16 = 1 << 5;
const FREEZE: u16 = 1 << 6;
/// A transfer checks the dated records even if the hints remain after expiry.
pub(in crate::handlers) const HINTS: u16 = COURT | FREEZE;
const LIEN: u16 = 1 << 3;

fn corrupt() -> Fail {
    ExecError::Invariant("invalid court record").into()
}
fn require(pass: bool, code: u16, field: u32) -> Result<(), Fail> {
    if pass {
        Ok(())
    } else {
        Err(Fail::field(code, field))
    }
}
fn at(pos: usize, fail: Fail, field: u32) -> Fail {
    match fail {
        Fail::Rule(r) => Reject::field(r.code, field, pos as u32 + 1).into(),
        e => e,
    }
}

/// Body shapes and integer widths have already passed the transaction checks.
#[derive(Clone, Copy)]
struct Body<'a> {
    raw: &'a Value,
    v: &'a [Value],
}
impl<'a> Body<'a> {
    fn new(v: &'a Value) -> Self {
        Self { raw: v, v: v.as_struct().expect("checked body") }
    }
    fn amount(self, i: usize) -> u128 {
        self.v[i - 1].as_uint().unwrap()
    }
    fn ms(self, i: usize) -> u64 {
        self.amount(i) as u64
    }
    fn byte(self, i: usize) -> u8 {
        self.amount(i) as u8
    }
    fn id(self, i: usize) -> B32 {
        self.v[i - 1].as_b32().unwrap()
    }
    fn list(self, i: usize) -> &'a [Value] {
        self.v[i - 1].as_list().unwrap()
    }
    fn row(self, i: usize) -> Body<'a> {
        Self::new(&self.v[i - 1])
    }
}

fn work(s: &dyn StateView, w: &B32) -> Result<Work, Fail> {
    let value = typed::get::<Work, _>(s, &keys::work(w))?;
    require(value.status != 0, 0x1002, 1)?;
    Ok(value)
}

fn owner(s: &dyn StateView, wallet: &B32) -> Result<B32, Fail> {
    let Some(addr) = word_address(wallet) else { return Ok(*wallet) };
    Ok(money::bound_to(s, &addr)?.unwrap_or(*wallet))
}

fn recipient(s: &dyn StateView, b: Body<'_>, field: usize) -> Result<(B32, B32), Fail> {
    let recipient = b.id(field + 1);
    let f = field as u32 + 1;
    let p = if b.byte(field) == 2 {
        let a = word_address(&recipient).ok_or(Fail::field(0x3403, f))?;
        money::bound_to(s, &a)?.ok_or(Fail::field(0x3403, f))?
    } else {
        recipient
    };
    let account = typed::get::<Principal, _>(s, &keys::principal(&p))?;
    require(matches!(account.kind, 1 | 2) && account.counts_as_active(), 0x100f, f)?;
    let wallet = if b.byte(field) == 2 { recipient } else { address_word(&account.anchor) };
    require(owner(s, &wallet)? == p, 0x3403, f)?;
    Ok((p, wallet))
}

struct Action<'a, 'b> {
    cx: &'a Cx<'b>,
    w: B32,
    code: u16,
    now: u64,
    body: Body<'a>,
}
impl Action<'_, '_> {
    fn auth(&self, s: &mut dyn StateWrite, who: Who, f: u32) -> Result<(), Fail> {
        authorize(s, self.cx, &self.w, who, self.code, self.body.raw, f)
    }
    #[allow(clippy::too_many_arguments)]
    fn event(
        &self,
        s: &mut dyn StateWrite,
        c: u8,
        serial: u64,
        kind: u8,
        a: &B32,
        b: &B32,
        n: u64,
        v: u128,
    ) -> Result<(), Fail> {
        let k = keys::unit(&self.w, c, serial);
        if serial != 0 && exists(s, &k)? {
            let mut u = typed::get::<Unit, _>(s, &k)?;
            u.history_root = nft::event_root(&u.history_root, kind, self.now, self.cx.tx_id, a, b, n, v);
            typed::put(s, &k, &u)?;
        } else {
            let mut item = work(s, &self.w)?;
            item.provenance_root = nft::event_root(&item.provenance_root, kind, self.now, self.cx.tx_id, a, b, n, v);
            typed::put(s, &keys::work(&self.w), &item)?;
        }
        Ok(())
    }
    fn note(&self, s: &mut dyn StateWrite, kind: u8, a: &B32, b: &B32, n: u64, v: u128) -> Result<(), Fail> {
        self.event(s, 0, 0, kind, a, b, n, v)
    }
    fn on(&self, s: &mut dyn StateWrite, t: &Target, kind: u8, a: &B32, b: &B32, v: u128) -> Result<(), Fail> {
        self.event(s, t.c, t.serial, kind, a, b, nft::class_quantity(t.c, t.q), v)
    }
}

pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    cx.meter.add(chain_tx::beyond::court::execution_extra(code, body).0)?;
    let b = Body::new(body);
    let w = b.id(1);
    let item = work(s, &w)?;
    let a = Action { cx, w, code, now: cx.block.time_ms, body: b };
    require(matches!(code, 0x1843 | 0x184b) || item.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
    if code == 0x1840 {
        return a.declare(s, item);
    }
    require(item.status == Work::OPEN, 0x3410, 1)?;
    let r = effective(s, &w, a.now)?.ok_or(Fail::field(0x3840, 1))?;
    match code {
        0x1841 => a.narrow(s, r),
        0x1842 | 0x184a => a.stop(s, &r),
        0x1843 => a.release(s, r),
        0x1844 => a.recover(s, &r),
        0x1845 => a.take(s, &r),
        0x1846 => a.pause(s, r),
        0x1847 => a.pay(s, &r),
        0x1848 => a.finding(s, &r),
        0x1849 => a.revoke(s, &r),
        0x184b => a.clear(s),
        _ => Err(ExecError::unsupported_op(code).into()),
    }
}
