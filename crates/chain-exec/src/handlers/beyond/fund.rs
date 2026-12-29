//! Account custody. Every movement changes the native balance and the
//! gross counters in the same transaction overlay. A payout must use
//! the currency active at execution.
use super::{authority, court, machine, roles};
use crate::{
    error::{ExecError, Fail},
    handlers::{market, nft, Cx},
    heirs, money,
    typed::{self, Collection, Covenant, NftClass, Principal, Unit, Work},
};
use chain_econ::arith::mul_div;
use chain_state::{
    keys::{self, HolderKind},
    records::exists,
    state::{StateView, StateWrite},
};
use chain_tx::{
    codes::Reject,
    hash::{address_word, word_address, B32, ZERO32},
    ids,
    schema::Value,
};
mod records;
use records::*;
mod accounts;
pub use accounts::*;
mod limits;
pub use limits::*;
mod escrows;
pub use escrows::refund_pay;
mod orders;
mod sales;
pub use sales::*;

const ACCOUNT: u16 = 0x1b40;
const ESCROW: u16 = 0x1b41;
const ORDER: u16 = 0x1b43;
const ORDERED: u16 = 1;
const REDEEM: u16 = 4;
const DRAW: u16 = 8;
const COURT: u16 = 16;
const REVOKE: u16 = 64;
const OPEN: u8 = 1;
const SETTLED: u8 = 2;
const REFUNDING: u8 = 3;
const UNITS: u8 = 1;
const STAKES: u8 = 2;
const BOND: u8 = 3;
const NONE: u8 = 255;

fn need(ok: bool, code: u16, field: u32) -> Result<(), Fail> {
    if ok {
        Ok(())
    } else {
        Err(Fail::field(code, field))
    }
}
fn check(ok: bool, code: u16, field: u32, j: usize) -> Result<(), Fail> {
    if ok {
        Ok(())
    } else {
        Err(Reject::field(code, field, j as u32 + 1).into())
    }
}
fn plus(a: u128, b: u128) -> Result<u128, Fail> {
    a.checked_add(b).ok_or(Fail::field(0x1006, 0))
}
fn face(q: u64, w: u128) -> Result<u128, Fail> {
    w.checked_mul(q.into()).ok_or(Fail::field(0x1006, 0))
}
fn ratio(a: u128, b: u128, d: u128) -> Result<u128, Fail> {
    mul_div(a, b, d).ok_or(Fail::field(0x1006, 0))
}
fn id(w: &B32, i: u8) -> B32 {
    ids::derived_id(w, i.into(), ACCOUNT)
}
fn heir(s: &dyn StateView, p: &B32) -> Result<B32, Fail> {
    Ok(heirs::heir(s, p)?.0)
}
fn principal(s: &dyn StateView, p: &B32, f: u32) -> Result<B32, Fail> {
    let h = heir(s, p)?;
    let rec = typed::get::<Principal, _>(s, &keys::principal(&h))?;
    need(
        matches!(rec.status, Principal::ACTIVE | Principal::HELD)
            && matches!(rec.kind, Principal::PERSON | Principal::SHARED),
        0x100f,
        f,
    )?;
    Ok(h)
}
fn work(s: &dyn StateView, w: &B32) -> Result<Work, Fail> {
    let v = typed::get::<Work, _>(s, &keys::work(w))?;
    need(v.status != 0, 0x1002, 1)?;
    Ok(v)
}
fn class(s: &dyn StateView, w: &B32, c: u8, field: u32) -> Result<NftClass, Fail> {
    let cl = typed::get::<NftClass, _>(s, &keys::nft_class(w, c))?;
    need(cl.numbering != 0, 0x1002, field)?;
    Ok(cl)
}
fn home(cl: &NftClass, wr: &Work) -> B32 {
    if cl.pay_asset == ZERO32 {
        wr.birth_currency
    } else {
        cl.pay_asset
    }
}
fn power(s: &dyn StateView, w: &B32, n: u8, now: u64) -> Result<bool, Fail> {
    let wr = work(s, w)?;
    let cov = typed::get::<Covenant, _>(s, &keys::covenant(w))?;
    let coll = if wr.collection_id == ZERO32 {
        None
    } else {
        Some(typed::get::<Collection, _>(s, &keys::collection(&wr.collection_id))?)
    };
    Ok(nft::in_force(&cov, coll.as_ref(), n, now).is_some())
}
#[allow(clippy::too_many_arguments, reason = "The five event fields must match the provenance preimage.")]
fn event(s: &mut dyn StateWrite, cx: &Cx, w: &B32, kind: u8, a: &B32, b: &B32, n: u64, v: u128) -> Result<(), Fail> {
    let mut wr = work(s, w)?;
    wr.provenance_root = nft::event_root(&wr.provenance_root, kind, cx.block.time_ms, cx.tx_id, a, b, n, v);
    typed::put(s, &keys::work(w), &wr)?;
    Ok(())
}
fn state_matches(mask: u32, state: u8) -> bool {
    mask & (1u32.checked_shl(state.into()).unwrap_or(0)) != 0
}

#[derive(Clone, Copy)]
struct Args<'a>(&'a [Value]);
impl<'a> Args<'a> {
    fn new(v: &'a Value) -> Result<Self, Fail> {
        Ok(Self(v.as_struct().ok_or(Fail::field(0x010d, 0))?))
    }
    fn n(self, i: usize) -> u128 {
        self.0[i - 1].as_uint().unwrap_or_default()
    }
    fn u(self, i: usize) -> u8 {
        self.n(i) as u8
    }
    fn t(self, i: usize) -> u64 {
        self.n(i) as u64
    }
    fn w(self, i: usize) -> B32 {
        self.0[i - 1].as_b32().unwrap_or_default()
    }
    fn rows(self, i: usize) -> &'a [Value] {
        self.0[i - 1].as_list().unwrap_or_default()
    }
}

pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    if matches!(code, 0x1452 | 0x1454) {
        return crate::handlers::nft_rights::lien::ranked(s, cx, code, body);
    }
    let f = Args::new(body)?;
    let w = &f.w(1);
    let wr = work(s, w)?;
    let now = cx.block.time_ms;
    if let Some(field) = match code {
        0x1880 => Some(23),
        0x1884 => Some(27),
        0x188b => Some(8),
        _ => None,
    } {
        need(wr.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
        if wr.status == Work::DRAFT {
            need(heir(s, &wr.maker)? == cx.header.principal, 0x1004, 1)?;
            authority::own(body, field)?;
            if wr.accepted != 0 {
                typed::put(s, &keys::work(w), &Work { accepted: 0, ..wr.clone() })?;
            }
        } else {
            need(wr.status == Work::OPEN, 0x3410, 1)?;
            authority::authorize(s, cx, w, authority::Who::Holder(2), code, body, field)?;
            if code == 0x1884 && f.u(3) != BOND {
                need(power(s, w, 1, now)?, 0x3412, 1)?
            }
        }
    } else {
        need(wr.status == Work::OPEN, 0x3410, 1)?;
        // A retired work permits exits and refunds only. Claim checks the
        // class and mode before deciding whether the caller requests units.
        let exit_or_refund = matches!(code, 0x1883 | 0x188a) || code == 0x1889 && f.u(3) == REFUNDING;
        if !exit_or_refund {
            need(wr.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
        }
    }
    match code {
        0x1880 => accounts::open(s, cx, w, f, &wr),
        0x1881 => accounts::pay(s, cx, w, f),
        0x1882 => accounts::draw(s, cx, w, f),
        0x1883 => accounts::exit(s, cx, w, f),
        0x1884 => escrows::open(s, cx, w, f, &wr),
        0x1885 => escrows::subscribe(s, cx, w, f),
        0x1886 => escrows::meet(s, cx, w, f, body),
        0x1887 | 0x1888 => escrows::bond_or_draw(s, cx, w, f, code == 0x1887),
        0x1889 => escrows::settle(s, cx, w, f.u(2), f.u(3)),
        0x188a => escrows::claim(s, cx, w, f, &wr),
        0x188b => orders::place(s, cx, w, f),
        0x188c => orders::run(s, cx, w, f),
        0x188d => limits::consent(s, cx, w, f),
        0x188e => sales::open(s, cx, w, f),
        _ => Err(ExecError::unsupported_op(code).into()),
    }
}
