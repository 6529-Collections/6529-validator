//! Lien sales share the English auction book and buyer escrow. Only the
//! principal distribution differs. A pledge, never a listing lock, protects
//! the unit and the ordered ranks are read at the time of the payout.
use super::*;
use crate::{
    held_money,
    params::{Env, Params},
    signer::Signer,
    typed::{MakerOrders, Order, Split},
};
use chain_state::{
    queue::{self, Item},
    state::Overlay,
};
use chain_tx::market_ops;
use market::extended::{self, Auction};
mod auction;
mod rank;
pub(super) use auction::open;
pub use auction::{auction, auction_end};
pub use rank::*;

const HOLD: u16 = 0x1740;
const LOAN: u16 = 0x1753;
const CLOCK: u16 = 0x1b4d;
const LOAN_PRIOR_OWNER: u16 = 0x1b4f;
const SALE: u16 = 0x1b4c;
const DAY: u64 = 86_400_000;
fn k(f: u16, id: &B32) -> Key {
    keys::KeyBuilder::new(f).b32(id).build()
}
fn sk(w: &B32, c: u8, n: u64) -> Key {
    keys::KeyBuilder::new(0x1b48).b32(w).u8(c).u64(n).build()
}
fn stack(s: &dyn StateView, u: &Unit) -> Result<(Key, Stack), Fail> {
    let h = load::<LoanHold>(s, &k(HOLD, &u.lock_ref), 3)?;
    let key = sk(&h.work, h.class, h.serial);
    let v = read::<Stack>(s, &key)?.unwrap_or_else(|| Stack { ranks: vec![u.lock_ref], auction: ZERO32 });
    need(h.kind == 2 && h.quantity == 1 && v.ranks.first() == Some(&u.lock_ref), 0x1001, 3)?;
    Ok((key, v))
}
fn save_stack(s: &mut dyn StateWrite, key: &[u8], a: &Stack, u: &mut Unit) -> Result<(), Fail> {
    u.lock_ref = a.ranks.first().copied().unwrap_or_default();
    if u.lock_ref == ZERO32 {
        u.flags &= !8
    }
    if a.auction == ZERO32 && a.ranks.len() <= 1 {
        if exists(s, key)? {
            remove(s, key)?
        }
        Ok(())
    } else {
        write(s, key, a)
    }
}
/// A court can cut the last rank before a sale ends. Its empty stack
/// still belongs to the open sale until the Cured disposition is recorded.
pub fn sale_pending(s: &dyn StateView, w: &B32, c: u8, n: u64) -> Result<bool, Fail> {
    Ok(read::<Stack>(s, &sk(w, c, n))?.is_some_and(|a| a.auction != ZERO32))
}
pub fn sale_exists(s: &dyn StateView, id: &B32) -> Result<bool, Fail> {
    Ok(exists(s, &k(SALE, id))?)
}
/// Snapshot the lender order before a court removes any of the ranks.
pub fn lien_ranks(s: &dyn StateView, u: &Unit) -> Result<Vec<B32>, Fail> {
    if u.flags & 8 == 0 {
        return Ok(Vec::new());
    }
    Ok(stack(s, u)?.1.ranks)
}
pub fn lien_opened(s: &dyn StateView, id: &B32) -> Result<u64, Fail> {
    Ok(read::<LoanHold>(s, &k(HOLD, id))?.map_or(0, |h| h.made))
}
fn clock(s: &dyn StateView, id: &B32) -> Result<LoanClock, Fail> {
    Ok(read(s, &k(CLOCK, id))?.unwrap_or_default())
}
pub fn held_ms(s: &dyn StateView, id: &B32) -> Result<u64, Fail> {
    Ok(clock(s, id)?.held)
}
pub fn carried(s: &dyn StateView, id: &B32, wallet: &B32) -> Result<bool, Fail> {
    Ok(*wallet != ZERO32 && clock(s, id)?.carried == *wallet)
}
// Only the first transfer in a funded round changes the link from the
// previous funding receipt. Preserve it across later changes of holder,
// repayments and refinancings. The first round uses the clock's own field.
fn evidence(id: &B32, round: u32) -> Key {
    keys::KeyBuilder::new(LOAN_PRIOR_OWNER).b32(id).u32(round).build()
}
pub fn prior_owner(s: &dyn StateView, id: &B32, round: u32, owner: &B32) -> Result<bool, Fail> {
    let prior = match round {
        0 => return Ok(false),
        1 => clock(s, id)?.prior,
        _ => read::<B32>(s, &evidence(id, round))?.unwrap_or_default(),
    };
    Ok(*owner != ZERO32 && prior == *owner)
}
pub fn lien_stop_note(s: &mut dyn StateWrite, _cx: &Cx, u: &Unit, sign: u8, delta: u64) -> Result<(), Fail> {
    if u.flags & 8 == 0 || delta == 0 {
        return Ok(());
    }
    for id in stack(s, u)?.1.ranks {
        let Some(l) = read::<Loan>(s, &k(LOAN, &id))? else { continue };
        if matches!(l.status, 1..=3) {
            let mut t = clock(s, &id)?;
            t.held = if sign == 0 { t.held.saturating_add(delta) } else { t.held.saturating_sub(delta) };
            write(s, &k(CLOCK, &id), &t)?;
        }
    }
    Ok(())
}
fn erase(s: &mut dyn StateWrite, id: &B32) -> Result<(), Fail> {
    remove(s, &k(LOAN, id))?;
    remove(s, &k(HOLD, id))?;
    // Funding legs can still be claimed after settlement. Retain the
    // succession evidence for those claims, but retire the running clock.
    let key = k(CLOCK, id);
    if let Some(mut t) = read::<LoanClock>(s, &key)? {
        if t.carried == ZERO32 {
            remove(s, &key)?;
        } else {
            t.held = 0;
            t.unsold = 0;
            write(s, &key, &t)?;
        }
    }
    Ok(())
}
fn cut_event(u: &mut Unit, cx: &Cx, id: &B32, rank: usize, n: u128) {
    u.history_root = nft::event_root(
        &u.history_root,
        154,
        cx.block.time_ms,
        cx.tx_id,
        &cx.header.principal,
        id,
        (rank + 1) as u64,
        n,
    );
}
pub fn lien_cut(s: &mut dyn StateWrite, cx: &Cx, u: &mut Unit, id: &B32) -> Result<(), Fail> {
    if u.flags & 8 == 0 {
        return Ok(());
    }
    let (key, mut a) = stack(s, u)?;
    if let Some(i) = a.ranks.iter().position(|x| x == id) {
        a.ranks.remove(i);
        erase(s, id)?;
        cut_event(u, cx, id, i, 0);
        save_stack(s, &key, &a, u)?;
    }
    Ok(())
}
pub fn lien_carry(s: &mut dyn StateWrite, cx: &Cx, u: &mut Unit, to: &B32) -> Result<(), Fail> {
    if u.flags & 8 == 0 {
        return Ok(());
    }
    let (_, a) = stack(s, u)?;
    let p = wallet_owner(s, to)?;
    if a.auction != ZERO32 {
        let key = k(SALE, &a.auction);
        let mut sale = load::<Sale>(s, &key, 1)?;
        sale.pay_to = p;
        write(s, &key, &sale)?;
    }
    for id in a.ranks {
        let mut h = load::<LoanHold>(s, &k(HOLD, &id), 1)?;
        let mut t = clock(s, &id)?;
        let l = load::<Loan>(s, &k(LOAN, &id), 1)?;
        if l.round == 1 && t.prior == ZERO32 {
            t.prior = h.owner;
        } else if l.round > 1 {
            let key = evidence(&id, l.round);
            if read::<B32>(s, &key)?.is_none() {
                write(s, &key, &h.owner)?;
            }
        }
        t.carried = *to;
        write(s, &k(CLOCK, &id), &t)?;
        h.owner = p;
        write(s, &k(HOLD, &id), &h)?;
        need(u.holder == *to, 0x1001, 1)?;
        crate::handlers::nft_rights::lien::rebind(s, cx, &id, u)?;
    }
    Ok(())
}

pub(super) fn payout(s: &mut dyn StateWrite, cx: &Cx, u: &mut Unit, asset: &B32, n: u128) -> Result<u128, Fail> {
    if u.flags & 8 == 0 {
        return Ok(n);
    }
    let (key, mut a) = stack(s, u)?;
    if a.auction != ZERO32 {
        auction::release(s, cx, u, &a.auction, 5)?;
        a.auction = ZERO32;
    }
    pay_ranks(s, cx, u, asset, n, &key, a)
}
fn pay_ranks(
    s: &mut dyn StateWrite,
    cx: &Cx,
    u: &mut Unit,
    asset: &B32,
    mut n: u128,
    key: &[u8],
    mut a: Stack,
) -> Result<u128, Fail> {
    for (i, id) in a.ranks.drain(..).enumerate() {
        let h = load::<LoanHold>(s, &k(HOLD, &id), 3)?;
        let l = load::<Loan>(s, &k(LOAN, &id), 3)?;
        if matches!(l.status, 2 | 3) {
            let pay = if *asset == l.asset { n.min(l.repay) } else { 0 };
            if pay != 0 {
                let p = heir(s, &h.party)?;
                money::credit(s, HolderKind::Principal, &p, asset, pay)?;
                n -= pay;
            }
            if pay < l.repay {
                cut_event(u, cx, &id, i, pay);
            }
        }
        erase(s, &id)?;
    }
    a.auction = ZERO32;
    save_stack(s, key, &a, u)?;
    Ok(n)
}
pub fn release_sale(s: &mut dyn StateWrite, cx: &Cx, u: &mut Unit, id: &B32) -> Result<(), Fail> {
    let (key, mut a) = stack(s, u)?;
    if a.auction != ZERO32 {
        let v = load::<Sale>(s, &k(SALE, &a.auction), 1)?;
        if v.hold == *id || a.ranks.len() == 1 {
            auction::release(s, cx, u, &a.auction, 3)?;
            a.auction = ZERO32;
        }
    }
    a.ranks.retain(|x| x != id);
    save_stack(s, &key, &a, u)
}
pub fn prepare_take(s: &mut dyn StateWrite, cx: &Cx, u: &mut Unit, id: &B32) -> Result<(), Fail> {
    let (key, mut a) = stack(s, u)?;
    let n = a.ranks.iter().position(|p| p == id).ok_or(Fail::field(0x1002, 1))?;
    if a.auction != ZERO32 {
        let sale = load::<Sale>(s, &k(SALE, &a.auction), 1)?;
        need(sale.hold == ZERO32 || a.ranks[n + 1..].contains(&sale.hold), 0x389a, 1)?;
        auction::release(s, cx, u, &a.auction, 5)?;
        a.auction = ZERO32;
        save_stack(s, &key, &a, u)?;
    }
    let mut other_funded = false;
    for other in a.ranks.iter().filter(|other| *other != id) {
        let loan = load::<Loan>(s, &k(LOAN, other), 1)?;
        other_funded |= loan.status == 2 || loan.status == 3;
    }
    if other_funded {
        let t = clock(s, id)?;
        let l = load::<Loan>(s, &k(LOAN, id), 1)?;
        need(
            t.unsold >= l.call
                && cx.block.time_ms < t.unsold.saturating_add(t.held).saturating_add(l.window.min(30 * DAY)),
            0x389a,
            1,
        )?;
    }
    Ok(())
}
