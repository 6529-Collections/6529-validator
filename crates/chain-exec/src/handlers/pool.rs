//! Rule version 19's pools (P61 "Pools", the catalogue's F.4 with rule
//! version 7's money model): POOL_CREATE (0x1501), POOL_ADD_LIQUIDITY
//! (0x1502), POOL_REMOVE_LIQUIDITY (0x1503), POOL_SWAP (0x1504), and the
//! clearing step that settles a block's held swaps after TXS, right after
//! the market's (`clear`).
//!
//! A pool's reserves are `Balance[(23, poolId, asset)]`, its locked shares
//! `Balance[(24, poolId, lpAsset)]`, and its shares sit at addresses. Each
//! type is the signing wallet's own, at principal zero: it moves that
//! wallet's balances and credits it. Inside a block a reserve's balance
//! also holds the block's held swaps' inputs, which `Pool.heldA` and
//! `heldB` count; a reserve is its balance less that count.
//!
//! | Operation | Check, in order | Code | Detail |
//! | --- | --- | --- | --- |
//! | POOL_CREATE | both Assets exist | 0x1002 | 1 or 2 |
//! | POOL_CREATE | each poolable: kind 1 (the currency in force), 2 or 3, no test asset | 0x3501 | 1 or 2 |
//! | POOL_CREATE | no pool of the pair at the fee | 0x1003 | 1 |
//! | POOL_CREATE | `isqrt(amountA x amountB)` above `minLiquidity` | 0x3503 | 3 |
//! | POOL_CREATE | the wallet's balances cover both amounts | 0x1007 | 3 or 4 |
//! | POOL_CREATE | the create fee (rule F; skipped at 0) | 0x1007 | 0 |
//! | POOL_ADD_LIQUIDITY | the pool exists; no test pool | 0x1002; 0x3505 | 1 |
//! | POOL_ADD_LIQUIDITY | both reserves above 0 | 0x3503 | 1 |
//! | POOL_ADD_LIQUIDITY | both parts of the deposit above 0 | 0x3503 | 2 |
//! | POOL_ADD_LIQUIDITY | `shares` at most 2.1e28; at least `minShares` | 0x1008; 0x3502 | 0; 4 |
//! | POOL_ADD_LIQUIDITY | each side's balance and `issued` at most 2.1e28 | 0x1008 | 0 |
//! | POOL_ADD_LIQUIDITY | the wallet's balances cover the deposit | 0x1007 | 2 or 3 |
//! | POOL_REMOVE_LIQUIDITY | the pool exists | 0x1002 | 1 |
//! | POOL_REMOVE_LIQUIDITY | the wallet's shares cover `shares` | 0x1007 | 2 |
//! | POOL_REMOVE_LIQUIDITY | not both outputs 0 | 0x3503 | 2 |
//! | POOL_REMOVE_LIQUIDITY | each output at least its minimum | 0x3502 | 3 or 4 |
//! | POOL_SWAP | the pool exists; no test pool | 0x1002; 0x3505 | 1 |
//! | POOL_SWAP | `assetIn` one of the pool's | 0x3504 | 2 |
//! | POOL_SWAP | both reserves above 0 | 0x3503 | 1 |
//! | POOL_SWAP | no swap of the wallet held in the pool in the block | 0x3506 | 1 |
//! | POOL_SWAP | the wallet's balance covers `amountIn`; the side's balance at most 2.1e28 | 0x1007; 0x1008 | 3; 0 |
//!
//! The fee reservation has already left whichever balance paid it, so a
//! wallet's balance as a handler reads it is after the reservation.
//!
//! **Arithmetic.** Exact integers; every product of two amounts goes
//! through a 256-bit intermediate (`mul_div`, `wide`), and every amount
//! stored or moved is at most 2.1e28.
//!
//! **Work.** Each operation's opWork holds every read its handler makes,
//! and POOL_SWAP's the clearing step's for its swap (chain-tx
//! `work::pool`), so nothing is added as it goes. POOL_SWAP prepays the
//! one Balance its clearing step may make new.

mod reads_local;

use std::collections::BTreeSet;

use chain_econ::arith::mul_div;
use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::asset_ops as ao;
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{address_word, word_address, Abi, B32, ZERO32};
use chain_tx::ids;
use chain_tx::ops::code;
use chain_tx::pool_ops::{self as po, side, state, PoolAddLiquidity, PoolCreate, PoolRemoveLiquidity, PoolSwap, BPS};

use super::asset::{self, is_test_asset};
use super::Cx;
use crate::error::{ExecError, Fail};
use crate::money;
use crate::numbers;
use crate::params::{Block, Params};
use crate::signer::Signer;
use crate::typed::{self, Asset, Pool, PoolPair, Swap, SwapList, SwapListAt};

/// A pool's reserves' holder kind, the holder its poolId.
pub const RESERVE: HolderKind = HolderKind::PoolReserve;
/// A pool's locked shares' holder kind, the holder its poolId.
pub const LOCKED: HolderKind = HolderKind::PoolLocked;

fn invariant(why: &'static str) -> ExecError {
    ExecError::Invariant(why)
}

/// The full 256-bit product of two u128, as (high, low).
fn wide(a: u128, b: u128) -> (u128, u128) {
    const M: u128 = u64::MAX as u128;
    let (a1, a0) = (a >> 64, a & M);
    let (b1, b0) = (b >> 64, b & M);
    let (p00, p01, p10, p11) = (a0 * b0, a0 * b1, a1 * b0, a1 * b1);
    let mid = (p00 >> 64) + (p01 & M) + (p10 & M);
    ((p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64)), (p00 & M) | (mid << 64))
}

/// The largest `r` with `r x r <= a x b`, the product in 256 bits: a
/// binary search on `floor(a x b / r) >= r`, which holds exactly when
/// `r x r <= a x b`. Both factors are at most 2.1e28, so `r` is below 2^95.
pub fn isqrt_product(a: u128, b: u128) -> u128 {
    let fits = |r: u128| r == 0 || mul_div(a, b, r).is_none_or(|q| q >= r);
    let (mut lo, mut hi) = (0u128, 1u128 << 96);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if fits(mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

/// A wallet's balance of `asset`.
fn balance<V: StateView + ?Sized>(view: &V, w: &[u8; 20], asset: &B32) -> Result<u128, ExecError> {
    asset::balance(view, w, asset)
}

/// A reserve's Balance record, held inputs included.
fn side_balance<V: StateView + ?Sized>(view: &V, pool_id: &B32, asset: &B32) -> Result<u128, ExecError> {
    money::balance(view, RESERVE, pool_id, asset)
}

/// x and y: each side's balance less what the block holds.
pub fn reserves<V: StateView + ?Sized>(view: &V, pool_id: &B32, p: &Pool) -> Result<(u128, u128), ExecError> {
    let x = side_balance(view, pool_id, &p.asset_a)?.checked_sub(p.held_a).ok_or(invariant("held past a reserve"))?;
    let y = side_balance(view, pool_id, &p.asset_b)?.checked_sub(p.held_b).ok_or(invariant("held past a reserve"))?;
    Ok((x, y))
}

/// `Pool[pool_id]`, or 0x1002 naming field 1 when there is none.
fn existing<V: StateView + ?Sized>(view: &V, pool_id: &B32) -> Result<Pool, Fail> {
    let k = keys::pool(pool_id);
    if !records::exists(view, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    Ok(typed::get::<Pool, _>(view, &k)?)
}

/// Rule X for a pool: its share is a test asset.
pub fn is_test_pool<V: StateView + ?Sized>(view: &V, p: &Pool) -> Result<bool, ExecError> {
    let a = typed::get::<Asset, _>(view, &keys::asset(&p.lp_asset))?;
    is_test_asset(view, &p.lp_asset, &a)
}

/// A retired currency: $fake6529 once the currency in force is not it.
fn retired(cur: &B32) -> Option<B32> {
    let fake = ids::asset_fake6529();
    (*cur != fake).then_some(fake)
}

/// A signer step 5 or 9 refuses for this operation, which stops the block.
fn unexpected(op: u16) -> Fail {
    Fail::Stop(ExecError::Unsupported { what: "a signer step 5 refuses for a pool's operation", code: op })
}

fn wallet(cx: &Cx<'_>, op: u16) -> Result<[u8; 20], Fail> {
    match cx.signer {
        Signer::PreIdentity { address } => Ok(*address),
        _ => Err(unexpected(op)),
    }
}

/// Moves `amount` of `asset` from wallet `w` into a pool's reserve.
fn deposit(s: &mut dyn StateWrite, w: &[u8; 20], pool_id: &B32, asset: &B32, amount: u128) -> Result<(), ExecError> {
    money::debit(s, HolderKind::Address, &address_word(w), asset, amount)?;
    money::credit(s, RESERVE, pool_id, asset, amount)
}

/// Moves `amount` of `asset` from a pool's reserve to address word `to`,
/// which takes its ADDRESS number at its first credit. Nothing at 0.
fn pay(
    s: &mut dyn StateWrite,
    pool_id: &B32,
    to: &B32,
    asset: &B32,
    amount: u128,
    height: u64,
) -> Result<(), ExecError> {
    if amount == 0 {
        return Ok(());
    }
    let w = word_address(to).ok_or(invariant("a pool's payee is not an address"))?;
    money::debit(s, RESERVE, pool_id, asset, amount)?;
    money::credit_unbound(s, &w, asset, amount, height)
}

/// POOL_CREATE's check 2 for one asset: kind 1 only as the currency in
/// force, $fake6529 included while it is; kinds 2 and 3; and no test asset.
fn poolable<V: StateView + ?Sized>(view: &V, id: &B32, cur: &B32, field: u32) -> Result<(), Fail> {
    let a = typed::get::<Asset, _>(view, &keys::asset(id))?;
    let ok = match a.kind {
        ao::kind::NATIVE => *id == *cur,
        ao::kind::TEMPLATE | ao::kind::WRAPPED => true,
        _ => false,
    };
    if !ok || is_test_asset(view, id, &a)? {
        return Err(Fail::field(codes::ASSET_NOT_POOLABLE, field));
    }
    Ok(())
}

/// POOL_CREATE.
pub fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PoolCreate) -> Result<(), Fail> {
    let mut reads = reads_local::Reads::new(s);
    let s: &mut dyn StateWrite = &mut reads;
    let w = wallet(cx, code::POOL_CREATE)?;
    let cur = cx.params.currency_asset;
    for (f, id) in [(1, &o.asset_a), (2, &o.asset_b)] {
        if !records::exists(&*s, &keys::asset(id))? {
            return Err(Fail::field(codes::NOT_FOUND, f));
        }
    }
    for (f, id) in [(1, &o.asset_a), (2, &o.asset_b)] {
        poolable(&*s, id, &cur, f)?;
    }
    if records::exists(&*s, &keys::pool_pair(&o.asset_a, &o.asset_b, o.fee_bps))? {
        return Err(Fail::field(codes::ALREADY_EXISTS, 1));
    }
    let lock = u128::from(cx.params.min_liquidity);
    let shares = isqrt_product(o.amount_a, o.amount_b);
    if shares <= lock {
        return Err(Fail::field(codes::LIQUIDITY_TOO_LOW, 3));
    }
    for (f, id, x) in [(3, &o.asset_a, o.amount_a), (4, &o.asset_b, o.amount_b)] {
        if balance(&*s, &w, id)? < x {
            return Err(Fail::field(codes::INSUFFICIENT_BALANCE, f));
        }
    }
    // Rule F: the last check, before any write, after the fee reservation
    // and after the amount in the currency the handler takes.
    let fee = cx.params.pool_create_fee;
    if fee > 0 {
        let spent: u128 = [(&o.asset_a, o.amount_a), (&o.asset_b, o.amount_b)]
            .iter()
            .filter(|(id, _)| **id == cur)
            .map(|(_, x)| *x)
            .sum();
        let need = spent.checked_add(fee).ok_or(invariant("a create fee past 2^128"))?;
        if balance(&*s, &w, &cur)? < need {
            return Err(Fail::Rule(Reject::new(codes::INSUFFICIENT_BALANCE)));
        }
        money::debit(s, HolderKind::Address, &address_word(&w), &cur, fee)?;
        crate::fees::pool_add(s, &cur, fee)?;
    }
    let pool_id = po::pool_id(cx.tx_id);
    let lp = po::lp_asset(&pool_id);
    let pool = Pool {
        asset_a: o.asset_a,
        asset_b: o.asset_b,
        lp_asset: lp,
        fee_bps: o.fee_bps,
        pool_version: 1,
        held_a: 0,
        held_b: 0,
    };
    typed::put(s, &keys::pool(&pool_id), &pool)?;
    typed::put(s, &keys::pool_pair(&o.asset_a, &o.asset_b, o.fee_bps), &PoolPair { pool_id })?;
    let share = Asset {
        kind: ao::kind::LP,
        decimals: 18,
        cap: cx.params.max_amount,
        issued: shares,
        burned: 0,
        controller: pool_id,
        symbol: "LP".into(),
    };
    typed::put(s, &keys::asset(&lp), &share)?;
    numbers::assign(s, numbers::kind::ASSET, &ZERO32, &lp, cx.block.height)?;
    deposit(s, &w, &pool_id, &o.asset_a, o.amount_a)?;
    deposit(s, &w, &pool_id, &o.asset_b, o.amount_b)?;
    money::credit(s, LOCKED, &pool_id, &lp, lock)?;
    money::credit_unbound(s, &w, &lp, shares - lock, cx.block.height)?;
    Ok(())
}

/// POOL_ADD_LIQUIDITY.
pub fn add(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PoolAddLiquidity) -> Result<(), Fail> {
    let mut reads = reads_local::Reads::new(s);
    let s: &mut dyn StateWrite = &mut reads;
    let w = wallet(cx, code::POOL_ADD_LIQUIDITY)?;
    let p = existing(&*s, &o.pool_id)?;
    if is_test_pool(&*s, &p)? {
        return Err(Fail::field(codes::TEST_POOL, 1));
    }
    let (x, y) = reserves(&*s, &o.pool_id, &p)?;
    if x == 0 || y == 0 {
        return Err(Fail::field(codes::LIQUIDITY_TOO_LOW, 1));
    }
    // b = floor(maxA x y / x) in 256 bits: past 2^128 it is above maxB.
    let (da, db) = match mul_div(o.max_a, y, x) {
        Some(b) if b <= o.max_b => (o.max_a, b),
        _ => (mul_div(o.max_b, x, y).ok_or(invariant("a deposit past 2^128"))?, o.max_b),
    };
    if da == 0 || db == 0 {
        return Err(Fail::field(codes::LIQUIDITY_TOO_LOW, 2));
    }
    let share = typed::get::<Asset, _>(&*s, &keys::asset(&p.lp_asset))?;
    let total = share.issued;
    let shares = match (mul_div(da, total, x), mul_div(db, total, y)) {
        (Some(u), Some(v)) => u.min(v),
        (Some(u), None) | (None, Some(u)) => u,
        (None, None) => u128::MAX,
    };
    let max = cx.params.max_amount;
    if shares > max {
        return Err(Fail::Rule(Reject::new(codes::ARITHMETIC)));
    }
    if shares < o.min_shares {
        return Err(Fail::field(codes::SLIPPAGE, 4));
    }
    let over = |b: u128, d: u128| b.checked_add(d).is_none_or(|t| t > max);
    if over(side_balance(&*s, &o.pool_id, &p.asset_a)?, da)
        || over(side_balance(&*s, &o.pool_id, &p.asset_b)?, db)
        || over(total, shares)
    {
        return Err(Fail::Rule(Reject::new(codes::ARITHMETIC)));
    }
    for (f, id, v) in [(2, &p.asset_a, da), (3, &p.asset_b, db)] {
        if balance(&*s, &w, id)? < v {
            return Err(Fail::field(codes::INSUFFICIENT_BALANCE, f));
        }
    }
    deposit(s, &w, &o.pool_id, &p.asset_a, da)?;
    deposit(s, &w, &o.pool_id, &p.asset_b, db)?;
    typed::put(s, &keys::asset(&p.lp_asset), &Asset { issued: total + shares, ..share })?;
    money::credit_unbound(s, &w, &p.lp_asset, shares, cx.block.height)?;
    Ok(())
}

/// POOL_REMOVE_LIQUIDITY. No test-pool check: a test pool pays its
/// providers out.
pub fn remove(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PoolRemoveLiquidity) -> Result<(), Fail> {
    let mut reads = reads_local::Reads::new(s);
    let s: &mut dyn StateWrite = &mut reads;
    let w = wallet(cx, code::POOL_REMOVE_LIQUIDITY)?;
    let p = existing(&*s, &o.pool_id)?;
    if balance(&*s, &w, &p.lp_asset)? < o.shares {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2));
    }
    let share = typed::get::<Asset, _>(&*s, &keys::asset(&p.lp_asset))?;
    let total = share.issued;
    let gone = retired(&cx.params.currency_asset);
    // A retired side pays 0, and its reserve is neither read nor written
    // (check 3); the other side's reserve less what the block holds pays
    // the provider's part. s <= S, so each output is at most its reserve.
    let out = |id: &B32, held: u128| -> Result<u128, ExecError> {
        if Some(*id) == gone {
            return Ok(0);
        }
        let r = side_balance(&*s, &o.pool_id, id)?.checked_sub(held).ok_or(invariant("held past a reserve"))?;
        mul_div(o.shares, r, total).ok_or(invariant("a withdrawal past its reserve"))
    };
    let (out_a, out_b) = (out(&p.asset_a, p.held_a)?, out(&p.asset_b, p.held_b)?);
    if out_a == 0 && out_b == 0 {
        return Err(Fail::field(codes::LIQUIDITY_TOO_LOW, 2));
    }
    if out_a < o.min_a {
        return Err(Fail::field(codes::SLIPPAGE, 3));
    }
    if out_b < o.min_b {
        return Err(Fail::field(codes::SLIPPAGE, 4));
    }
    let to = address_word(&w);
    pay(s, &o.pool_id, &to, &p.asset_a, out_a, cx.block.height)?;
    pay(s, &o.pool_id, &to, &p.asset_b, out_b, cx.block.height)?;
    money::debit(s, HolderKind::Address, &to, &p.lp_asset, o.shares)?;
    typed::put(s, &keys::asset(&p.lp_asset), &Asset { issued: total - o.shares, ..share })?;
    Ok(())
}

/// POOL_SWAP: the swap is held, and the block's clearing step settles it.
pub fn swap(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PoolSwap) -> Result<(), Fail> {
    let mut reads = reads_local::Reads::new(s);
    let s: &mut dyn StateWrite = &mut reads;
    let w = wallet(cx, code::POOL_SWAP)?;
    let mut p = existing(&*s, &o.pool_id)?;
    if is_test_pool(&*s, &p)? {
        return Err(Fail::field(codes::TEST_POOL, 1));
    }
    let (side, asset_out) = if o.asset_in == p.asset_a {
        (side::A, p.asset_b)
    } else if o.asset_in == p.asset_b {
        (side::B, p.asset_a)
    } else {
        return Err(Fail::field(codes::ASSET_NOT_IN_POOL, 2));
    };
    let (x, y) = reserves(&*s, &o.pool_id, &p)?;
    if x == 0 || y == 0 {
        return Err(Fail::field(codes::LIQUIDITY_TOO_LOW, 1));
    }
    let trader = address_word(&w);
    let height = cx.block.height;
    let sk = keys::swap(&o.pool_id, &trader);
    if records::exists(&*s, &sk)? && typed::get::<Swap, _>(&*s, &sk)?.height == height {
        return Err(Fail::field(codes::SWAP_HELD, 1));
    }
    let have = balance(&*s, &w, &o.asset_in)?;
    if have < o.amount_in {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 3));
    }
    let side_now = side_balance(&*s, &o.pool_id, &o.asset_in)?;
    if side_now.checked_add(o.amount_in).is_none_or(|t| t > cx.params.max_amount) {
        return Err(Fail::Rule(Reject::new(codes::ARITHMETIC)));
    }
    // The one Balance the step may make new: the output where the wallet
    // holds none, or the input back where the swap sells all it holds
    // (`pools.swap_prepay`).
    if balance(&*s, &w, &asset_out)? == 0 || have == o.amount_in {
        cx.meter.prepay(chain_tx::work::asset::BALANCE_BYTES)?;
    }
    deposit(s, &w, &o.pool_id, &o.asset_in, o.amount_in)?;
    if side == side::A {
        p.held_a += o.amount_in;
    } else {
        p.held_b += o.amount_in;
    }
    typed::put(s, &keys::pool(&o.pool_id), &p)?;
    let held = Swap { height, side, amount_in: o.amount_in, min_out: o.min_out, out: 0, state: state::HELD };
    typed::put(s, &sk, &held)?;
    let mut list = typed::get::<SwapList, _>(&*s, &keys::swap_list())?;
    if list.height != height {
        list = SwapList { height, count: 0 };
    }
    typed::put(s, &keys::swap_list_at(list.count), &SwapListAt { pool_id: o.pool_id, trader })?;
    list.count = list.count.checked_add(1).ok_or(invariant("a block's swaps past 2^32"))?;
    typed::put(s, &keys::swap_list(), &list)?;
    Ok(())
}

/// One pool's sums and rate: x, y, g and the taken inputs a and b.
#[derive(Clone, Copy)]
struct Book {
    x: u128,
    y: u128,
    g: u128,
}

impl Book {
    /// What a swap of `amount_in` on `side` gets at (a, b):
    /// `floor(a_i g Y / (X 10,000))` or `floor(b_j g X / (Y 10,000))`.
    fn out(&self, side_: u8, amount_in: u128, a: u128, b: u128) -> Result<u128, ExecError> {
        let big_x = BPS * self.x + self.g * a;
        let big_y = BPS * self.y + self.g * b;
        let (num, den) = if side_ == side::A { (big_y, big_x) } else { (big_x, big_y) };
        mul_div(amount_in * self.g, num, den * BPS).ok_or(invariant("a swap's output past 2^128"))
    }

    /// Whether a swap passes at (a, b): its output there is at least its
    /// minimum, which is `a_i g Y >= minOut X 10,000` for an integer
    /// minimum.
    fn passes(&self, sw: &Swap, a: u128, b: u128) -> Result<bool, ExecError> {
        Ok(self.out(sw.side, sw.amount_in, a, b)? >= sw.min_out)
    }
}

/// A swap's draw in its block: `H("6529.SwapDraw.v1", mix, poolId,
/// trader)`, `mix` the block's RANDAO mix after its reveal (4.5). The last
/// of the order's tie-breaks, so no address is preferred.
pub fn draw(mix: &B32, pool_id: &B32, trader: &B32) -> B32 {
    Abi::tagged("6529.SwapDraw.v1").bytes32(mix).bytes32(pool_id).bytes32(trader).hash()
}

/// A side's order: `minOut / amountIn` lowest first, by cross
/// multiplication in 256 bits; then the lower `amountIn`; then the lower
/// draw as a 32-byte big-endian value.
fn order(side_: &mut [(B32, Swap)], mix: &B32, pool_id: &B32) {
    side_.sort_by(|(tu, u), (tv, v)| {
        wide(u.min_out, v.amount_in)
            .cmp(&wide(v.min_out, u.amount_in))
            .then(u.amount_in.cmp(&v.amount_in))
            .then_with(|| draw(mix, pool_id, tu).cmp(&draw(mix, pool_id, tv)))
    });
}

/// Point 3 of the step: which swaps are taken, from none, in four passes
/// (assetA, assetB, assetA, assetB), in the block whose mix is `mix`, in
/// pool `pool_id`. Returns the taken traders and the sums (a, b).
fn choose(
    book: &Book,
    swaps: &[(B32, Swap)],
    mix: &B32,
    pool_id: &B32,
) -> Result<(BTreeSet<B32>, u128, u128), ExecError> {
    let mut sides = [Vec::new(), Vec::new()];
    for (t, sw) in swaps {
        sides[usize::from(sw.side == side::B)].push((*t, sw.clone()));
    }
    for s in &mut sides {
        order(s, mix, pool_id);
    }
    let mut taken = BTreeSet::new();
    let (mut a, mut b) = (0u128, 0u128);
    // Each side's taken swap of the greatest ratio: the latest in its
    // order.
    let mut top: [Option<usize>; 2] = [None, None];
    for k in [0usize, 1, 0, 1] {
        for i in 0..sides[k].len() {
            let (t, sw) = &sides[k][i];
            if taken.contains(t) {
                continue;
            }
            let (na, nb) = if k == 0 { (a + sw.amount_in, b) } else { (a, b + sw.amount_in) };
            if !book.passes(sw, na, nb)? {
                continue;
            }
            if let Some(hi) = top[k].filter(|hi| *hi > i) {
                if !book.passes(&sides[k][hi].1, na, nb)? {
                    continue;
                }
            }
            taken.insert(*t);
            (a, b) = (na, nb);
            top[k] = Some(top[k].map_or(i, |hi| hi.max(i)));
        }
    }
    Ok((taken, a, b))
}

/// The clearing step in a block (5.1, after TXS, right after the market's
/// clearing step): under a rule set that runs pools, `clearing_step` at the
/// block's height. A rule set with no pools reads nothing here.
pub fn clear(s: &mut dyn StateWrite, params: &Params, block: &Block, mix: &B32) -> Result<(), ExecError> {
    if !params.pools() {
        return Ok(());
    }
    clearing_step(s, block.height, mix)
}

/// The clearing step: settles the block's held swaps, pool by pool in the
/// order of each pool's first entry, at one price a pool. `mix` is the
/// block's RANDAO mix after its reveal, which the order's last tie-break
/// reads. A broken invariant, `x' y' < x y`, stops the node before any
/// write of that pool: no state a transaction makes reaches it.
pub fn clearing_step(s: &mut dyn StateWrite, height: u64, mix: &B32) -> Result<(), ExecError> {
    let list = typed::get::<SwapList, _>(&*s, &keys::swap_list())?;
    if list.height != height || list.count == 0 {
        return Ok(());
    }
    // Keep first appearance order and the order in which each pool held its swaps.
    // No rescan of all orders per pool. The tree serves as an index, never a draw.
    let mut positions = std::collections::BTreeMap::<B32, usize>::new();
    let mut pools = Vec::<(B32, Vec<B32>)>::new();
    for i in 0..list.count {
        let position = reads_local::Reads::new(s);
        let e = typed::get_present::<SwapListAt, _>(&position, &keys::swap_list_at(i), "a held swap's place")?;
        let pos = *positions.entry(e.pool_id).or_insert_with(|| {
            let pos = pools.len();
            pools.push((e.pool_id, Vec::new()));
            pos
        });
        pools[pos].1.push(e.trader);
    }
    for (pid, traders) in pools {
        let mut reads = reads_local::Reads::new(s);
        let s: &mut dyn StateWrite = &mut reads;
        let mut p = typed::get_present::<Pool, _>(&*s, &keys::pool(&pid), "a held swap's pool")?;
        let (x, y) = reserves(&*s, &pid, &p)?;
        let book = Book { x, y, g: BPS - u128::from(p.fee_bps) };
        let mut mine = Vec::with_capacity(traders.len());
        for t in traders {
            mine.push((t, typed::get_present::<Swap, _>(&*s, &keys::swap(&pid, &t), "a held swap")?));
        }
        let (taken, a, b) = choose(&book, &mine, mix, &pid)?;
        let mut outs = Vec::with_capacity(mine.len());
        let (mut out_a, mut out_b) = (0u128, 0u128);
        for (t, sw) in &mine {
            let o = if taken.contains(t) { book.out(sw.side, sw.amount_in, a, b)? } else { 0 };
            if sw.side == side::A {
                out_b += o;
            } else {
                out_a += o;
            }
            outs.push(o);
        }
        // x' y' >= x y, before any write: floor(x' y' / y) >= x exactly
        // when x' y' >= x y, and past 2^128 it is.
        let x2 = (x + a).checked_sub(out_a).ok_or(invariant("a clearing step past its reserve"))?;
        let y2 = (y + b).checked_sub(out_b).ok_or(invariant("a clearing step past its reserve"))?;
        if mul_div(x2, y2, y).is_some_and(|q| q < x) {
            return Err(invariant("a clearing step lowered x y (0xF001)"));
        }
        for ((t, mut sw), o) in mine.into_iter().zip(outs) {
            let (asset_in, asset_out) =
                if sw.side == side::A { (p.asset_a, p.asset_b) } else { (p.asset_b, p.asset_a) };
            if taken.contains(&t) {
                pay(s, &pid, &t, &asset_out, o, height)?;
                (sw.out, sw.state) = (o, state::CLEARED);
            } else {
                pay(s, &pid, &t, &asset_in, sw.amount_in, height)?;
                (sw.out, sw.state) = (0, state::RETURNED);
            }
            typed::put(s, &keys::swap(&pid, &t), &sw)?;
        }
        (p.held_a, p.held_b) = (0, 0);
        typed::put(s, &keys::pool(&pid), &p)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod vectors;

#[cfg(test)]
mod two_round_controls {
    use super::*;
    fn compare(orders: &[(u8, u128, u128)], accepted: &[u8], sums: (u128, u128), reserves: (u128, u128)) {
        let book = Book { x: 1000, y: 1000, g: 9970 };
        let mut rows: Vec<_> = orders
            .iter()
            .enumerate()
            .map(|(i, &(side, amount_in, min_out))| {
                ([(i + 1) as u8; 32], Swap { height: 7, side, amount_in, min_out, out: 0, state: state::HELD })
            })
            .collect();
        for _ in 0..2 {
            let (chosen, a, b) = choose(&book, &rows, &[3; 32], &[4; 32]).unwrap();
            assert_eq!((a, b), sums);
            assert_eq!(chosen, accepted.iter().map(|&id| [id; 32]).collect::<BTreeSet<_>>());
            let (mut x, mut y) = (book.x + a, book.y + b);
            for (id, sw) in &rows {
                if chosen.contains(id) {
                    let out = book.out(sw.side, sw.amount_in, a, b).unwrap();
                    assert!(out >= sw.min_out);
                    if sw.side == side::A {
                        y -= out;
                    } else {
                        x -= out;
                    }
                }
            }
            assert_eq!((x, y), reserves);
            rows.reverse();
        }
    }
    #[test]
    fn no_fifth_pass() {
        // The fourth order would pass on an extra A pass. Return it.
        compare(
            &[
                (side::A, 110, 59),
                (side::A, 390, 263),
                (side::B, 570, 305),
                (side::A, 770, 620),
                (side::B, 640, 56),
                (side::B, 360, 433),
                (side::B, 380, 472),
            ],
            &[1, 2, 3, 5],
            (500, 1210),
            (682, 1477),
        );
    }
    #[test]
    fn lower_limit_retry_cannot_displace_a_higher_accepted_limit() {
        compare(
            &[
                (side::A, 330, 71),
                (side::A, 520, 567),
                (side::B, 420, 136),
                (side::A, 340, 200),
                (side::A, 770, 382),
                (side::B, 570, 647),
                (side::A, 50, 214),
            ],
            &[1, 3, 4],
            (670, 420),
            (1178, 853),
        );
    }
    #[test]
    fn same_limit_amount_uses_the_lowest_draw() {
        let book = Book { x: 1000, y: 1000, g: 9970 };
        let rows: Vec<_> = [1u8, 2]
            .into_iter()
            .map(|i| {
                ([i; 32], Swap { height: 7, side: side::A, amount_in: 400, min_out: 250, out: 0, state: state::HELD })
            })
            .collect();
        let (mix, pid) = ([3; 32], [4; 32]);
        let first = rows.iter().min_by_key(|(id, _)| draw(&mix, &pid, id)).unwrap().0;
        let (chosen, a, b) = choose(&book, &rows, &mix, &pid).unwrap();
        assert_eq!((a, b), (400, 0));
        assert_eq!(chosen, BTreeSet::from([first]));
    }
}
