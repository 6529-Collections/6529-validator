//! Rule version 14's 6529 NFT market (the catalogue's NF2, rewritten to
//! clear by a uniform-price batch auction per block, with rule version 7's
//! money model): ORDER_CREATE (0x140C), ORDER_CANCEL (0x140D), ORDER_FILL
//! (0x140E), the block's clearing step (`clear`) and the ORDER_END queue
//! item (`order_end`).
//!
//! **Who signs.** All three take principal zero: the holding wallet lists
//! and cancels, the buying wallet fills. A maker and a buyer are address
//! words (`nft::holder_of`); proceeds, the resale right and the PRIMARY
//! split pay addresses. Rule version 14 has no merges: `heir(x)` is x.
//!
//! **No standing right.** A stored SELL order locks its units in the
//! maker's own Holding or Unit; nothing moves them but the clearing step,
//! at or above the price the maker signed, or the maker's cancel. A fill
//! moves only the buyer's own `limit`, into an escrow the clearing step
//! empties in the same block. Orders signed off the chain are refused at
//! step 6.
//!
//! **The clearing step** runs after the block's last transaction (P61 5.1
//! step 4). Each fill names an order, whose item is a numbered unit, a
//! pooled class's public book, or a private order. Each item clears once:
//! bids by unit bid then the block's draw, asks by price then the draw;
//! down the rank each bid takes what is asked at or below its unit bid and
//! not yet taken, up to its units, and a bid that gets none is returned
//! whole; one price, the larger of the last delivering ask and the first
//! bid that gets none. No outcome reads a position in the block.
//!
//! | Operation | Check, in order | Code | Detail field |
//! | --- | --- | --- | --- |
//! | ORDER_CREATE | the work exists, not retired, OPEN | 0x1002, 0x3411, 0x3410 | 2 |
//! | ORDER_CREATE | the class exists | 0x1002 | 3 |
//! | ORDER_CREATE | the class's identity restriction has ended | 0x3418 | 3 |
//! | ORDER_CREATE | `payAsset` is the currency in force | 0x3409 | 8 |
//! | ORDER_CREATE | `tau < expiresMs`; `expiresMs - tau <= maxOrderMs` | 0x100E; 0x1006 | 10 |
//! | ORDER_CREATE | `serial` 0 iff pooled; a named unit exists, not burned | 0x341A; 0x1002, 0x341A | 4 |
//! | ORDER_CREATE | `bind` is rule M-B's value | 0x1001 | 13 |
//! | ORDER_CREATE | `taker` is not the signer | 0x3407 | 11 |
//! | ORDER_CREATE | `open < maxOpenOrdersPerMaker` | 0x1006 | 0 |
//! | ORDER_CREATE | pooled: no fill of the signer in the class's public book in this block | 0x3407 | 2 |
//! | ORDER_CREATE | the lock: free units cover it; the signer holds a numbered unit free of other locks | 0x3405 (5); 0x341A (4) | |
//! | ORDER_CANCEL | per entry: the signer is the maker, or the order is dead | 0x1004 | 1, the entry |
//! | ORDER_FILL | the order exists | 0x1002 | 1 |
//! | ORDER_FILL | the class's identity restriction has ended | 0x3418 | 1 |
//! | ORDER_FILL | the work not retired; `payAsset` the currency | 0x3411; 0x3409 | 1 |
//! | ORDER_FILL | started; not expired | 0x3432; 0x100E | 1 |
//! | ORDER_FILL | `taker` zero or the signer; the signer not the maker | 0x3433; 0x3407 | 1 |
//! | ORDER_FILL | `quantity` within what is left (a numbered unit's order holds 1) | 0x340A | 2 |
//! | ORDER_FILL | `bind` | 0x1001 | 1 |
//! | ORDER_FILL | `limit` covers the price now times `quantity` | 0x3435 | 4 |
//! | ORDER_FILL | pooled: none of the signer's units of the class locked | 0x3407 | 1 |
//! | ORDER_FILL | no fill of the signer held for this item in this block | FILL_HELD | 1 |
//! | ORDER_FILL | the signer's balance after the fee reservation covers `limit` | 0x1007 | 4 |
//!
//! **Work.** Each operation starts with its fixed opWork (chain-tx
//! `work::market`); a handler adds what the body or the order sizes before
//! its first write. A fill prepays its part of the clearing step, which no
//! budget meters. Every check comes before any write.

use std::collections::BTreeMap;

use chain_econ::arith::mul_div;
use chain_state::keys::{self, HolderKind};
use chain_state::queue::{self, Item};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{word_address, Abi, B32, ZERO32};
use chain_tx::ids;
use chain_tx::market_ops::{side, OrderCancel, OrderCreate, OrderFill};
use chain_tx::nft_ops::{self as no, split};
use chain_tx::ops::code;
use chain_tx::work::market as price;

use super::nft::{class_quantity, creator_side, event_root, holder_of, leave, Holder};
use super::nft_rights::gate;
use super::nft_rights::{effective_binding, identity, release_enabled};
use super::Cx;
use crate::error::{ExecError, Fail};
use crate::held_money;
use crate::money;
use crate::params::{Block, Params};
use crate::signer::Signer;
use crate::typed::{self, Fill, FillList, FillListAt, MakerOrders, NftClass, Order, Resale, Split, Unit, Work};

mod caps;
mod layout;
pub use caps::lien_bid;
use layout::Family;
mod ownership;

/// The market's provenance events (NF2.2), kinds 16 to 31 of rule N-E.
pub mod event {
    pub const LISTED: u8 = 16;
    pub const UNLISTED: u8 = 17;
    pub const SOLD: u8 = 18;
    pub const PRIMARY_SOLD: u8 = 19;
    pub const RIGHT_PAID: u8 = 20;
    pub const FEE_PAID: u8 = 21;
    pub const PRIMARY_KEPT: u8 = 24;
}

/// ORDER_END's queue item kind (NF2.5), chain-state's.
pub use chain_state::queue::ORDER_END;

/// A numbered unit's flag bit 2: locked by an order (rule M-L).
pub const LOCKED: u16 = 1 << 2;

/// ORDER_END for an order ending at `expires_ms`.
pub fn order_end_item(order_id: &B32, expires_ms: u64) -> Item {
    Item { kind: ORDER_END, due_time: expires_ms, object_ref: *order_id, data: Vec::new() }
}

fn unexpected(op: u16) -> Fail {
    Fail::Stop(ExecError::Unsupported { what: "a signer step 5 refuses for a market operation", code: op })
}

/// A value rule version 14 does not open, which step 6 refuses first and no
/// state can hold.
fn shut(op: u16) -> Fail {
    Fail::Stop(ExecError::Unsupported { what: "a market value rule version 14 does not open", code: op })
}

fn rule(code: u16, f: u32, i: u32) -> Fail {
    Fail::Rule(Reject::field(code, f, i))
}

/// `classId = DerivedId(workId, classIndex, 0x1710)` (NF1.2).
pub fn class_id(work_id: &B32, class_index: u8) -> B32 {
    ids::derived_id(work_id, u64::from(class_index), keys::family::NFT_CLASS)
}

/// `unitId = DerivedId(classId, serial, 0x1711)` (NF1.2).
pub fn unit_id(work_id: &B32, class_index: u8, serial: u64) -> B32 {
    ids::derived_id(&class_id(work_id, class_index), serial, keys::family::UNIT)
}

/// The item an order clears in: its own id for a private order, the unit
/// for a numbered one, the class's public book for pooled units.
pub fn item_of(order_id: &B32, o: &Order) -> B32 {
    if o.taker != ZERO32 {
        *order_id
    } else if o.serial != 0 {
        unit_id(&o.work_id, o.class_index, o.serial)
    } else {
        class_id(&o.work_id, o.class_index)
    }
}

/// A held fill's escrow holder: `ObjectId(txId, 0, FILL)`.
pub fn fill_id(tx_id: &B32) -> B32 {
    ids::object_id(tx_id, 0, keys::family::FILL)
}

/// Rule M-B: `workBind`, and `unitBind` for a numbered unit.
pub fn work_bind(work_id: &B32, w: &Work) -> B32 {
    Abi::tagged("6529.NftBind.v1")
        .bytes32(work_id)
        .uint(w.content_version.into())
        .bytes32(&w.manifest_hash)
        .bytes32(&w.state_root)
        .hash()
}

pub fn unit_bind(work_bind: &B32, class_index: u8, serial: u64, u: &Unit) -> B32 {
    unit_preimage(work_bind, class_index, serial, u).hash()
}

fn unit_preimage(work_bind: &B32, class_index: u8, serial: u64, u: &Unit) -> Abi {
    // A seed's write moves no bind (rule M-B): a seeded unit binds the zero
    // word in place of its manifest.
    let manifest = if u.seed_state != 0 { ZERO32 } else { u.unit_manifest };
    Abi::tagged("6529.NftUnitBind.v1")
        .bytes32(work_bind)
        .uint(class_index.into())
        .uint(serial.into())
        .uint(u.state_index.into())
        .uint(u.content_version.into())
        .bytes32(&manifest)
        .bytes32(&u.vault_hash)
}

/// The order's unit price at `tau` (ORDER_FILL check 12): `unitPrice`
/// falling in a straight line to `endUnitPrice` at `expiresMs`, floored
/// toward the seller.
pub fn price_at(o: &Order, tau: u64) -> Result<u128, ExecError> {
    if o.end_unit_price == o.unit_price || tau <= o.start_ms {
        return Ok(o.unit_price);
    }
    let span = u128::from(o.expires_ms.saturating_sub(o.start_ms).max(1));
    let gone = u128::from(tau.min(o.expires_ms) - o.start_ms);
    let fall = mul_div(o.unit_price - o.end_unit_price, gone, span).ok_or(ExecError::Invariant("an order's fall"))?;
    Ok(o.unit_price - fall)
}

fn order_bind(view: &dyn StateView, _cx: &Cx<'_>, work_id: &B32, w: &Work, ci: u8, serial: u64) -> Result<B32, Fail> {
    if chain_tx::actions::active(_cx.params) {
        return ownership::binding(view, _cx, work_id, w, ci, serial);
    }
    let wb = work_bind(work_id, w);
    if serial == 0 {
        return Ok(wb);
    }
    let u = typed::get::<Unit, _>(view, &keys::unit(work_id, ci, serial))?;
    Ok(unit_bind(&wb, ci, serial, &u))
}

// The two dated stop bits are hints. On the private clock may_leave checks
// the records themselves, including their end times. Keep every other lock.
fn lock_flags(_p: &Params, flags: u16) -> u16 {
    if chain_tx::actions::active(_p) {
        return flags & !0x60;
    }
    flags
}

// Both static bindings permit a returned mint to sell. Its unplaced
// flag survives listing and cancellation and clears only at delivery.
fn permits_placement(_p: &Params, _class: &NftClass) -> bool {
    identity::capped_trial(_class, &_p.rules) || gate::enabled(_class, &_p.rules)
}

fn placement_mask(p: &Params, class: &NftClass) -> u16 {
    if permits_placement(p, class) {
        Unit::LOCKS
    } else {
        !Unit::PRIMARY_PENDING
    }
}

// The signed quantity is positive. Clearing and admission both ignore
// any remainder in the total limit when comparing prices per unit.
fn unit_bid(limit: u128, quantity: u64) -> u128 {
    limit / u128::from(quantity)
}

fn stored_unit_bind(_s: &dyn StateView, _cx: &Cx<'_>, o: &Order, w: &Work, u: &Unit) -> Result<B32, Fail> {
    if chain_tx::actions::active(_cx.params) {
        return ownership::binding(_s, _cx, &o.work_id, w, o.class_index, o.serial);
    }
    Ok(unit_bind(&work_bind(&o.work_id, w), o.class_index, o.serial, u))
}

fn retired(params: &Params, birth: &B32) -> bool {
    *birth != params.currency_asset
}

/// The lender and buyer face the binding in force at this operation.
/// Check the lender or buyer at funding, taking or bidding. The
/// caller checks the court and owner limits.
#[allow(clippy::too_many_arguments)]
pub fn lien_check(
    s: &dyn StateView,
    cx: &Cx<'_>,
    w: &B32,
    c: u8,
    u: &Unit,
    to: &B32,
    price: u128,
    send: bool,
) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) {
        return Err(Fail::field(0x348d, 1));
    }
    if u.status != Unit::HELD || word_address(&u.holder).is_none() {
        return Err(Fail::field(codes::UNIT_STATE, 1));
    }
    if *to == ZERO32 || word_address(to).is_none() {
        return Err(Fail::field(0x3403, 1));
    }
    if price > chain_tx::market_ext::MAX {
        return Err(Fail::field(0x1008, 1));
    }
    cx.meter.add(cx.params.prices().read())?;
    let class: NftClass = typed::get_present(s, &keys::nft_class(w, c), "lien class")?;
    if class.binding == chain_tx::beyond::classes::CAPPED {
        return caps::price(cx, &class, price, 1);
    }
    if gate::enabled(&class, &cx.params.rules) {
        return gate::wallet(s, cx, &class, to, 1);
    }
    if class.schedule_steps != 0 || class.binding_ref != ZERO32 || class.binding_arg != 0 {
        return Err(Fail::field(0x348d, 1));
    }
    if effective_binding(s, cx, w, c, &class)? != no::binding::FREE {
        return Err(Fail::field(if send { 0x3418 } else { 0x348d }, 1));
    }
    Ok(())
}

// Only a stored order can place a returned unit. A listing keeps the
// mark until delivery, so a cancellation leaves it with the seller.
fn order_lock_mask(
    s: &dyn StateView,
    cx: &Cx<'_>,
    work: &B32,
    ci: u8,
    class: &NftClass,
    op: u16,
    stored: bool,
) -> Result<u16, Fail> {
    if class.binding == no::binding::FREE {
        return Ok(!Unit::PRIMARY_PENDING);
    }
    if permits_placement(cx.params, class) {
        if op == code::ORDER_CREATE && gate::enabled(class, &cx.params.rules) {
            // A SELL listing and an auction read their fixed binding.
            // There is no buyer to check until the fill or bid.
            cx.meter.add(2_000)?;
        }
        return Ok(Unit::LOCKS);
    }
    if !stored || !identity::numbered(class) || !release_enabled(&cx.params.rules) {
        if chain_tx::actions::active(cx.params) {
            return Err(Fail::field(0x3418, if op == code::ORDER_CREATE { 3 } else { 1 }));
        }
        return Err(shut(op));
    }
    if effective_binding(s, cx, work, ci, class)? != no::binding::FREE {
        return Err(Fail::field(0x3418, if op == code::ORDER_CREATE { 3 } else { 1 }));
    }
    Ok(Unit::LOCKS)
}

/// ORDER_CREATE: the holding wallet stores a SELL order and its units lock.
pub fn order_create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &OrderCreate) -> Result<(), Fail> {
    let order_id = ids::object_id(cx.tx_id, 0, keys::family::ORDER);
    lock_listing(s, cx, o, order_id, true)?;
    queue::add(s, queue::MARKET, cx.block.time_ms, order_end_item(&order_id, o.expires_ms))?;
    Ok(())
}

fn lock_listing(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &OrderCreate,
    order_id: B32,
    store: bool,
) -> Result<Order, Fail> {
    let Signer::PreIdentity { address: w } = cx.signer else {
        return Err(unexpected(code::ORDER_CREATE));
    };
    if o.side != side::SELL || o.min_keep != 0 || o.maker_fee.recipient != ZERO32 {
        return Err(shut(code::ORDER_CREATE));
    }
    // The case's read or event, from the body: a pooled order's guard, a
    // numbered unit's LISTED.
    cx.meter.add(if o.serial == 0 { cx.params.prices().absent() } else { price::EVENT })?;
    let (maker, tau) = (holder_of(w), cx.block.time_ms);
    // 3.
    let wk = keys::work(&o.work_id);
    if !records::exists(&*s, &wk)? {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    let work = typed::get::<Work, _>(&*s, &wk)?;
    if retired(cx.params, &work.birth_currency) {
        return Err(Fail::field(codes::WORK_RETIRED, 2));
    }
    if work.status != Work::OPEN {
        return Err(Fail::field(codes::WORK_NOT_OPEN, 2));
    }
    let ck = keys::nft_class(&o.work_id, o.class_index);
    if !records::exists(&*s, &ck)? {
        return Err(Fail::field(codes::NOT_FOUND, 3));
    }
    ownership::fold(s, cx, &o.work_id, o.class_index)?;
    let class = typed::get::<NftClass, _>(&*s, &ck)?;
    let lock_mask = order_lock_mask(s, cx, &o.work_id, o.class_index, &class, code::ORDER_CREATE, store)?;
    {
        caps::price(cx, &class, o.unit_price, 6)?;
        caps::price(cx, &class, o.end_unit_price, 7)?;
    }
    if o.pay_asset != cx.params.currency_asset {
        return Err(Fail::field(codes::ORDER_CURRENCY, 8));
    }
    // 4.
    if tau >= o.expires_ms {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 10));
    }
    if o.expires_ms - tau > cx.params.max_order_ms {
        return Err(Fail::field(codes::LIMIT, 10));
    }
    // 5.
    let pooled = class.numbering == no::numbering::NONE
        || (cx.params.rules.runs(0x143e, 1) && class.numbering == no::numbering::ON_CLAIM && o.serial == 0);
    if (o.serial == 0) != pooled {
        return Err(Fail::field(codes::UNIT_STATE, 4));
    }
    let uk = keys::unit(&o.work_id, o.class_index, o.serial);
    let unit = if pooled {
        None
    } else {
        if !records::exists(&*s, &uk)? {
            return Err(Fail::field(codes::NOT_FOUND, 4));
        }
        let u = typed::get::<Unit, _>(&*s, &uk)?;
        if u.status == Unit::BURNED {
            return Err(Fail::field(codes::UNIT_STATE, 4));
        }
        Some(u)
    };
    // 6.
    if order_bind(&*s, cx, &o.work_id, &work, o.class_index, o.serial)? != o.bind {
        return Err(Fail::field(codes::STALE_VERSION, 13));
    }
    // 7.
    if o.taker == maker {
        return Err(Fail::field(codes::SELF_FILL, 11));
    }
    // 8.
    let mk = keys::maker_orders(&maker);
    let mut mo = typed::get::<MakerOrders, _>(&*s, &mk)?;
    if mo.open >= u32::from(cx.params.max_open_orders_per_maker) {
        return Err(Fail::field(codes::LIMIT, 0));
    }
    // 8.1: no wallet sells a pooled class into its own fill.
    if pooled && records::exists(&*s, &keys::fill(&class_id(&o.work_id, o.class_index), &maker))? {
        return Err(Fail::field(codes::SELF_FILL, 2));
    }
    // 9: the lock.
    ownership::list(s, cx, &o.work_id, o.class_index, o.serial, &maker, o.quantity)?;
    let hk = keys::holding(&o.work_id, o.class_index, &maker);
    let mut holding = typed::get::<crate::typed::Holding, _>(&*s, &hk)?;
    match &unit {
        None => {
            let free = holding.quantity.saturating_sub(holding.locked).saturating_sub(holding.granted);
            if free < o.quantity {
                return Err(Fail::field(codes::INSUFFICIENT_HOLDING, 5));
            }
        }
        Some(u) => {
            if u.status != Unit::HELD
                || u.holder != maker
                || lock_flags(cx.params, u.flags) & lock_mask != 0
                || (class.binding != no::binding::FREE && u.lock_ref != ZERO32)
            {
                return Err(Fail::field(codes::UNIT_STATE, 4));
            }
        }
    }
    // Effects.
    let order = Order {
        maker,
        side: o.side,
        work_id: o.work_id,
        class_index: o.class_index,
        serial: o.serial,
        quantity: o.quantity,
        filled: 0,
        unit_price: o.unit_price,
        end_unit_price: o.end_unit_price,
        pay_asset: o.pay_asset,
        start_ms: o.start_ms.max(tau),
        expires_ms: o.expires_ms,
        taker: o.taker,
        maker_fee: o.maker_fee,
        min_keep: o.min_keep,
        bind: o.bind,
        counter: mo.counter,
    };
    if store {
        typed::put(s, &keys::order(&order_id), &order)?;
    }
    mo.open += 1;
    typed::put(s, &mk, &mo)?;
    match unit {
        None => {
            holding.locked += o.quantity;
            typed::put(s, &hk, &holding)?;
        }
        Some(mut u) => {
            u.flags = lock_flags(cx.params, u.flags) | LOCKED;
            u.lock_ref = order_id;
            u.history_root = event_root(
                &u.history_root,
                event::LISTED,
                tau,
                cx.tx_id,
                &maker,
                &order_id,
                class_quantity(o.class_index, 1),
                o.unit_price,
            );
            typed::put(s, &uk, &u)?;
        }
    }
    Ok(order)
}

/// Whether a stored order can no longer fill (ORDER_CANCEL, check 3): past
/// its end, made under an earlier counter, of a retired work, or priced in a
/// currency no longer in force.
fn dead<V: StateView + ?Sized>(view: &V, params: &Params, o: &Order, tau: u64) -> Result<bool, ExecError> {
    if tau >= o.expires_ms || o.pay_asset != params.currency_asset {
        return Ok(true);
    }
    if o.counter < typed::get::<MakerOrders, _>(view, &keys::maker_orders(&o.maker))?.counter {
        return Ok(true);
    }
    let w = typed::get_present::<Work, _>(view, &keys::work(&o.work_id), "an order's work")?;
    Ok(retired(params, &w.birth_currency))
}

/// The release (rule M-L): what the order still locks is freed, the Order
/// deleted and its maker's count lowered. A numbered unit's root takes
/// UNLISTED; so does the work's for pooled units when `on_work` (ORDER_END).
fn release(
    s: &mut dyn StateWrite,
    order_id: &B32,
    o: &Order,
    tau: u64,
    cause: &B32,
    on_work: bool,
) -> Result<(), ExecError> {
    let left = o.quantity - o.filled;
    if o.serial == 0 {
        let hk = keys::holding(&o.work_id, o.class_index, &o.maker);
        let mut h = typed::get_present::<crate::typed::Holding, _>(&*s, &hk, "a locked holding")?;
        h.locked = h.locked.checked_sub(left).ok_or(ExecError::Invariant("a lock below zero"))?;
        typed::put(s, &hk, &h)?;
        if on_work {
            let wk = keys::work(&o.work_id);
            let mut w = typed::get_present::<Work, _>(&*s, &wk, "an order's work")?;
            w.provenance_root = event_root(
                &w.provenance_root,
                event::UNLISTED,
                tau,
                cause,
                &o.maker,
                order_id,
                class_quantity(o.class_index, left),
                0,
            );
            typed::put(s, &wk, &w)?;
        }
    } else {
        let uk = keys::unit(&o.work_id, o.class_index, o.serial);
        let mut u = typed::get_present::<Unit, _>(&*s, &uk, "a locked unit")?;
        u.flags &= !LOCKED;
        u.lock_ref = ZERO32;
        u.history_root = event_root(
            &u.history_root,
            event::UNLISTED,
            tau,
            cause,
            &o.maker,
            order_id,
            class_quantity(o.class_index, 1),
            0,
        );
        typed::put(s, &uk, &u)?;
    }
    records::remove(s, &keys::order(order_id))?;
    close_order(s, &o.maker)
}

/// A maker's `open` falls by one; the record goes at zero with no counter.
fn close_order(s: &mut dyn StateWrite, maker: &B32) -> Result<(), ExecError> {
    let mk = keys::maker_orders(maker);
    let mut mo = typed::get::<MakerOrders, _>(&*s, &mk)?;
    mo.open = mo.open.checked_sub(1).ok_or(ExecError::Invariant("a maker's open orders below zero"))?;
    typed::put(s, &mk, &mo)
}

/// ORDER_CANCEL: up to 16 stored orders withdrawn by their maker, or
/// cleared by anyone once they can no longer fill.
pub fn order_cancel(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &OrderCancel) -> Result<(), Fail> {
    let Signer::PreIdentity { address: w } = cx.signer else {
        return Err(unexpected(code::ORDER_CANCEL));
    };
    let (signer, tau) = (holder_of(w), cx.block.time_ms);
    cx.meter.add(price::CANCEL_ENTRY * o.orders.len() as u64)?;
    // Every entry checked before any write.
    let mut doing = Vec::new();
    for (i, e) in o.orders.iter().enumerate() {
        if e.form != chain_tx::market_ops::form::STORED {
            return Err(shut(code::ORDER_CANCEL));
        }
        let k = keys::order(&e.reference);
        if !records::exists(&*s, &k)? {
            continue; // done already: skipped, its work charged
        }
        let order = typed::get::<Order, _>(&*s, &k)?;
        if order.maker != signer && !dead(&*s, cx.params, &order, tau)? {
            return Err(rule(codes::NOT_AUTHORIZED_FOR_OBJECT, 1, i as u32 + 1));
        }
        doing.push((e.reference, order));
    }
    let numbered = doing.iter().filter(|(_, x)| x.serial != 0).count() as u64;
    cx.meter.add(price::EVENT * numbered)?;
    for (id, order) in doing {
        release(s, &id, &order, tau, cx.tx_id, false)?;
    }
    Ok(())
}

/// ORDER_FILL: the buying wallet's fill, held for the block's clearing
/// step. The result says only that it is held.
pub fn order_fill(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &OrderFill) -> Result<(), Fail> {
    let Signer::PreIdentity { address: w } = cx.signer else {
        return Err(unexpected(code::ORDER_FILL));
    };
    reserve_stored(s, cx, o, w, None, 0).map(|_| ())
}

pub fn order_fill2(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &OrderFill, min: u128) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) {
        return Err(Fail::field(chain_tx::codes::UNKNOWN_VERSION, 0));
    }
    chain_tx::market_ops::check_fill2(o, min, &cx.params.rules)?;
    let Signer::PreIdentity { address } = cx.signer else {
        return Err(unexpected(code::ORDER_FILL));
    };
    reserve_stored(s, cx, o, address, None, min).map(|_| ())
}

// 140E authenticates a principal-zero wallet above. Only the selected 1421
// journal also reaches this private function, after authenticating the
// acting PERSON's signed wallet. Neither changes the resolved signer or
// derives a wallet from a principal, anchor, beneficiary or sponsor.
fn reserve_stored(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &OrderFill,
    w: &[u8; 20],
    remaining: Option<u128>,
    _min: u128,
) -> Result<Reservation, Fail> {
    if !o.signed.is_empty() || !o.co_sigs.is_empty() || o.serial != 0 || o.taker_fee.recipient != ZERO32 {
        return Err(shut(code::ORDER_FILL));
    }
    let (buyer, tau, cur) = (holder_of(w), cx.block.time_ms, cx.params.currency_asset);
    let prices = cx.params.prices();
    // 3.
    let ok = keys::order(&o.order_ref);
    if !records::exists(&*s, &ok)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let order = typed::get::<Order, _>(&*s, &ok)?;
    let selected = cx.params.rules.direct_orders3();
    if selected {
        cx.meter.add(prices.read())?;
    } else if cx.params.rules.direct_orders() {
        // Previous profile charges both reads together.
        cx.meter.add(chain_tx::market_orders::counter_prepay(&cx.params.rules))?;
    }
    if cx.params.rules.runs(0x1420, 1)
        && order.counter != typed::get::<MakerOrders, _>(&*s, &keys::maker_orders(&order.maker))?.counter
    {
        return Err(Fail::field(0x3430, 1));
    }
    if order.side != side::SELL {
        return Err(shut(code::ORDER_FILL));
    }
    if !selected && order.serial != 0 {
        cx.meter.add(prices.read())?;
    }
    // 5: an order's work and class exist for as long as it does.
    let work = typed::get_present::<Work, _>(&*s, &keys::work(&order.work_id), "an order's work")?;
    if retired(cx.params, &work.birth_currency) {
        return Err(Fail::field(codes::WORK_RETIRED, 1));
    }
    ownership::fold(s, cx, &order.work_id, order.class_index)?;
    let class = typed::get_present::<NftClass, _>(
        &*s,
        &keys::nft_class(&order.work_id, order.class_index),
        "an order's class",
    )?;
    let lock_mask = order_lock_mask(s, cx, &order.work_id, order.class_index, &class, code::ORDER_FILL, true)?;
    if class.binding == no::binding::IDENTITY && order.serial == 0 {
        return Err(Fail::field(codes::UNIT_STATE, 1));
    }
    if order.pay_asset != cur {
        return Err(Fail::field(codes::ORDER_CURRENCY, 1));
    }
    // 6.
    if order.start_ms > tau {
        return Err(Fail::field(codes::ORDER_NOT_STARTED, 1));
    }
    if tau >= order.expires_ms {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 1));
    }
    // 7.
    if order.taker != ZERO32 && order.taker != buyer {
        return Err(Fail::field(codes::ORDER_PRIVATE, 1));
    }
    if buyer == order.maker {
        return Err(Fail::field(codes::SELF_FILL, 1));
    }
    // 9.
    if o.quantity > order.quantity - order.filled {
        return Err(Fail::field(codes::ORDER_QUANTITY, 2));
    }
    ownership::preview(s, cx, &order, &work, &buyer, o.quantity)?;
    // 10.
    let bind = if cx.params.rules.direct_orders() && order.serial != 0 {
        // Charge once, only when the numbered-unit check is reached.
        if selected {
            cx.meter.add(prices.read())?;
        }
        let key = keys::unit(&order.work_id, order.class_index, order.serial);
        let u = typed::get::<Unit, _>(&*s, &key)?;
        if u.status != Unit::HELD
            || u.holder != order.maker
            || lock_flags(cx.params, u.flags) & lock_mask != LOCKED
            || u.lock_ref != o.order_ref
        {
            return Err(Fail::field(codes::UNIT_STATE, 1));
        }
        stored_unit_bind(s, cx, &order, &work, &u)?
    } else {
        order_bind(&*s, cx, &order.work_id, &work, order.class_index, order.serial)?
    };
    if bind != order.bind {
        return Err(Fail::field(codes::STALE_VERSION, 1));
    }
    // 12: a fill whose limit cannot meet the ask now never clears.
    let ask = price_at(&order, tau)?;
    if ask.checked_mul(u128::from(o.quantity)).is_none_or(|t| t > o.limit) {
        return Err(Fail::field(codes::FILL_LIMIT, 4));
    }
    if chain_tx::actions::active(cx.params) {
        caps::price(cx, &class, ask, 1)?;
        caps::price(cx, &class, unit_bid(o.limit, o.quantity), 4)?;
        gate::wallet(s, cx, &class, &buyer, 1)?;
    }
    let guarded = _min != 0 && order.serial == 0 && high::active(cx.params, &class, tau);
    if guarded {
        cx.meter.add(prices.read())?;
        high::check(&*s, &order, o.quantity, ask, _min, 8)?;
    }
    // The guards: no wallet buys a pooled class it has listed, and one
    // fill a wallet an item a block.
    let item = item_of(&o.order_ref, &order);
    let hk = keys::holding(&order.work_id, order.class_index, &buyer);
    let holding_present = records::exists(&*s, &hk)?;
    let holding = typed::get::<crate::typed::Holding, _>(&*s, &hk)?;
    if order.serial == 0 && holding.locked != 0 {
        return Err(Fail::field(codes::SELF_FILL, 1));
    }
    let fk = keys::fill(&item, &buyer);
    if records::exists(&*s, &fk)? {
        return Err(Fail::field(codes::FILL_HELD, 1));
    }
    // 14.
    if money::balance(&*s, HolderKind::Address, &buyer, &cur)? < o.limit {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 4));
    }
    if selected {
        // After all inherited checks, before escrow and the deferred-step
        // prepayment. An excessive total has its own detail on field 3.
        if remaining.is_some_and(|n| o.limit > n) {
            return Ok(Reservation::OverTotal);
        }
        if remaining.is_some() {
            // A batch pays the hold on entry. 140E's fixed price already
            // includes both sides, so never add those here to a direct fill.
            cx.meter.add(price::FILL_BUYER + 2 * price::FILL_SELLER)?;
        }
        cx.meter.add(prices.read())?;
    }
    // The step's part: both splits' shares, and the buyer's first records.
    let shares = |kind: u8| -> Result<u64, ExecError> {
        Ok(typed::get::<Split, _>(&*s, &keys::split(&order.work_id, kind))?.shares.len() as u64)
    };
    let n = shares(split::PRIMARY)? + shares(split::RESALE)?;
    cx.meter.add(price::FILL_PER_SHARE * n)?;
    if !holding_present {
        cx.meter.add(price::holder_prepay(cx.params.state_ru_per_byte))?;
    }
    if order.serial == 0 && high::active(cx.params, &class, tau) {
        cx.meter.add(price::lot_prepay(&cx.params.rules))?;
    }
    // Effects: the money to the fill's escrow, holder kind 5 at its fillId
    // (`held_money`), the fill held.
    let id = fill_id(cx.tx_id);
    held_money::hold(s, cx.params, w, &id, &cur, o.limit)?;
    if guarded {
        high::remember(s, cx.params, cx.tx_id, _min)?;
    }
    typed::put(s, &fk, &Fill { order_id: o.order_ref, quantity: o.quantity, limit: o.limit, tx_id: *cx.tx_id })?;
    let lk = keys::fill_list();
    let mut list = typed::get::<FillList, _>(&*s, &lk)?;
    typed::put(s, &keys::fill_list_at(list.count), &FillListAt { item_id: item, buyer })?;
    list.count = list.count.checked_add(1).ok_or(ExecError::Invariant("a block's fills past 2^32"))?;
    typed::put(s, &lk, &list)?;
    Ok(if remaining.is_some_and(|n| o.limit > n) { Reservation::OverTotal } else { Reservation::Held })
}

enum Reservation {
    Held,
    OverTotal,
}

/// ORDER_END (0x0F87): an expired order still stored is released.
pub fn order_end(s: &mut dyn StateWrite, it: &Item, now: u64) -> Result<(), ExecError> {
    let k = keys::order(&it.object_ref);
    if !records::exists(&*s, &k)? {
        return Ok(());
    }
    let o = typed::get::<Order, _>(&*s, &k)?;
    if o.expires_ms > now {
        return Ok(());
    }
    release(s, &it.object_ref, &o, now, &it.object_ref, true)
}

// ---------------------------------------------------------------------------
// The clearing step.

/// `d(x) = H("6529.MarketDraw.v1", mix, itemId, x)`: the block's draw for a
/// bid (x the buyer) or an ask (x the order).
pub fn draw(mix: &B32, item: &B32, x: &B32) -> B32 {
    Abi::tagged("6529.MarketDraw.v1").bytes32(mix).bytes32(item).bytes32(x).hash()
}

/// One held fill as the step reads it.
#[derive(Clone, Debug)]
struct Bid {
    buyer: B32,
    fill: Fill,
    unit_bid: u128,
    draw: B32,
}

/// One order of an item's book.
#[derive(Clone, Debug)]
struct Ask {
    id: B32,
    order: Order,
    price: u128,
    left: u64,
    draw: B32,
}

/// What an item's auction decided: the price, the taken bids with the
/// units each gets and their pairs, the returned bids.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cleared {
    pub price: u128,
    /// (bid index, ask index, units), in the order they settle.
    pub pairs: Vec<(usize, usize, u64)>,
    /// (bid index, units it gets), in rank.
    pub taken: Vec<(usize, u64)>,
    pub returned: Vec<usize>,
}

/// The auction of one item (P61's clearing step, steps 2 to 6): `bids` as
/// (unit bid, units, draw), `asks` as (price, units left, draw). A bid's
/// units are the most it takes: each bid in rank takes what is asked at or
/// below its unit bid and not yet taken, up to its units, and a bid that
/// gets none is returned whole; the first such prices the item with the
/// last delivering ask. Pure, so the vectors replay it alone.
pub fn auction(bids: &[(u128, u64, B32)], asks: &[(u128, u64, B32)]) -> Cleared {
    let mut bo: Vec<usize> = (0..bids.len()).collect();
    bo.sort_by(|&a, &b| bids[b].0.cmp(&bids[a].0).then(bids[a].2.cmp(&bids[b].2)));
    let mut ao: Vec<usize> = (0..asks.len()).collect();
    ao.sort_by(|&a, &b| asks[a].0.cmp(&asks[b].0).then(asks[a].2.cmp(&asks[b].2)));
    let supply = |at: u128| -> u128 { asks.iter().filter(|a| a.0 <= at).map(|a| u128::from(a.1)).sum() };
    let mut taken = Vec::new();
    let mut returned = Vec::new();
    let mut d: u128 = 0;
    for &i in &bo {
        let (b, q, _) = bids[i];
        // at most q, so it fits a u64
        let n = u64::try_from(u128::from(q).min(supply(b).saturating_sub(d))).unwrap_or(q);
        if n > 0 {
            taken.push((i, n));
            d += u128::from(n);
        } else {
            returned.push(i);
        }
    }
    if taken.is_empty() {
        return Cleared { price: 0, pairs: Vec::new(), taken, returned };
    }
    // The asks deliver in rank; the last that delivers sets a*.
    let mut deliver: Vec<(usize, u64)> = Vec::new();
    let mut need = d;
    for &k in &ao {
        if need == 0 {
            break;
        }
        let n = u128::from(asks[k].1).min(need);
        if n > 0 {
            deliver.push((k, n as u64));
            need -= n;
        }
    }
    let a_star = deliver.last().map_or(0, |(k, _)| asks[*k].0);
    let b_star = returned.first().map_or(0, |&i| bids[i].0);
    let price = a_star.max(b_star);
    // Pairs: each taken bid takes its units from the delivering asks in turn.
    let mut pairs = Vec::new();
    let mut cursor = 0usize;
    let mut room = deliver.first().map_or(0, |x| x.1);
    for &(i, got) in &taken {
        let mut want = got;
        while want > 0 {
            let n = want.min(room);
            pairs.push((i, deliver[cursor].0, n));
            want -= n;
            room -= n;
            if room == 0 && cursor + 1 < deliver.len() {
                cursor += 1;
                room = deliver[cursor].1;
            }
        }
    }
    Cleared { price, pairs, taken, returned }
}

fn stop(f: Fail) -> ExecError {
    match f {
        Fail::Stop(e) => e,
        Fail::Rule(_) => ExecError::Invariant("a clearing step's arithmetic"),
    }
}

/// The clearing step at the end of a block's TXS (P61 5.1, between steps 4
/// and 5), in the rule set `params`, block `block`, with the block's RANDAO
/// mix after its reveal. A block with no held fill reads FillList and does
/// nothing.
pub fn clear(s: &mut dyn StateWrite, params: &Params, block: &Block, mix: &B32) -> Result<Vec<FillOutcome>, ExecError> {
    if !params.market() {
        return Ok(Vec::new());
    }
    let lk = keys::fill_list();
    if !records::exists(&*s, &lk)? {
        return Ok(Vec::new());
    }
    let list = typed::get::<FillList, _>(&*s, &lk)?;
    let mut items: BTreeMap<B32, Vec<(B32, Fill)>> = BTreeMap::new();
    for i in 0..list.count {
        let at = typed::get_present::<FillListAt, _>(&*s, &keys::fill_list_at(i), "a held fill's place")?;
        let fill = typed::get_present::<Fill, _>(&*s, &keys::fill(&at.item_id, &at.buyer), "a held fill")?;
        items.entry(at.item_id).or_default().push((at.buyer, fill));
    }
    let mut out = Vec::new();
    for (item, fills) in items {
        out.extend(clear_item(s, params, block, mix, &item, fills)?);
    }
    for i in 0..list.count {
        records::remove(s, &keys::fill_list_at(i))?;
    }
    records::remove(s, &lk)?;
    Ok(out)
}

/// One held fill's outcome at its block's step, as the step computed it:
/// what a node's chain API gives for the fill (`GET /v1/fills/{txId}`).
/// No record keeps it; the step deletes every Fill.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FillOutcome {
    /// The fill's transaction.
    pub tx_id: B32,
    /// The buying wallet's address word.
    pub buyer: B32,
    /// The item it bid in, and the order it named.
    pub item: B32,
    pub order: B32,
    /// The units it got (0 when returned), at `price` each.
    pub units: u64,
    pub price: u128,
    /// What its escrow returned to the buyer.
    pub back: u128,
    /// Where its units came from: (orderId, the seller's address word,
    /// units), in the order they settled.
    pub from: Vec<(B32, B32, u64)>,
}

fn clear_item(
    s: &mut dyn StateWrite,
    params: &Params,
    block: &Block,
    mix: &B32,
    item: &B32,
    fills: Vec<(B32, Fill)>,
) -> Result<Vec<FillOutcome>, ExecError> {
    let (tau, cur) = (block.time_ms, params.currency_asset);
    // 1: a fill whose order is gone is returned; the rest bid.
    let mut bids = Vec::new();
    let mut gone = Vec::new();
    let mut asks: Vec<Ask> = Vec::new();
    let mut guards = BTreeMap::new();
    let action_clock = chain_tx::actions::active(&params.rules);
    for (buyer, fill) in fills {
        if action_clock {
            if let Some(min) = high::forget(s, params, &fill.tx_id)? {
                guards.insert(fill.tx_id, min);
            }
        }
        let ok = keys::order(&fill.order_id);
        if !records::exists(&*s, &ok)? {
            gone.push((buyer, fill));
            continue;
        }
        if !asks.iter().any(|a| a.id == fill.order_id) {
            let order = typed::get::<Order, _>(&*s, &ok)?;
            // A later 1420 in this block also invalidates an earlier reservation.
            // Leave the original lock for ORDER_CANCEL or ORDER_END. Reuse
            // the missing-order refund path before pricing the remaining book.
            if params.rules.direct_orders()
                && typed::get::<MakerOrders, _>(&*s, &keys::maker_orders(&order.maker))?.counter != order.counter
            {
                gone.push((buyer, fill));
                continue;
            }
            let price = price_at(&order, tau)?;
            let left = order.quantity - order.filled;
            asks.push(Ask { id: fill.order_id, draw: draw(mix, item, &fill.order_id), order, price, left });
        }
        let unit_bid = unit_bid(fill.limit, fill.quantity);
        bids.push(Bid { buyer, draw: draw(mix, item, &buyer), fill, unit_bid });
    }
    let c = auction(
        &bids.iter().map(|b| (b.unit_bid, b.fill.quantity, b.draw)).collect::<Vec<_>>(),
        &asks.iter().map(|a| (a.price, a.left, a.draw)).collect::<Vec<_>>(),
    );
    let outcome = |b: &Bid, units: u64, price: u128, back: u128| FillOutcome {
        tx_id: b.fill.tx_id,
        buyer: b.buyer,
        item: *item,
        order: b.fill.order_id,
        units,
        price,
        back,
        from: Vec::new(),
    };
    let mut out: Vec<FillOutcome> = bids.iter().map(|b| outcome(b, 0, 0, b.fill.limit)).collect();
    // 5: the pairs settle in order.
    if !c.pairs.is_empty() {
        let (work_id, ci) = (asks[c.pairs[0].1].order.work_id, asks[c.pairs[0].1].order.class_index);
        let mut ctx = Settle::read(&*s, &work_id, ci)?;
        // Each reservation checked the release. Clearing never reads its terms again.
        ctx.clear_unplaced = identity::numbered(&ctx.class) && release_enabled(&params.rules);
        for allocation in c.pairs.chunk_by(|a, b| a.0 == b.0) {
            let b = &bids[allocation[0].0];
            // Keep the price and the other bids' allocations. A shortfall
            // returns this bid in full, even if one pair alone would pass.
            if let Some(&min) = guards.get(&b.fill.tx_id) {
                if !high::accepts(&*s, &asks, allocation, c.price, min)? {
                    continue;
                }
            }
            if action_clock && !ownership::clear_bid(s, params, block, &mut ctx, &asks, allocation, b, c.price)? {
                continue;
            }
            for &(bi, ak, n) in allocation {
                if !action_clock {
                    settle(
                        s,
                        params,
                        block,
                        &mut ctx,
                        &asks[ak].id,
                        &asks[ak].order,
                        b,
                        n,
                        c.price,
                        fill_id(&b.fill.tx_id),
                    )?;
                }
                out[bi].from.push((asks[ak].id, asks[ak].order.maker, n));
                asks[ak].order.filled += n;
            }
        }
        ctx.write(s, &work_id, ci)?;
        for a in &asks {
            let k = keys::order(&a.id);
            if a.order.filled == a.order.quantity {
                records::remove(s, &k)?;
                close_order(s, &a.order.maker)?;
            } else {
                typed::put(s, &k, &a.order)?;
            }
        }
    }
    // 7: money back, and the fills go: a taken bid pays p for each unit
    // it got.
    for &(i, n) in &c.taken {
        let b = &bids[i];
        if action_clock && out[i].from.is_empty() {
            finish(s, &cur, &b.buyer, &b.fill, b.fill.limit, item, block.height)?;
            continue;
        }
        let back = b.fill.limit - c.price * u128::from(n);
        finish(s, &cur, &b.buyer, &b.fill, back, item, block.height)?;
        (out[i].units, out[i].price, out[i].back) = (n, c.price, back);
    }
    for &i in &c.returned {
        let b = &bids[i];
        finish(s, &cur, &b.buyer, &b.fill, b.fill.limit, item, block.height)?;
    }
    for (buyer, fill) in &gone {
        finish(s, &cur, buyer, fill, fill.limit, item, block.height)?;
        out.push(FillOutcome {
            tx_id: fill.tx_id,
            buyer: *buyer,
            item: *item,
            order: fill.order_id,
            back: fill.limit,
            ..FillOutcome::default()
        });
    }
    Ok(out)
}

/// A fill's end: `back` from its escrow to the buyer at once, in the block
/// at `height` (`held_money::pay_out`), which empties it, and the Fill
/// deleted.
fn finish(
    s: &mut dyn StateWrite,
    cur: &B32,
    buyer: &B32,
    f: &Fill,
    back: u128,
    item: &B32,
    height: u64,
) -> Result<(), ExecError> {
    let id = fill_id(&f.tx_id);
    let to = word_address(buyer).ok_or(ExecError::Invariant("a buyer not at an address"))?;
    held_money::pay_out(s, &id, cur, &to, back, height)?;
    if held_money::held(&*s, &id, cur)? != 0 {
        return Err(ExecError::Invariant("a fill's escrow not empty at its end"));
    }
    records::remove(s, &keys::fill(item, buyer))?;
    Ok(())
}

/// The records an item's settlements share: its work, class and splits.
#[derive(Clone)]
struct Settle {
    work: Work,
    class: NftClass,
    primary: Split,
    resale: Split,
    clear_unplaced: bool,
}

impl Settle {
    fn read<V: StateView + ?Sized>(view: &V, work_id: &B32, ci: u8) -> Result<Settle, ExecError> {
        Ok(Settle {
            work: typed::get_present::<Work, _>(view, &keys::work(work_id), "an order's work")?,
            class: typed::get_present::<NftClass, _>(view, &keys::nft_class(work_id, ci), "an order's class")?,
            primary: typed::get::<Split, _>(view, &keys::split(work_id, split::PRIMARY))?,
            resale: typed::get::<Split, _>(view, &keys::split(work_id, split::RESALE))?,
            clear_unplaced: false,
        })
    }

    fn write(&self, s: &mut dyn StateWrite, work_id: &B32, ci: u8) -> Result<(), ExecError> {
        typed::put(s, &keys::work(work_id), &self.work)?;
        typed::put(s, &keys::nft_class(work_id, ci), &self.class)
    }
}

/// The resale right on `q_r` units at unit price `v` against basis `b`
/// (rule M-R, steps 1, 3 and 4), before the seller's cap at the price. The
/// PRICE and GAIN bases, each by name; any other stops the block, so a row
/// that opens NEW_HIGH writes its charge first.
pub fn right(class: &NftClass, tau: u64, q_r: u64, v: u128, b: u128) -> Result<u128, ExecError> {
    let t: &Resale =
        if class.next_resale_ms != 0 && tau >= class.next_resale_ms { &class.next_resale } else { &class.resale };
    if q_r == 0 || t.base == no::resale_base::NONE || (t.term_end_ms != 0 && tau >= t.term_end_ms) {
        return Ok(0);
    }
    let q = u128::from(q_r);
    // q x v is a sale's price, within 2.1e28; times a rate within 10,000 it
    // stays below 2^109.
    let on = |amount: u128, bps: u16| amount * u128::from(bps) / 10_000;
    let mut r = match t.base {
        no::resale_base::PRICE => on(q * v, t.rate_bps),
        no::resale_base::GAIN => on(q * v.saturating_sub(b), t.rate_bps) + on(q * v, t.price_rate_bps),
        _ => return Err(ExecError::Invariant("a resale base rule version 14 doesn't charge")),
    };
    r = r.max(t.min_per_sale.saturating_mul(q));
    if t.max_per_sale != 0 {
        r = r.min(t.max_per_sale.saturating_mul(q));
    }
    Ok(r)
}

/// Pays `amount` through `shares` (rule N-P): each its basis points of
/// `whole`, floored, the remainder to the first; each paid to its address
/// from the fill's escrow `from` at once (`held_money::pay_out`). `whole`
/// is 10,000 for a split, `B_o` for the others' part.
pub(crate) fn pay_shares(
    s: &mut dyn StateWrite,
    from: &B32,
    cur: &B32,
    shares: &[&chain_tx::nft_ops::Share],
    amount: u128,
    whole: u128,
    height: u64,
) -> Result<(), ExecError> {
    if amount == 0 || shares.is_empty() {
        return Ok(());
    }
    let parts: Vec<u128> = shares.iter().map(|x| amount * u128::from(x.bps) / whole).collect();
    let rest = amount - parts.iter().sum::<u128>();
    for (i, (x, part)) in shares.iter().zip(parts).enumerate() {
        let part = if i == 0 { part + rest } else { part };
        if part > 0 {
            let a = word_address(&x.recipient).ok_or(ExecError::Invariant("a split share not at an address"))?;
            held_money::pay_out(s, from, cur, &a, part, height)?;
        }
    }
    Ok(())
}

#[derive(Default)]
struct Charges {
    basis_at: Option<u128>,
    seller_right: Option<u128>,
    seller: B32,
    buyer: B32,
    fs: u128,
    fb: u128,
    extra_right: u128,
    extra_primary: u128,
}
/// One pair's settlement (rule M-T with no fee): `n` units of `order` to
/// the bid's buyer at unit price `p`, from the fill's escrow.
#[allow(clippy::too_many_arguments)]
fn settle(
    s: &mut dyn StateWrite,
    params: &Params,
    block: &Block,
    ctx: &mut Settle,
    order_id: &B32,
    order: &Order,
    bid: &Bid,
    n: u64,
    p: u128,
    fid: B32,
) -> Result<(), ExecError> {
    settle_charged(s, params, block, ctx, order_id, order, bid, n, p, fid, Charges::default())
}

/// One pair's settlement (rule M-T including signed fees): `n` units of `order` to
/// the bid's buyer at unit price `p`, from the fill's escrow.
#[allow(clippy::too_many_arguments)]
fn settle_charged(
    s: &mut dyn StateWrite,
    params: &Params,
    block: &Block,
    ctx: &mut Settle,
    order_id: &B32,
    order: &Order,
    bid: &Bid,
    n: u64,
    p: u128,
    fid: B32,
    fees: Charges,
) -> Result<(), ExecError> {
    let (tau, cur, h) = (block.time_ms, params.currency_asset, block.height);
    let (seller, buyer, ci) = (order.maker, bid.buyer, order.class_index);
    let work_id = order.work_id;
    let cause = bid.fill.tx_id;
    // The buyer's side, under the heir rule its identity's aliases too: the
    // read is prepaid in the fill's opWork, as every read of the step is.
    let kept_side = creator_side(&*s, &buyer, &ctx.work, params.heirs)?.0;
    let mut sh = Holder::read(&*s, &work_id, ci, &ctx.work, &seller).map_err(stop)?;
    let mut bh = Holder::read(&*s, &work_id, ci, &ctx.work, &buyer).map_err(stop)?;
    let (q_p, basis, mut unit) = if order.serial == 0 {
        let q_p = sh.take_marks(n);
        if fees.basis_at.is_some() {
            sh.holding.lots_out =
                sh.holding.lots_out.checked_sub(n).ok_or(ExecError::Invariant("auction quantity exceeds set-aside"))?;
        }
        (q_p, fees.basis_at.unwrap_or(sh.holding.avg_basis), None)
    } else {
        let u = typed::get_present::<Unit, _>(&*s, &keys::unit(&work_id, ci, order.serial), "a listed unit")?;
        (u64::from(u.flags & Unit::PRIMARY_PENDING != 0), u.basis, Some(u))
    };
    let q_r = n - q_p;
    let kept = q_p > 0 && kept_side;
    let reserved = if fees.basis_at.is_some() && chain_tx::actions::active(&params.rules) {
        high::release(s, params, order_id, n)?
    } else {
        None
    };
    let highs = if order.serial == 0 && high::active(params, &ctx.class, tau) {
        let incoming = if fees.basis_at.is_some() {
            reserved.ok_or(ExecError::Invariant("missing auction lots"))?
        } else {
            super::nft::lots::take(&mut sh.holding, n, true)?
        };
        Some(high::transfer(&mut bh.holding, incoming, q_r, kept, p)?)
    } else {
        None
    };
    // Money.
    let total = p * u128::from(n);
    let (p_r, p_p) = (p * u128::from(q_r), p * u128::from(q_p));
    let seller_right = fees.seller_right;
    let seller_right = match (&highs, seller_right) {
        (Some(lots), None) => Some(high::royalty(&ctx.class, tau, lots, p)?.min(p_r)),
        _ => seller_right,
    };
    let a_s = match seller_right {
        Some(charged) => charged,
        None => right(&ctx.class, tau, q_r, p, basis)?.min(p_r),
    };
    let others: Vec<&chain_tx::nft_ops::Share> = ctx.primary.shares.iter().filter(|x| x.recipient != seller).collect();
    let b_o: u128 = others.iter().map(|x| u128::from(x.bps)).sum();
    let o_s = if kept { 0 } else { p_p * b_o / 10_000 };
    // Each credit from the fill's escrow at once (`held_money::pay_out`):
    // the shares, then the seller; the escrow falls by the price and buyer charges.
    let resale: Vec<&chain_tx::nft_ops::Share> = ctx.resale.shares.iter().collect();
    pay_shares(s, &fid, &cur, &resale, a_s + fees.extra_right, 10_000, h)?;
    pay_shares(s, &fid, &cur, &others, o_s + fees.extra_primary, b_o.max(1), h)?;
    for (recipient, amount) in [(fees.seller, fees.fs), (fees.buyer, fees.fb)] {
        if amount != 0 {
            let (to, _) = crate::heirs::heir(&*s, &recipient)?;
            money::debit(s, held_money::KIND, &fid, &cur, amount)?;
            money::credit(s, HolderKind::Principal, &to, &cur, amount)?;
        }
    }
    let to_seller = total - a_s - o_s - fees.fs;
    if to_seller > 0 {
        let a = word_address(&seller).ok_or(ExecError::Invariant("a maker not at an address"))?;
        held_money::pay_out(s, &fid, &cur, &a, to_seller, h)?;
    }
    // Units: the lock goes with the sale, the seller disposes, the buyer
    // acquires the resale part at p and the primary part at p or, kept, at
    // the seller's basis with its mark.
    if order.serial == 0 {
        sh.holding.locked = sh.holding.locked.checked_sub(n).ok_or(ExecError::Invariant("a lock below zero"))?;
    }
    sh.dispose_for(n, tau, &ctx.class, order.serial).map_err(stop)?;
    if q_r > 0 {
        bh.acquire_for(q_r, tau, p, &ctx.class, order.serial).map_err(stop)?;
    }
    if q_p > 0 {
        bh.acquire_for(q_p, tau, if kept { basis } else { p }, &ctx.class, order.serial).map_err(stop)?;
        if kept && order.serial == 0 {
            bh.holding.primary_qty += q_p;
        }
    }
    sh.write_class(s, &work_id, ci, &ctx.work, &ctx.class).map_err(stop)?;
    bh.write_class(s, &work_id, ci, &ctx.work, &ctx.class).map_err(stop)?;
    // The price record: what was sold at p, not what was kept.
    let counted = if kept { q_r } else { n };
    if counted > 0 {
        let c = &mut ctx.class;
        c.last_price = p;
        c.high_price = c.high_price.max(p);
        c.low_price = if c.low_price == 0 { p } else { c.low_price.min(p) };
        c.sale_count = c.sale_count.saturating_add(counted);
        c.volume = c.volume.saturating_add(p * u128::from(counted));
    }
    // Events, on the Unit's root or the work's.
    let mut root = match &unit {
        Some(u) => u.history_root,
        None => ctx.work.provenance_root,
    };
    let mut ev = |kind: u8, b: &B32, q: u64, v: u128| {
        root = event_root(&root, kind, tau, &cause, &seller, b, class_quantity(ci, q), v);
    };
    if unit.as_ref().is_some_and(|u| u.flags & LOCKED != 0) {
        ev(event::UNLISTED, order_id, 1, 0);
    }
    if q_r > 0 {
        ev(event::SOLD, &buyer, q_r, p);
    }
    if q_p > 0 {
        if kept {
            ev(event::PRIMARY_KEPT, &buyer, q_p, 0);
        } else {
            ev(event::PRIMARY_SOLD, &buyer, q_p, p);
        }
    }
    if a_s + fees.extra_right > 0 {
        ev(event::RIGHT_PAID, &ZERO32, q_r, a_s + fees.extra_right);
    }
    for (recipient, who, side, amount) in [(fees.seller, seller, 1, fees.fs), (fees.buyer, buyer, 2, fees.fb)] {
        if amount != 0 {
            root = event_root(&root, event::FEE_PAID, tau, &cause, &recipient, &who, side, amount);
        }
    }
    match unit.as_mut() {
        Some(u) => {
            leave(u, tau);
            u.holder = buyer;
            u.acquired_ms = tau;
            u.holder_count = u.holder_count.saturating_add(1);
            u.transfer_count = u.transfer_count.saturating_add(1);
            u.nonce += 1;
            u.flags = lock_flags(params, u.flags) & !LOCKED;
            u.lock_ref = ZERO32;
            if ctx.clear_unplaced || permits_placement(params, &ctx.class) {
                u.flags &= !Unit::UNPLACED;
            }
            if q_p > 0 && !kept {
                u.flags &= !Unit::PRIMARY_PENDING;
            }
            if !kept {
                u.basis = p;
                u.last_price = p;
                u.high_price = u.high_price.max(p);
                u.sale_count = u.sale_count.saturating_add(1);
                u.last_sale_ms = tau;
            }
            u.history_root = root;
            typed::put(s, &keys::unit(&work_id, ci, order.serial), &*u)?;
        }
        None => ctx.work.provenance_root = root,
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod vectors;

pub mod extended;
mod high;
pub mod orders;

/// NF2.2 and NF1 CLASS_CLOSE check 6. Check existence, never a timestamp,
/// a completed auction or the test-only preview's derived key.
pub mod joint {
    use super::*;
    pub fn has_sale(s: &dyn StateView, work: &B32, index: u8) -> Result<bool, ExecError> {
        Ok(records::exists(s, &keys::sale(work, index))?)
    }
    pub fn has_open_sales(s: &dyn StateView, scope: &B32) -> Result<bool, ExecError> {
        Ok(records::exists(s, &keys::open_sales(scope))?)
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use chain_state::State;
        #[test]
        fn only_the_exact_class_or_scope_prevents_closure() {
            let mut s = State::new();
            let work = [6; 32];
            let sale = [&[0x17, 0x22][..], &work, &[3]].concat();
            let scope = [&[0x17, 0x24][..], &work].concat();
            assert!(!has_sale(&s, &work, 3).unwrap());
            assert!(!has_open_sales(&s, &work).unwrap());
            // Presence checks cannot assume the writer or decode its value.
            assert_eq!(keys::sale(&work, 3), sale);
            let mut fields = vec![chain_tx::schema::Value::Uint(0); 16];
            fields[0] = chain_tx::schema::Value::Bytes(vec![7; 32]);
            fields[8] = chain_tx::schema::Value::List(vec![chain_tx::schema::Value::Uint(1); 128]);
            let encoded = records::encode_value(keys::family::SALE, fields.clone()).unwrap();
            s.set(&sale, encoded).unwrap();
            assert_eq!(records::read(&s, &sale).unwrap(), fields);
            assert!(has_sale(&s, &work, 3).unwrap());
            assert!(!has_sale(&s, &work, 4).unwrap());
            assert!(!has_sale(&s, &[7; 32], 3).unwrap());
            assert!(!has_open_sales(&s, &work).unwrap());
            assert_eq!(keys::open_sales(&work), scope);
            let count = vec![chain_tx::schema::Value::Uint(1)];
            let encoded = records::encode_value(keys::family::OPEN_SALES, count.clone()).unwrap();
            s.set(&scope, encoded).unwrap();
            assert_eq!(records::read(&s, &scope).unwrap(), count);
            assert!(has_open_sales(&s, &work).unwrap());
            assert!(!has_open_sales(&s, &[7; 32]).unwrap());
            s.delete(&sale).unwrap();
            assert!(!has_sale(&s, &work, 3).unwrap());
            assert!(has_open_sales(&s, &work).unwrap());
            s.delete(&scope).unwrap();
            assert!(!has_open_sales(&s, &work).unwrap());
        }
    }
}
