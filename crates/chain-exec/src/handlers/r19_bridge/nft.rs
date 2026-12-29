//! Native holdings stay in custody until a listed register confirms a mint or its deadline.
#[path = "lots.rs"]
mod lots;
use super::*;
use crate::handlers::nft::{class_quantity, creator_side, event_root};
use crate::handlers::nft_rights::locks;
use crate::handlers::{
    beyond::court::{checked_leave, Leave},
    nft_rights::pot,
};
use crate::handlers::{market, nft::Holder};
use crate::typed::{NftClass, Unit, Work};
use chain_econ::arith::mul_div;
use chain_tx::{
    ids,
    nft_ops::{numbering, resale_base},
    r19_bridge::{Nft, Units},
    work::mirror,
};
use lots::Lots;

#[cfg(any(test, feature = "test-clock"))]
const SCHEDULE: u16 = 0xe183;
const BRIDGE: u16 = 0xe184;
const CONTRACT: u16 = 0xe185;
const TRANSIT: u16 = 0xe186;
const ABROAD: u16 = 0xe187;
const ARRIVAL: u16 = 0xe188;
const SENT: u16 = 0xe189;
const BAD: ExecError = ExecError::Invariant("invalid NFT bridge record");

trait Fixed: Sized {
    fn encode(&self, to: &mut Vec<u8>);
    fn decode(src: &mut &[u8]) -> Result<Self, ExecError>;
}
impl<const N: usize> Fixed for [u8; N] {
    fn encode(&self, to: &mut Vec<u8>) {
        to.extend_from_slice(self)
    }
    fn decode(src: &mut &[u8]) -> Result<Self, ExecError> {
        let (v, r) = src.split_at_checked(N).ok_or(BAD)?;
        *src = r;
        v.try_into().map_err(|_| BAD)
    }
}
macro_rules! integer{
 ($($ty:ty),*)=>{$(impl Fixed for $ty{
 fn encode(&self,to:&mut Vec<u8>){self.to_be_bytes().encode(to)}
 fn decode(src:&mut &[u8])->Result<Self,ExecError>{Ok(Self::from_be_bytes(Fixed::decode(src)?))}
 })*};
}
integer!(u8, u16, u32, u64, u128);
macro_rules! record{
 ($name:ident{$($key:ident:$ty:ty),*})=>{
 #[derive(Default,Debug,Clone,PartialEq,Eq)] struct $name{$($key:$ty),*}
 impl Fixed for $name{
 fn encode(&self,to:&mut Vec<u8>){$(self.$key.encode(to);)*}
 fn decode(src:&mut &[u8])->Result<Self,ExecError>{Ok(Self{$($key:Fixed::decode(src)?),*})}
 }
 };
}
#[cfg(any(test, feature = "test-clock"))]
record!(Schedule { a: u16, b: u16, window: u32, closing: u8 });
record!(Slot { line: u16, account: [u8; 20], seen: u64, live: u64 });
record!(Bridge {
    currency: B32,
    register: u16,
    individual: Slot,
    pooled: Slot,
    count: u64,
    sent: u64,
    executed: u64,
    expired: u64,
    burned: u64,
    taken: u64,
    faults: u32
});
record!(Age { avg: u64, held: u128 });
// Basis sums are uint256. Multiplying a legal price by a pooled quantity
// already exceeds u128, before combining two exports at the mint hook.
record!(Basis { hi: u128, lo: u128 });
impl Basis {
    fn product(price: u128, q: u64) -> Self {
        let units = u128::from(q);
        Self { hi: chain_econ::arith::mul_hi(price, units), lo: price.wrapping_mul(units) }
    }
    fn plus(&self, other: &Self) -> Result<Self, ExecError> {
        let (lo, carry) = self.lo.overflowing_add(other.lo);
        let hi = self.hi.checked_add(other.hi).and_then(|v| v.checked_add(carry.into())).ok_or(BAD)?;
        Ok(Self { hi, lo })
    }
    fn minus(&self, other: &Self) -> Result<Self, ExecError> {
        let (lo, borrow) = self.lo.overflowing_sub(other.lo);
        let hi = self.hi.checked_sub(other.hi).and_then(|v| v.checked_sub(borrow.into())).ok_or(BAD)?;
        Ok(Self { hi, lo })
    }
    // Divide by a u64 in base 2^64. A valid per-unit basis fits in u128.
    fn average(&self, n: u64) -> Result<(u128, u128), ExecError> {
        let d = u128::from(n);
        if self.hi >= d {
            return Err(BAD);
        }
        let top = (self.hi << 64) | (self.lo >> 64);
        let bottom = ((top % d) << 64) | (self.lo & u128::from(u64::MAX));
        Ok((((top / d) << 64) | (bottom / d), bottom % d))
    }
    fn portion(&self, q: u64, n: u64) -> Result<(u128, Self), ExecError> {
        let (avg, rem) = self.average(n)?;
        let fraction = rem * u128::from(q) / u128::from(n);
        Ok((avg, Self::product(avg, q).plus(&Self { hi: 0, lo: fraction })?))
    }
}
record!(Transit {
    status: u8,
    id: B32,
    work: B32,
    class: u8,
    serial: u64,
    q: u64,
    sender: B32,
    principal: B32,
    basis: Basis,
    primary: u64,
    index: u64,
    expiry: u64,
    recipient: B32,
    rate: u16,
    sent: u64,
    acquired: u64,
    holding: Age,
    owned: Age,
    collection: Age,
    lots: Lots
});
record!(Abroad {
    outbound: u64,
    minted: u64,
    basis: Basis,
    last: B32,
    last_identity: B32,
    on_base: u8,
    plain_high: u128,
    plain_qty: u64
});
record!(Arrival { q: u64, time: u64 });
record!(Sent { open: u64, home: u64, lots: Lots });

#[path = "nft_records.rs"]
mod records;
use records::{Book, NF6};

impl Transit {
    fn units(&self, bridge: u8) -> Units {
        Units {
            bridge,
            work: self.work,
            class: self.class,
            serial: self.serial,
            quantity: self.q,
            recipient: self.recipient,
        }
    }
}

fn get<T: Fixed>(s: &dyn StateView, f: u16, k: &[u8]) -> Result<Option<T>, ExecError> {
    let Some(bytes) = load(s, f, k)? else { return Ok(None) };
    let mut input = &bytes[..];
    let value = T::decode(&mut input)?;
    if !input.is_empty() {
        return Err(BAD);
    }
    Ok(Some(value))
}
fn put<T: Fixed>(s: &mut dyn StateWrite, f: u16, k: &[u8], v: &T) -> Result<(), ExecError> {
    let mut bytes = Vec::new();
    v.encode(&mut bytes);
    write(s, f, k, &bytes)
}
#[cfg(any(test, feature = "test-clock"))]
fn required<T: Fixed>(s: &dyn StateView, f: u16, k: &[u8], field: u32) -> Result<T, Fail> {
    get(s, f, k)?.ok_or_else(|| Fail::field(0x1002, field))
}
fn ensure(ok: bool, code: u16, i: u32) -> Result<(), Fail> {
    if ok {
        Ok(())
    } else {
        Err(Fail::field(code, i))
    }
}
fn bridge_id(i: u8) -> B32 {
    ids::derived_id(&ZERO32, i.into(), 0x1760)
}
fn transit(i: u8, n: u64) -> Vec<u8> {
    [&[i][..], &n.to_be_bytes()].concat()
}
fn asset(u: &Units) -> B32 {
    asset_id(&u.work, u.class, u.serial)
}
fn asset_id(work: &B32, class: u8, serial: u64) -> B32 {
    if serial == 0 {
        market::class_id(work, class)
    } else {
        market::unit_id(work, class, serial)
    }
}
fn pair(i: u8, id: &B32) -> Vec<u8> {
    [&[i][..], id].concat()
}
// Preserve address keys. Identity counts occupy a distinct key space even for an address-shaped principal.
fn sent(k: &[u8], p: &B32, identity: B32) -> Vec<u8> {
    if identity == ZERO32 {
        [k, p].concat()
    } else {
        [k, &[1], &identity].concat()
    }
}
fn arrival(k: &[u8], kind: u8, p: &B32, burner: &B32) -> Vec<u8> {
    [k, &[kind], p, burner].concat()
}
struct Listing {
    individual: u16,
    pooled: u16,
    window: u64,
    closing: bool,
}

fn listing(_s: &dyn StateView, r: &Rules, i: u8, book: Book) -> Result<Listing, Fail> {
    #[cfg(any(test, feature = "test-clock"))]
    if !book.registered() {
        let old: Schedule = required(_s, SCHEDULE, &[i], 1)?;
        return Ok(Listing {
            individual: old.a,
            pooled: old.b,
            window: u64::from(old.window),
            closing: old.closing != 0,
        });
    }
    guard(book.registered(), 0x0107)?;
    let entry = usize::from(i)
        .checked_sub(1)
        .and_then(|n| r.nft_bridges.get(n))
        .and_then(Option::as_ref)
        .ok_or_else(|| Fail::field(0x1002, 1))?;
    Ok(Listing {
        individual: entry.mirror721_line,
        pooled: entry.mirror1155_line,
        window: r.nft_window_sec,
        closing: entry.closing != 0,
    })
}
impl Bridge {
    fn slot(&mut self, pooled: bool) -> &mut Slot {
        if pooled {
            &mut self.pooled
        } else {
            &mut self.individual
        }
    }
}
fn end_requested(r: &Rules, line: u16) -> bool {
    usize::from(line).checked_sub(1).and_then(|n| r.eth_line_params.get(n)).is_some_and(|entry| entry.last_block != 0)
}

pub(crate) fn in_force(s: &dyn StateView, account: &[u8; 20]) -> Result<bool, ExecError> {
    let Some(c) = load(s, NF6.contract(), &address_word(account))? else { return Ok(false) };
    let [i @ 1..=3, slot @ 1..=2] = c.as_slice() else { return Err(BAD) };
    let mut b = NF6.read::<Bridge>(s, &[*i])?.ok_or(BAD)?;
    let mirror = b.slot(*slot == 2);
    if mirror.account != *account {
        return Err(BAD);
    }
    Ok(mirror.live != 0)
}

fn mirror(s: &dyn StateView, index: u16, book: Book, r: &Rules) -> Result<Slot, Fail> {
    let l = lines::line(s, index)?.ok_or_else(|| Fail::field(0x34b0, 1))?;
    ensure(
        l.role == EthLineRole::NFT_MIRROR
            && (!book.registered()
                || usize::from(index)
                    .checked_sub(1)
                    .and_then(|n| r.eth_line_params.get(n))
                    .is_some_and(|p| p.role == l.role && p.account == l.account && p.code_hash == l.code_hash))
            && l.account != [0; 20]
            && l.state == state::LIVE
            && l.code_changed == 0
            && (book.registered() || ending(s, index)?.is_none()),
        0x34b0,
        1,
    )?;
    Ok(Slot { line: index, account: l.account, ..Default::default() })
}
fn open(s: &mut dyn StateWrite, r: &Rules, i: u8, book: Book) -> Result<(), Fail> {
    let schedule = listing(s, r, i, book)?;
    ensure(load(s, book.family::<Bridge>(), &[i])?.is_none(), 0x1003, 1)?;
    let a = mirror(s, schedule.individual, book, r)?;
    let b = mirror(s, schedule.pooled, book, r)?;
    ensure(
        a.account != b.account
            && schedule.window > 0
            && (book.registered() || !schedule.closing)
            && lines::register_live(s, r.outbox_value_register)?
            && (book.registered() || ending(s, r.outbox_value_register)?.is_none()),
        0x34b0,
        1,
    )?;
    for m in [&a, &b] {
        ensure(load(s, book.contract(), &address_word(&m.account))?.is_none(), 0x34b0, 1)?;
    }
    write(s, book.contract(), &address_word(&a.account), &[i, 1])?;
    write(s, book.contract(), &address_word(&b.account), &[i, 2])?;
    book.store(
        s,
        &[i],
        &Bridge {
            currency: r.currency_asset,
            register: r.outbox_value_register,
            individual: a,
            pooled: b,
            ..Default::default()
        },
    )?;
    Ok(())
}
fn add(a: u64, b: u64) -> Result<u64, ExecError> {
    a.checked_add(b).ok_or(BAD)
}
fn sub(a: u64, b: u64) -> Result<u64, ExecError> {
    a.checked_sub(b).ok_or(BAD)
}
fn age(avg: u64, held: u128, last: u64, total: u128, q: u64, t: u64) -> Result<Age, ExecError> {
    let updated = held.checked_add(total.checked_mul(sub(t, last)?.into()).ok_or(BAD)?).ok_or(BAD)?;
    Ok(Age { avg, held: mul_div(updated, q.into(), total).ok_or(BAD)? })
}
fn read_class(s: &dyn StateView, u: &Units) -> Result<(Work, NftClass), Fail> {
    let w = read_work(s, u)?;
    read_class_of(s, u, w)
}
fn read_work(s: &dyn StateView, u: &Units) -> Result<Work, Fail> {
    let w = typed::get::<Work, _>(s, &keys::work(&u.work))?;
    ensure(w.status != 0, 0x1002, 2)?;
    Ok(w)
}
fn read_class_of(s: &dyn StateView, u: &Units, w: Work) -> Result<(Work, NftClass), Fail> {
    let c = typed::get::<NftClass, _>(s, &keys::nft_class(&u.work, u.class))?;
    ensure(c.numbering != 0, 0x1002, 3)?;
    ensure(matches!(c.numbering, numbering::NONE | numbering::AT_MINT), 0x341a, 3)?;
    ensure((c.numbering == numbering::NONE) == (u.serial == 0), 0x341a, 4)?;
    Ok((w, c))
}
fn terms(c: &NftClass, now: u64) -> &crate::typed::Resale {
    if c.next_resale_ms != 0 && now >= c.next_resale_ms {
        &c.next_resale
    } else {
        &c.resale
    }
}
fn export_inputs(s: &dyn StateView, u: &Units, r: &Rules, now: u64) -> Result<(Work, NftClass, Bridge), Fail> {
    let w = read_work(s, u)?;
    ensure(w.birth_currency == r.currency_asset, 0x3411, 2)?;
    ensure(w.status == Work::OPEN && w.life_state == 0, 0x3410, 2)?;
    ensure(w.no_export == 0, 0x34b1, 2)?;
    ensure(w.mutability == 1, 0x34b2, 2)?;
    let (w, c) = read_class_of(s, u, w)?;
    ensure(c.binding == 1 && c.schedule_steps == 0, 0x3418, 3)?;
    let resale = terms(&c, now);
    ensure(matches!(c.gift_rule, 1 | 2) && resale.base <= resale_base::NEW_HIGH, 0x3419, 3)?;
    ensure(c.pay_asset == ZERO32, 0x34bd, 3)?;
    ensure((1..=8).contains(&c.role) && c.storage != 2, 0x34b2, 3)?;
    let b = Book::for_rules(r).ok_or_else(|| err(0x0107))?.need(s, &[u.bridge], 1)?;
    Ok((w, c, b))
}
/// Read-only partial check, never authorizes export or substitutes for a mirror proof.
#[doc(hidden)]
pub fn export_prefix(s: &dyn StateView, u: &Units, r: &Rules, now: u64) -> Result<(), Fail> {
    ensure(r.private_identity_class(), 0x0107, 0)?;
    export_inputs(s, u, r, now).map(|_| ())
}
// Mint and transfer track a numbered unit's first sale on Unit itself.
// Older schedules keep their original handling of the aggregate counter.
fn aggregate_primary(_cx: &Cx<'_>, _serial: u64) -> bool {
    if _serial != 0 && (chain_tx::actions::active(_cx.params) || tx::registered_mirrors(_cx.params)) {
        return false;
    }
    true
}

fn export_unit(s: &dyn StateView, cx: &Cx<'_>, key: &[u8], holder: B32) -> Result<Unit, Fail> {
    let mut x = typed::get::<Unit, _>(s, key)?;
    ensure(x.status != 0, 0x1002, 4)?;
    // A title written abroad must shed expired stop hints. The export
    // still checks the stored court order before moving the unit.
    x.flags = locks::title_flags(cx, &x);
    ensure(
        x.status == Unit::HELD && x.holder == holder && x.flags & !Unit::PRIMARY_PENDING == 0 && x.lock_ref == ZERO32,
        0x341a,
        4,
    )?;
    ensure(x.vault_hash == ZERO32, 0x3481, 4)?;
    ensure(x.seed_state != 1, 0x345d, 4)?;
    Ok(x)
}

// At the closed register's launch rates the two asset kinds and the
// mirror together need a share of at least 13 (N3.6, K14).
const MINT_REGISTER_SHARE: u8 = 13;

fn export(s: &mut dyn StateWrite, cx: &Cx<'_>, p: B32, u: Units, book: Book) -> Result<(), Fail> {
    pot::fold(s, cx, &u.work, u.class)?;
    let (mut w, mut c, mut b) = export_inputs(s, &u, &cx.params.rules, cx.block.time_ms)?;
    let resale = terms(&c, cx.block.time_ms);
    let i = u.bridge;
    let schedule = listing(s, cx.params, i, book)?;
    let pooled = u.serial == 0;
    let high = pooled && resale.base == resale_base::NEW_HIGH;
    let slot = b.slot(pooled).clone();
    ensure(
        !schedule.closing
            && b.currency == w.birth_currency
            && b.currency == cx.params.currency_asset
            && (!book.registered()
                || (slot.line == if pooled { schedule.pooled } else { schedule.individual }
                    && !end_requested(cx.params, slot.line)))
            && mirror(s, slot.line, book, cx.params)?.account == slot.account,
        0x34b0,
        1,
    )?;
    if book.registered() {
        let reg = lines::line(s, b.register)?.ok_or_else(|| Fail::field(0x2d08, 1))?;
        ensure(reg.share >= MINT_REGISTER_SHARE, 0x34b0, 1)?;
    }
    if book.registered() && pooled {
        cx.meter.add(mirror::charges(cx.params).ok_or(BAD)?.sent_count)?;
    }
    let now = cx.block.time_ms;
    let q = u.quantity;
    let uk = keys::unit(&u.work, u.class, u.serial);
    // For numbered units the Unit itself decides title before any
    // aggregate holding check. Keep the earlier test calendar's order.
    let numbered = if book.registered() && !pooled { Some(export_unit(s, cx, &uk, p)?) } else { None };
    let mut holder = Holder::read(s, &u.work, u.class, &w, &p)?;
    let h = &holder.holding;
    ensure(
        h.quantity.checked_sub(h.locked).and_then(|x| x.checked_sub(h.granted)).is_some_and(|free| free >= q)
            && h.unplaced_qty == 0
            // Auction lots are already locked. Applying both subtractions would reserve them twice.
            && h.lots_out <= h.locked
            && h.quantity.checked_sub(h.lots_out).is_some_and(|available|available>=q)
            && (high || h.lots.is_empty()),
        0x3405,
        5,
    )?;
    let id = asset(&u);
    let n = add(b.count, 1)?;
    let expiry = add(now / 1000, schedule.window)?;
    let issuer = bridge_id(i);
    let rate = if resale.term_end_ms != 0 && now >= resale.term_end_ms {
        0
    } else {
        match resale.base {
            resale_base::PRICE => resale.rate_bps,
            resale_base::GAIN | resale_base::NEW_HIGH => resale.price_rate_bps,
            _ => 0,
        }
    };
    let mut t = Transit {
        status: 1,
        id,
        work: u.work,
        class: u.class,
        serial: u.serial,
        q,
        sender: p,
        principal: cx.header.principal,
        expiry,
        recipient: u.recipient,
        rate,
        sent: now,
        holding: age(h.avg_acquired_ms, h.qty_ms, h.last_update_ms, h.quantity.into(), q, now)?,
        ..Default::default()
    };
    for (owner, a) in
        std::iter::once((&holder.work, &mut t.owned)).chain(holder.collection.as_ref().map(|o| (o, &mut t.collection)))
    {
        guard(owner.quantity >= q.into(), 0x3405)?;
        *a = age(owner.avg_acquired_ms, owner.qty_ms, owner.last_update_ms, owner.quantity, q, now)?;
    }
    let mut abroad = book.abroad(s, &u)?.unwrap_or_default();
    let unit = if pooled {
        t.basis = Basis::product(h.avg_basis, q);
        t.primary = q.saturating_sub(sub(h.quantity, h.primary_qty)?);
        if high {
            abroad.on_high()?;
            t.lots = Lots::export(&mut holder.holding, q)?;
        }
        None
    } else {
        let mut x = match numbered {
            Some(unit) => unit,
            None => export_unit(s, cx, &uk, p)?,
        };
        t.acquired = x.acquired_ms;
        t.primary = u64::from(x.flags & Unit::PRIMARY_PENDING != 0);
        sub(now, x.acquired_ms)?;
        crate::handlers::nft::leave(&mut x, now);
        x.status = 4;
        x.holder = ZERO32;
        x.lock_ref = issuer;
        x.nonce = add(x.nonce, 1)?;
        abroad.last = p;
        abroad.last_identity = cx.header.principal;
        Some(x)
    };
    // The native holder and the still-present Unit are the evidence for
    // export. Reclaims and returns put custody back and never ask to leave.
    if chain_tx::actions::active(cx.params) {
        checked_leave(s, cx, &u.work, u.class, u.serial, &p, q, now, Leave::Export)?;
    }
    if aggregate_primary(cx, u.serial) {
        holder.holding.primary_qty = sub(holder.holding.primary_qty, t.primary)?;
    }
    holder.dispose_for(q, now, &c, u.serial)?;
    c.excluded_qty = add(c.excluded_qty, q)?;
    guard(c.excluded_qty <= sub(c.minted, c.burned)?, 0x3405)?;
    abroad.outbound = add(abroad.outbound, q)?;
    b.count = n;
    b.sent = add(b.sent, q)?;
    b.slot(pooled).live = add(slot.live, q)?;
    if !book.registered() {
        guard(lines::register_live(s, b.register)?, 0x2d08)?;
    }
    let data_hash = Abi::tagged("6529.OutboxNftMint.v1")
        .bytes32(&issuer)
        .uint(n.into())
        .uint(if pooled { 2 } else { 1 })
        .bytes32(&id)
        .uint(q.into())
        .address(&address(&u.recipient)?)
        .bytes32(&u.work)
        .uint(u.class.into())
        .uint(u.serial.into())
        .bytes32(&w.manifest_hash)
        .uint(rate.into())
        .address(&[0; 20])
        .hash();
    let policy_hash =
        Abi::tagged("6529.ProtocolRule.v1").bytes32(&chain_tx::hash::keccak256(b"NFT_BRIDGE")).bytes32(&ZERO32).hash();
    let fields = EntryFields {
        issuer_kind: ob::ISSUER_SYSTEM,
        issuer,
        policy_hash,
        line: slot.account,
        kind: ob::kind::MIRROR_MINT,
        data_hash,
        not_before: now / 1000,
        expires_at: expiry,
        origin: *cx.tx_id,
        ..Default::default()
    };
    let hook_ref = uint_word((u128::from(i) << 64) | u128::from(n));
    if book.registered() {
        cx.meter.add(mirror::charges(cx.params).ok_or(BAD)?.append)?;
    }
    (t.index, _) = outbox::append(s, cx.params, &outbox::Append { fields, register_line: b.register, hook_ref }, now)?;
    let exporter = if book.registered() { cx.header.principal } else { p };
    let sent_root = |root: &B32| event_root(root, 52, now, cx.tx_id, &exporter, &issuer, class_quantity(u.class, q), 0);
    if let Some(mut x) = unit {
        x.history_root = sent_root(&x.history_root);
        typed::put(s, &uk, &x)?;
    } else {
        w.provenance_root = sent_root(&w.provenance_root);
        typed::put(s, &keys::work(&u.work), &w)?;
        let sk = book.sent_key(&u, &p, cx.header.principal);
        let mut sc = book.read::<Sent>(s, &sk)?.unwrap_or_default();
        sc.open = add(sc.open, q)?;
        book.save_count(s, &sk, &sc)?;
    }
    holder.write_class(s, &u.work, u.class, &w, &c)?;
    typed::put(s, &keys::nft_class(&u.work, u.class), &c)?;
    book.store(s, &[i], &b)?;
    book.save_abroad(s, &u, &abroad)?;
    book.store(s, &transit(i, n), &t)?;
    Ok(())
}

// The hook also runs in the expiry queue. Choose the bridge that owns
// this entry from state, even if the register or the currency has changed.
fn entry_book<V: StateView + ?Sized>(s: &V, e: &OutboxEntry) -> Result<Option<Book>, ExecError> {
    let i = e.hook_ref[23];
    if e.kind != ob::kind::MIRROR_MINT
        || e.issuer_kind != ob::ISSUER_SYSTEM
        || !(1..=3).contains(&i)
        || e.hook_ref[..23] != [0; 23]
        || e.issuer != bridge_id(i)
    {
        return Ok(None);
    }
    if load(s, NF6.family::<Bridge>(), &[i])?.is_some() {
        return Ok(Some(NF6));
    }
    #[cfg(any(test, feature = "test-clock"))]
    if load(s, SCHEDULE, &[i])?.is_some() {
        return Ok(Some(records::PREVIEW));
    }
    Ok(None)
}

pub(crate) fn enabled<V: StateView + ?Sized>(s: &V, e: &OutboxEntry) -> Result<bool, ExecError> {
    Ok(entry_book(s, e)?.is_some())
}

pub(crate) fn on_end(s: &mut dyn StateWrite, e: &OutboxEntry, index: u64, out: u8) -> Result<(), ExecError> {
    let Some(book) = entry_book(s, e)? else { return Ok(()) };
    let i = e.hook_ref[23];
    let tk = &e.hook_ref[23..];
    let Some(mut b) = book.read::<Bridge>(s, &[i])? else { return Ok(()) };
    let Some(mut t) = book.read::<Transit>(s, tk)?.filter(|t| {
        t.status == 1
            && t.index == index
            && t.expiry == e.expires_at
            && b.register == e.register_line
            && b.slot(t.serial == 0).account == e.line
    }) else {
        b.faults = b.faults.saturating_add(1);
        return book.store(s, &[i], &b);
    };
    let q = t.q;
    if out == ob::outcome::EXECUTED {
        let u = t.units(i);
        let mut a = book.abroad(s, &u)?.ok_or(BAD)?;
        a.outbound = sub(a.outbound, q)?;
        a.minted = add(a.minted, q)?;
        a.basis = a.basis.plus(&t.basis)?;
        if t.serial == 0 && t.lots.total()? == 0 && a.on_base == 1 {
            a.add_plain(q, &t.basis)?;
        }
        book.save_abroad(s, &u, &a)?;
        if t.serial == 0 {
            let sk = book.sent_key(&u, &t.sender, t.principal);
            let mut sc = book.read::<Sent>(s, &sk)?.ok_or(BAD)?;
            sc.open = sub(sc.open, q)?;
            sc.home = add(sc.home, q)?;
            sc.lots.merge(t.lots)?;
            book.save_count(s, &sk, &sc)?;
        }
        remove(s, book.family::<Transit>(), tk)?;
        b.executed = add(b.executed, q)?;
    } else if out == ob::outcome::EXPIRED {
        let slot = b.slot(t.serial == 0);
        slot.live = sub(slot.live, q)?;
        b.expired = add(b.expired, q)?;
        t.status = 2;
        book.store(s, tk, &t)?;
    } else {
        return Err(BAD);
    }
    book.store(s, &[i], &b)
}
// Reverse only the age effect of acquiring the saved share at the present time.
fn restore(
    age: &Age,
    prior_avg: u64,
    total: u128,
    avg: &mut u64,
    held: &mut u128,
    t: &Transit,
    now: u64,
) -> Result<(), ExecError> {
    let q = u128::from(t.q);
    let prior = total.checked_sub(q).ok_or(BAD)?;
    let diff = prior_avg.abs_diff(age.avg);
    let step = if prior_avg >= age.avg { mul_div(diff.into(), prior, total) } else { mul_div(diff.into(), q, total) }
        .ok_or(BAD)?;
    *avg = add(age.avg.min(prior_avg), u64::try_from(step).map_err(|_| BAD)?)?;
    *held =
        held.checked_add(age.held).and_then(|v| v.checked_add(q * u128::from(now.checked_sub(t.sent)?))).ok_or(BAD)?;
    Ok(())
}
enum Home<'a> {
    Expired(&'a Transit),
    Burned { burner: B32, previous: B32, fee: u128, lots: Lots },
}
fn bring(
    s: &mut dyn StateWrite,
    u: &Units,
    w: &Work,
    c: &mut NftClass,
    (holder, unit_basis): (B32, u128),
    cx: &Cx<'_>,
    home: Home<'_>,
) -> Result<(), Fail> {
    let q = u.quantity;
    let now = cx.block.time_ms;
    let (saved, other, previous, fee, lots) = match home {
        Home::Expired(t) => (Some(t), t.sender, t.sender, 0, t.lots.clone()),
        Home::Burned { burner, previous, fee, lots } => (None, burner, previous, fee, lots),
    };
    let recipient = if tx::registered_mirrors(cx.params) { cx.header.principal } else { holder };
    let came_home =
        |root: &B32| event_root(root, 53, now, cx.tx_id, &recipient, &other, class_quantity(u.class, u.quantity), fee);
    let mut h = Holder::read(s, &u.work, u.class, w, &holder)?;
    ensure(h.holding.lots_out <= h.holding.locked && h.holding.locked <= h.holding.quantity, 0x3419, 3)?;
    if u.serial == 0 && terms(c, now).base == resale_base::NEW_HIGH {
        lots.acquire(&mut h.holding, q, unit_basis)?;
    } else {
        h.holding.lots.clear();
    }
    let mut basis = unit_basis;
    if u.serial != 0 {
        let uk = keys::unit(&u.work, u.class, u.serial);
        let mut unit = typed::get::<Unit, _>(s, &uk)?;
        ensure(unit.status == 4 && unit.holder == ZERO32 && unit.lock_ref == bridge_id(u.bridge), 0x34b7, 8)?;
        unit.status = Unit::HELD;
        unit.holder = holder;
        unit.lock_ref = ZERO32;
        unit.nonce = add(unit.nonce, 1)?;
        if let Some(t) = saved {
            unit.acquired_ms = t.acquired;
            unit.total_held_ms = sub(unit.total_held_ms, sub(t.sent, t.acquired)?)?;
        } else {
            unit.acquired_ms = now;
            if unit.flags & Unit::PRIMARY_PENDING != 0 {
                if creator_side(s, &holder, w, cx.params.heirs)?.0 {
                    if aggregate_primary(cx, u.serial) {
                        h.holding.primary_qty = add(h.holding.primary_qty, 1)?;
                    }
                } else {
                    unit.flags &= !Unit::PRIMARY_PENDING;
                }
            }
            if previous != holder {
                unit.holder_count = unit.holder_count.checked_add(1).ok_or(BAD)?;
                unit.transfer_count = unit.transfer_count.checked_add(1).ok_or(BAD)?;
            }
        }
        basis = unit.basis;
        unit.history_root = came_home(&unit.history_root);
        typed::put(s, &uk, &unit)?;
    } else {
        let mut work = w.clone();
        work.provenance_root = came_home(&work.provenance_root);
        typed::put(s, &keys::work(&u.work), &work)?;
    }
    let avg = h.holding.avg_acquired_ms;
    let owned = h.work.avg_acquired_ms;
    let collection = h.collection.as_ref().map_or(0, |o| o.avg_acquired_ms);
    h.acquire_for(q, now, basis, c, u.serial)?;
    if let Some(t) = saved {
        if aggregate_primary(cx, u.serial) {
            h.holding.primary_qty = add(h.holding.primary_qty, t.primary)?;
        }
        restore(
            &t.holding,
            avg,
            h.holding.quantity.into(),
            &mut h.holding.avg_acquired_ms,
            &mut h.holding.qty_ms,
            t,
            now,
        )?;
        restore(&t.owned, owned, h.work.quantity, &mut h.work.avg_acquired_ms, &mut h.work.qty_ms, t, now)?;
        if let Some(o) = &mut h.collection {
            restore(&t.collection, collection, o.quantity, &mut o.avg_acquired_ms, &mut o.qty_ms, t, now)?;
        }
    }
    h.write_class(s, &u.work, u.class, w, c)?;
    c.excluded_qty = sub(c.excluded_qty, q)?;
    typed::put(s, &keys::nft_class(&u.work, u.class), c)?;
    Ok(())
}
fn reclaim(s: &mut dyn StateWrite, cx: &Cx<'_>, p: B32, i: u8, n: u64, book: Book) -> Result<(), Fail> {
    let tk = transit(i, n);
    let mut t: Transit = book.need(s, &tk, 2)?;
    ensure(same_sender(s, cx, p, t.sender, t.principal)?, 0x1004, 2)?;
    let charges = mirror::charges(cx.params);
    if book.registered() && t.serial == 0 {
        cx.meter.add(charges.ok_or(BAD)?.sent_count)?;
    }
    if t.status == 1 {
        if book.registered() {
            cx.meter.add(charges.ok_or(BAD)?.settle)?;
        }
        ensure(outbox::settle(s, t.index, cx.block.height)?.0 == ob::settled::GONE, 0x34b4, 2)?;
        t = book.need(s, &tk, 2)?;
        // Only the expiry hook can change an outbound transit to returnable.
        if book.registered() && t.status == 2 {
            cx.meter.add(charges.ok_or(BAD)?.expiry)?;
        }
    }
    ensure(t.status == 2, 0x34b4, 2)?;
    let u = t.units(i);
    pot::fold(s, cx, &u.work, u.class)?;
    let (w, mut c) = read_class(s, &u)?;
    let mut a = book.abroad(s, &u)?.ok_or_else(|| Fail::field(0x1002, 2))?;
    a.outbound = sub(a.outbound, t.q)?;
    if t.serial == 0 {
        let sk = book.sent_key(&u, &t.sender, t.principal);
        let mut sc: Sent = book.need(s, &sk, 2)?;
        sc.open = sub(sc.open, t.q)?;
        book.save_count(s, &sk, &sc)?;
    }
    bring(s, &u, &w, &mut c, (p, t.basis.average(t.q)?.0), cx, Home::Expired(&t))?;
    book.save_abroad(s, &u, &a)?;
    remove(s, book.family::<Transit>(), &tk)?;
    Ok(())
}
#[cfg(any(test, feature = "test-clock"))]
const RETURN_WAIT_MS: u64 = 30 * 86_400_000;
fn same_sender(s: &dyn StateView, cx: &Cx<'_>, wallet: B32, from: B32, id: B32) -> Result<bool, ExecError> {
    if id == ZERO32 {
        Ok(from == wallet)
    } else {
        crate::heirs::acts_for(s, cx.params, &cx.header.principal, &id)
    }
}

fn may_take(
    s: &dyn StateView,
    cx: &Cx<'_>,
    wallet: B32,
    kind: u8,
    recipient: B32,
    burner: B32,
    at: u64,
) -> Result<bool, ExecError> {
    let p = cx.header.principal;
    let bound = |w: &B32| -> Result<bool, ExecError> {
        let Some(address) = word_address(w) else { return Ok(false) };
        let Some(id) = crate::policy::bound_to(s, &address)? else { return Ok(false) };
        crate::heirs::acts_for(s, cx.params, &p, &id)
    };
    if p == ZERO32 {
        return Ok(kind == 2 && wallet == recipient);
    }
    let named = match kind {
        1 => crate::heirs::acts_for(s, cx.params, &p, &recipient)?,
        2 => bound(&recipient)?,
        _ => false,
    };
    let wait = cx.params.nft_return_wait_ms;
    #[cfg(any(test, feature = "test-clock"))]
    let wait = if tx::registered_mirrors(cx.params) { wait } else { RETURN_WAIT_MS };
    Ok(named || (cx.block.time_ms.checked_sub(at).is_some_and(|age| age >= wait) && bound(&burner)?))
}
// The validated shares total 10,000. pay_shares gives the first address
// everything left after the other rounded-down shares. A zero part pays
// nobody and adds no work.
fn split_payees(fee: u128, shares: &[&chain_tx::nft_ops::Share]) -> u64 {
    let mut first = fee;
    let mut count = 0;
    for s in shares.iter().skip(1) {
        let paid = fee * u128::from(s.bps) / 10_000;
        count += u64::from(paid != 0);
        first -= paid;
    }
    count + u64::from(first != 0)
}

// A switch can return only copies sent through a pair already on the
// schedule. RECLAIM must have its own Transit. RETURN needs an
// Arrival, a minted quantity in Abroad and the original bridge record.
// Neither path depends on the mirror still accepting new exports.
fn action_book(s: &dyn StateView, r: &Rules, op: &Nft) -> Result<Book, Fail> {
    if let Some(book) = Book::for_rules(r) {
        return Ok(book);
    }
    let (code, i) = match op {
        Nft::Reclaim(i, _) => (tx::RECLAIM, *i),
        Nft::Return { units, .. } => (tx::RETURN, units.bridge),
        _ => return Err(err(0x0107)),
    };
    guard(tx::prior_mirror_exit(code, r), 0x0107)?;
    listing(s, r, i, NF6)?;
    Ok(NF6)
}

pub(super) fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, op: Nft) -> Result<(), Fail> {
    let book = action_book(s, cx.params, &op)?;
    let principal = cx.header.principal;
    guard(!book.registered() || principal != ZERO32, 0x0205)?;
    // Opening writes no title. Other operations use the signing wallet's native holdings.
    let shared = book.registered() && matches!(op, Nft::Open(_));
    let address = wallet_address(s, cx.signer, principal, shared)?;
    if principal == ZERO32 {
        guard(crate::policy::bound_to(s, &address)?.is_none(), 0x2101)?;
    }
    let p = address_word(&address);
    match op {
        Nft::Open(i) => open(s, cx.params, i, book),
        Nft::Export(u) => export(s, cx, p, u, book),
        Nft::Reclaim(i, n) => reclaim(s, cx, p, i, n, book),
        Nft::Return { units: u, kind, sender, fee, min_basis, count_of } => {
            pot::fold(s, cx, &u.work, u.class)?;
            let (w, mut c) = read_class(s, &u)?;
            let k = pair(u.bridge, &asset(&u));
            let ak = arrival(&k, kind, &u.recipient, &sender);
            let mut burn: Arrival = book.need(s, &ak, 7)?;
            ensure(may_take(s, cx, p, kind, u.recipient, sender, burn.time)?, 0x1004, 6)?;
            let mut a = book.abroad(s, &u)?.unwrap_or_default();
            let q = u.quantity;
            ensure(burn.q >= q && a.minted >= q, 0x34b7, 8)?;
            let (unit_basis, share) = a.basis.portion(q, a.minted)?;
            ensure(u.serial != 0 || unit_basis >= min_basis, 0x34b5, 10)?;
            let count_identity = if count_of == ZERO32 {
                principal
            } else {
                ensure(crate::heirs::acts_for(s, cx.params, &principal, &count_of)?, 0x1004, 11)?;
                count_of
            };
            let mut b: Bridge = book.need(s, &[u.bridge], 1)?;
            b.taken = add(b.taken, q)?;
            let sk = book.sent_key(&u, &p, count_identity);
            if book.registered() && u.serial == 0 {
                cx.meter.add(mirror::charges(cx.params).ok_or(BAD)?.sent_count)?;
            }
            let count = if u.serial == 0 { book.read::<Sent>(s, &sk)? } else { None };
            let own = if u.serial == 0 {
                count.as_ref().map_or(0, |sc| sc.home.min(q))
            } else {
                u64::from(same_sender(s, cx, p, a.last, a.last_identity)?)
            };
            let due = if c.gift_rule == 2 && w.birth_currency == cx.params.currency_asset {
                c.gift_fee.checked_mul(u128::from(q - own))
            } else {
                Some(0)
            };
            ensure(due == Some(fee) && fee <= b::AMOUNT_MAX, 0x3417, 9)?;
            if fee > 0 {
                let cur = &w.birth_currency;
                let (kind, payer) = if principal == ZERO32 {
                    (keys::HolderKind::Address, p)
                } else {
                    (keys::HolderKind::Principal, principal)
                };
                ensure(money::balance(s, kind, &payer, cur)? >= fee, 0x1007, 9)?;
                let split =
                    typed::get::<crate::typed::Split, _>(s, &keys::split(&u.work, chain_tx::nft_ops::split::RESALE))?;
                let shares = split.shares.iter().collect::<Vec<_>>();
                ensure(
                    shares.len() <= 32
                        && shares.iter().all(|x| {
                            x.recipient_kind == 2 && x.recipient != ZERO32 && word_address(&x.recipient).is_some()
                        })
                        && shares.iter().map(|x| u32::from(x.bps)).sum::<u32>() == 10_000,
                    0x3417,
                    9,
                )?;
                guard(cx.params.held_money && held_money::held(s, cx.tx_id, cur)? == 0, 0x3417)?;
                if principal == ZERO32 {
                    held_money::hold(s, cx.params, &address, cx.tx_id, cur, fee)?;
                } else {
                    money::debit(s, keys::HolderKind::Principal, &principal, cur, fee)?;
                    money::credit(s, held_money::KIND, cx.tx_id, cur, fee)?;
                }
                if book.registered() {
                    let paid = split_payees(fee, &shares);
                    cx.meter.add(paid * mirror::charges(cx.params).ok_or(BAD)?.split_payment)?;
                }
                market::pay_shares(s, cx.tx_id, cur, &shares, fee, 10_000, cx.block.height)?;
            }
            let mut sc = count.unwrap_or_default();
            let lots = if u.serial == 0 {
                sc.lots.home(&mut a, q, own, terms(&c, cx.block.time_ms).base == resale_base::NEW_HIGH)?
            } else {
                Lots::default()
            };
            if own > 0 && u.serial == 0 {
                sc.home -= own;
                book.save_count(s, &sk, &sc)?;
            }
            bring(
                s,
                &u,
                &w,
                &mut c,
                (p, unit_basis),
                cx,
                Home::Burned { burner: sender, previous: if own == 1 { p } else { ZERO32 }, fee, lots },
            )?;
            a.minted -= q;
            a.basis = a.basis.minus(&share)?;
            burn.q -= q;
            if burn.q == 0 {
                remove(s, book.family::<Arrival>(), &ak)?;
            } else {
                book.store(s, &ak, &burn)?;
            }
            book.save_abroad(s, &u, &a)?;
            book.store(s, &[u.bridge], &b)?;
            Ok(())
        }
    }
}
// A paid export can still receive its final event after a change of
// currency. That event records an Arrival and grants no export rights.
fn burn_book(r: &Rules) -> Option<Book> {
    if tx::registered_mirrors(r) {
        Some(NF6)
    } else {
        Book::for_rules(r)
    }
}

pub(crate) fn handles_burn(r: &Rules) -> bool {
    burn_book(r).is_some()
}
pub(crate) fn on_burn(
    s: &mut dyn StateWrite,
    rules: &Rules,
    account: &[u8; 20],
    e: &chain_tx::eth_lines::EthEvent,
    now: u64,
) -> Result<&'static str, ExecError> {
    use chain_tx::hash::word_u64;
    let Some(book) = burn_book(rules) else { return Ok("to nobody") };
    if !chain_tx::eth_lines::is_nft_burn(&e.topics) || e.data_length != 160 || e.data.len() != 160 {
        return Ok("malformed");
    }
    let Some(c) = load(s, book.contract(), &address_word(account))? else { return Ok("unknown mirror") };
    let [i, slot] = c.as_slice() else { return Err(BAD) };
    if !(1..=3).contains(i) || !(1..=2).contains(slot) {
        return Err(BAD);
    }
    let mut b = book.read::<Bridge>(s, &[*i])?.ok_or(BAD)?;
    let m = b.slot(*slot == 2);
    if m.line != e.line || m.account != *account {
        return Ok("wrong mirror");
    }
    let seq = word_u64(&e.topics[1]).unwrap_or(0);
    if seq <= m.seen {
        b.faults = b.faults.saturating_add(1);
        book.store(s, &[*i], &b)?;
        return Ok("old burn");
    }
    let gap = seq != m.seen + 1;
    m.seen = seq;
    if gap {
        b.faults = b.faults.saturating_add(1);
    }
    let mut data = &e.data[..];
    let id = B32::decode(&mut data)?;
    let q = word_u64(&B32::decode(&mut data)?).unwrap_or(0);
    let kind = word_u64(&B32::decode(&mut data)?).unwrap_or(0);
    let p = B32::decode(&mut data)?;
    let sender = B32::decode(&mut data)?;
    if q == 0
        || q > i64::MAX as u64
        || (*slot == 1 && q != 1)
        || !matches!(kind, 1 | 2)
        || p == ZERO32
        || sender == ZERO32
        || word_address(&sender).is_none()
    {
        b.faults = b.faults.saturating_add(1);
        book.store(s, &[*i], &b)?;
        return Ok("invalid burn");
    }
    let ak = arrival(&pair(*i, &id), kind as u8, &p, &sender);
    let mut a = book.read::<Arrival>(s, &ak)?.unwrap_or_default();
    a.q = a.q.saturating_add(q);
    a.time = now;
    let m = b.slot(*slot == 2);
    m.live = m.live.saturating_sub(q);
    b.burned = b.burned.saturating_add(q);
    book.store(s, &ak, &a)?;
    book.store(s, &[*i], &b)?;
    Ok("NFT burn")
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::{cx, BLOCK};
    use crate::typed::{EthInput, EthLine};
    use chain_state::State;
    use chain_tx::eth_input::{no_events, EthHead};
    use chain_tx::eth_lines::{EthEvent, EthEvents, EventKind};
    use chain_tx::header::TxHeader;
    use chain_tx::rules::EthStart;
    const W: B32 = [55; 32];
    fn call(s: &mut State, r: &Rules, a: u8, code: u16, body: Vec<Value>, t: u64) -> Result<(), Fail> {
        let p = Params::lone(r.clone());
        let block = crate::Block { time_ms: t, ..BLOCK };
        let h = TxHeader { key_type: 1, fee_mode: 3, key_id: address_word(&[a; 20]), ..Default::default() };
        let signer = Signer::PreIdentity { address: [a; 20] };
        super::super::run(s, &Cx { block: &block, ..cx(&h, &signer, &p) }, code, &Value::Struct(body))
    }
    #[test]
    fn return_price_counts_only_addresses_paid_by_the_split() {
        let share = |i, bps| chain_tx::nft_ops::Share { recipient_kind: 2, recipient: address_word(&[i; 20]), bps };
        let rows = [share(1, 1000), share(2, 6000), share(3, 3000)];
        let shares = rows.each_ref();
        let cur = ids::asset_fake6529();
        for (fee, expected) in [(1, [1, 0, 0]), (2, [1, 1, 0]), (4, [1, 2, 1]), (10, [1, 6, 3])] {
            let mut s = State::new();
            money::credit(&mut s, held_money::KIND, &W, &cur, fee).unwrap();
            market::pay_shares(&mut s, &W, &cur, &shares, fee, 10_000, 123).unwrap();
            let got = shares.map(|r| money::balance(&s, keys::HolderKind::Address, &r.recipient, &cur).unwrap());
            assert_eq!(got, expected);
            assert_eq!(held_money::held(&s, &W, &cur).unwrap(), 0);
            assert_eq!(split_payees(fee, &shares), got.iter().filter(|x| **x > 0).count() as u64);
        }
    }

    #[test]
    fn return_authority_checks_identity_binding_heir_and_exact_burner_deadline() {
        let (mut s, mut r) = state_for(1);
        r.heirs = true;
        let p = Params::lone(r);
        let id = [44; 32];
        let old = [45; 32];
        let wallet = address_word(&[7; 20]);
        bind_test_person(&mut s, 7, id);
        let mut person = typed::get::<Principal, _>(&s, &keys::principal(&id)).unwrap();
        person.merged_from = vec![old];
        typed::put(&mut s, &keys::principal(&id), &person).unwrap();
        let h = TxHeader { principal: id, key_id: wallet, key_type: 1, fee_mode: 3, ..Default::default() };
        let signer = Signer::Wallet { address: [7; 20] };
        let take = |kind, recipient, t| {
            let block = crate::Block { time_ms: t, ..BLOCK };
            let c = Cx { block: &block, ..cx(&h, &signer, &p) };
            may_take(&s, &c, wallet, kind, recipient, wallet, 100).unwrap()
        };
        assert!(take(1, id, 101));
        assert!(take(1, old, 101));
        assert!(take(2, wallet, 101));
        assert!(!take(1, wallet, 101));
        assert!(!take(2, address_word(&[8; 20]), RETURN_WAIT_MS + 99));
        assert!(take(2, address_word(&[8; 20]), RETURN_WAIT_MS + 100));
        assert_ne!(sent(&[], &wallet, ZERO32), sent(&[], &wallet, wallet));
    }
    fn state_for(serial: u64) -> (State, Rules) {
        let mut r = Rules::eth_lines_preview([1; 32], EthStart { number: 64, hash: [5; 32], timestamp: 1000 });
        r.version = 19;
        r.held_money = true;
        r.ops.extend([(tx::EXPORT, 1), (tx::RETURN, 1), (tx::OPEN, 1), (tx::RECLAIM, 1)]);
        r.outbox_value_register = 1;
        let mut s = State::new();
        let head = EthHead { number: 64, timestamp: 1000, ..Default::default() };
        typed::put(&mut s, &keys::eth_input(), &EthInput { seq: 1, head, ..Default::default() }).unwrap();
        lines::open(&mut s, &r).unwrap();
        for (n, role) in [(1, 6), (2, 8), (3, 8)] {
            typed::put(
                &mut s,
                &keys::eth_line(n),
                &EthLine { role, account: [n as u8; 20], state: state::LIVE, from_block: 65, ..Default::default() },
            )
            .unwrap();
        }
        let open = vec![Value::Uint(1)];
        assert_eq!(call(&mut s, &r, 5, tx::OPEN, open.clone(), 1000), Err(Fail::field(0x1002, 1)));
        put(&mut s, SCHEDULE, &[1], &Schedule { a: 2, b: 3, window: 86400, closing: 0 }).unwrap();
        call(&mut s, &r, 5, tx::OPEN, open.clone(), 1000).unwrap();
        assert_eq!(call(&mut s, &r, 5, tx::OPEN, open, 1000), Err(Fail::field(0x1003, 1)));
        let w = Work {
            birth_currency: r.currency_asset,
            status: Work::OPEN,
            mutability: 1,
            manifest_hash: [2; 32],
            collection_id: [9; 32],
            ..Default::default()
        };
        let pooled = serial == 0;
        let q = if pooled { 10 } else { 1 };
        let c = NftClass {
            binding: 1,
            role: 1,
            numbering: if pooled { 1 } else { 2 },
            gift_rule: 1,
            minted: q,
            ..Default::default()
        };
        typed::put(&mut s, &keys::work(&W), &w).unwrap();
        typed::put(&mut s, &keys::nft_class(&W, 1), &c).unwrap();
        let p = address_word(&[5; 20]);
        let mut holder = Holder::read(&s, &W, 1, &w, &p).unwrap();
        holder.acquire(q, 1000, 50).unwrap();
        holder.write(&mut s, &W, 1, &w).unwrap();
        if !pooled {
            typed::put(
                &mut s,
                &keys::unit(&W, 1, serial),
                &Unit { status: Unit::HELD, holder: p, basis: 50, acquired_ms: 1000, ..Default::default() },
            )
            .unwrap();
        }
        (s, r)
    }
    fn send(s: &mut State, r: &Rules, serial: u128, q: u128) -> Result<(), Fail> {
        call(
            s,
            r,
            5,
            tx::EXPORT,
            vec![
                Value::Uint(1),
                Value::b32(&W),
                Value::Uint(1),
                Value::Uint(serial),
                Value::Uint(q),
                Value::b32(&address_word(&[6; 20])),
            ],
            2000,
        )
    }
    #[test]
    fn wide_pooled_basis_preserves_the_last_remainder() {
        let n = i64::MAX as u64;
        let high = Basis::product(b::AMOUNT_MAX, n);
        assert!(high.hi > 0);
        assert_eq!(high.average(n).unwrap(), (b::AMOUNT_MAX, 0));
        let sum = high.plus(&Basis::product(b::AMOUNT_MAX - 1, n)).unwrap();
        let (average, first) = sum.portion(n, 2 * n).unwrap();
        assert_eq!(average, b::AMOUNT_MAX - 1);
        let rest = sum.minus(&first).unwrap();
        let (_, second) = rest.portion(n, n).unwrap();
        assert_eq!(first.plus(&second).unwrap(), sum);
        assert_eq!(sum.portion(2 * n, 2 * n).unwrap().1, sum);
        assert!(sum.average(0).is_err());
    }
    #[test]
    fn static_export_guards_reject_restricted_and_unplaced_units_without_receipts() {
        // Export consults the persisted class, independent of local release maturity.
        // These are isolated postconditions, not authorization for a release operation.
        for (binding, steps, aggregate, mark, code, field) in [
            (2, 0, 0, false, 0x3418, 3),
            (1, 1, 0, false, 0x3418, 3),
            (1, 0, 1, true, 0x3405, 5),
            (1, 0, 0, true, 0x341a, 4),
        ] {
            let (mut s, r) = state_for(1);
            let class = keys::nft_class(&W, 1);
            let mut c = typed::get::<NftClass, _>(&s, &class).unwrap();
            c.binding = binding;
            c.schedule_steps = steps;
            typed::put(&mut s, &class, &c).unwrap();
            let owner = address_word(&[5; 20]);
            let holding = keys::holding(&W, 1, &owner);
            let mut h = typed::get::<crate::typed::Holding, _>(&s, &holding).unwrap();
            h.unplaced_qty = aggregate;
            typed::put(&mut s, &holding, &h).unwrap();
            let key = keys::unit(&W, 1, 1);
            let mut unit = typed::get::<Unit, _>(&s, &key).unwrap();
            if mark {
                unit.flags |= Unit::UNPLACED;
            }
            typed::put(&mut s, &key, &unit).unwrap();
            let before = s.roots();
            assert_eq!(send(&mut s, &r, 1, 1), Err(Fail::field(code, field)));
            assert_eq!(s.roots(), before);
            assert_eq!(typed::get::<Unit, _>(&s, &key).unwrap(), unit);
            assert!(get::<Transit>(&s, TRANSIT, &transit(1, 1)).unwrap().is_none());
            let receipt = ids::receipt_id(&crate::handlers::testkit::TX_ID, 1);
            assert!(!chain_state::records::exists(&s, &keys::receipt(&receipt)).unwrap());
        }
    }
    #[test]
    fn auction_reservations_are_neither_exported_nor_double_counted() {
        use crate::typed::{Holding, Lot};
        let (mut s, r) = state_for(0);
        let k = keys::nft_class(&W, 1);
        let mut c = typed::get::<NftClass, _>(&s, &k).unwrap();
        c.resale.base = resale_base::NEW_HIGH;
        typed::put(&mut s, &k, &c).unwrap();
        let k = keys::holding(&W, 1, &address_word(&[5; 20]));
        let mut h = typed::get::<Holding, _>(&s, &k).unwrap();
        h.locked = 3;
        h.lots_out = 3;
        h.granted = 1;
        h.lots = vec![Lot { quantity: 7, high: 11 }];
        typed::put(&mut s, &k, &h).unwrap();
        assert_eq!(send(&mut s, &r, 0, 7), Err(Fail::field(0x3405, 5)));
        send(&mut s, &r, 0, 6).unwrap();
        let rem = typed::get::<Holding, _>(&s, &k).unwrap();
        assert_eq!((rem.quantity, rem.locked, rem.granted, rem.lots_out), (4, 3, 1, 3));
        assert_eq!(rem.lots, vec![Lot { quantity: 1, high: 11 }]);
    }
    #[test]
    fn bound_owner_recovers_high_lots_by_expiry_or_mint_and_return() {
        use crate::typed::Lot;
        let (mut s, r) = state_for(0);
        let id = [40; 32];
        let address = [5; 20];
        let wallet = address_word(&address);
        bind_test_person(&mut s, 5, id);
        let mut class = typed::get::<NftClass, _>(&s, &keys::nft_class(&W, 1)).unwrap();
        class.next_resale_ms = 2000;
        class.next_resale.base = resale_base::NEW_HIGH;
        class.next_resale.rate_bps = 1500;
        class.next_resale.price_rate_bps = 350;
        assert_eq!(terms(&class, 1999).base, resale_base::NONE);
        class.gift_rule = 2;
        class.gift_fee = 7;
        typed::put(&mut s, &keys::nft_class(&W, 1), &class).unwrap();
        let key = keys::holding(&W, 1, &wallet);
        let mut held = typed::get::<crate::typed::Holding, _>(&s, &key).unwrap();
        let original = vec![Lot { quantity: 7, high: 80 }, Lot { quantity: 3, high: 9 }];
        held.lots = original.clone();
        typed::put(&mut s, &key, &held).unwrap();
        let p = Params::lone(r.clone());
        let header = TxHeader { principal: id, key_id: wallet, key_type: 1, fee_mode: 3, ..Default::default() };
        let signer = Signer::Wallet { address };
        let invoke = |s: &mut State, t, code, body| {
            let block = crate::Block { time_ms: t, ..BLOCK };
            super::super::run(s, &Cx { block: &block, ..cx(&header, &signer, &p) }, code, &Value::Struct(body))
        };
        assert_eq!(send(&mut s, &r, 0, 4), Err(err(0x2101)));
        let burner = address_word(&[6; 20]);
        invoke(
            &mut s,
            2000,
            tx::EXPORT,
            vec![Value::Uint(1), Value::b32(&W), Value::Uint(1), Value::Uint(0), Value::Uint(4), Value::b32(&burner)],
        )
        .unwrap();
        let t: Transit = required(&s, TRANSIT, &transit(1, 1), 2).unwrap();
        assert_eq!((t.rate, t.lots.total().unwrap()), (350, 4));
        let read = |s: &State| typed::get::<crate::typed::Holding, _>(s, &key).unwrap();
        assert_eq!(read(&s).lots, vec![Lot { quantity: 6, high: 80 }]);
        let entry = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(0)).unwrap();
        let mut expired = s.copy_full();
        on_end(&mut expired, &entry, 0, ob::outcome::EXPIRED).unwrap();
        invoke(&mut expired, 90_000_000, tx::RECLAIM, vec![Value::Uint(1), Value::Uint(1)]).unwrap();
        assert_eq!(read(&expired).lots, original);
        on_end(&mut s, &entry, 0, ob::outcome::EXECUTED).unwrap();
        let k = pair(1, &t.id);
        let ak = arrival(&k, 1, &id, &burner);
        put(&mut s, ARRIVAL, &ak, &Arrival { q: 4, time: 3000 }).unwrap();
        let take = |s: &mut State, t, q, count| {
            invoke(
                s,
                t,
                tx::RETURN,
                vec![
                    Value::Uint(1),
                    Value::b32(&W),
                    Value::Uint(1),
                    Value::Uint(0),
                    Value::Uint(1),
                    Value::b32(&id),
                    Value::b32(&burner),
                    Value::Uint(q),
                    Value::Uint(0),
                    Value::Uint(50),
                    Value::b32(&count),
                ],
            )
        };
        assert_eq!(take(&mut s, 4000, 1, [88; 32]), Err(Fail::field(0x1004, 11)));
        take(&mut s, 4000, 1, id).unwrap();
        assert_eq!(read(&s).lots, vec![Lot { quantity: 7, high: 80 }]);
        take(&mut s, 5000, 3, ZERO32).unwrap();
        assert_eq!(read(&s).lots, original);
        assert!(get::<Sent>(&s, SENT, &sent(&k, &wallet, id)).unwrap().is_none());
        assert!(get::<Arrival>(&s, ARRIVAL, &ak).unwrap().is_none());
    }
    #[test]
    fn expired_restores_all_three_ages() {
        for (serial, q) in [(1, 1), (0, 3)] {
            let (mut s, r) = state_for(serial);
            if serial == 1 {
                let k = keys::unit(&W, 1, 1);
                let mut x = typed::get::<Unit, _>(&s, &k).unwrap();
                x.vault_hash = [1; 32];
                typed::put(&mut s, &k, &x).unwrap();
                assert_eq!(send(&mut s, &r, 1, 1), Err(Fail::field(0x3481, 4)));
                x.vault_hash = ZERO32;
                typed::put(&mut s, &k, &x).unwrap();
            }
            send(&mut s, &r, serial.into(), q).unwrap();
            let back =
                |s: &mut State, a: u8| call(s, &r, a, tx::RECLAIM, vec![Value::Uint(1), Value::Uint(1)], 90_000_000);
            assert_eq!(back(&mut s, 6), Err(Fail::field(0x1004, 2)));
            assert_eq!(back(&mut s, 5), Err(Fail::field(0x34b4, 2)));
            let mut reg = lines::line(&s, 1).unwrap().unwrap();
            reg.state = state::DRAINED;
            reg.done_timestamp = 86402;
            typed::put(&mut s, &keys::eth_line(1), &reg).unwrap();
            back(&mut s, 5).unwrap();
            assert_eq!(back(&mut s, 5), Err(Fail::field(0x1002, 2)));
            let w = typed::get::<Work, _>(&s, &keys::work(&W)).unwrap();
            let h = Holder::read(&s, &W, 1, &w, &address_word(&[5; 20])).unwrap();
            let total = if serial == 1 { 1 } else { 10 };
            assert_eq!(
                (h.holding.quantity, h.holding.avg_acquired_ms, h.holding.qty_ms),
                (total, 1000, 89_999_000 * u128::from(total))
            );
            for o in [h.work, h.collection.unwrap()] {
                assert_eq!((o.avg_acquired_ms, o.qty_ms), (1000, h.holding.qty_ms));
            }
            assert_eq!(typed::get::<NftClass, _>(&s, &keys::nft_class(&W, 1)).unwrap().excluded_qty, 0);
        }
    }
    #[test]
    fn committed_burn_needs_matching_mint_and_cannot_replay() {
        for (serial, q, mirror) in [(1, 1, 2), (0, 3, 3)] {
            let (mut s, r) = state_for(serial);
            send(&mut s, &r, serial.into(), q).unwrap();
            let e = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(0)).unwrap();
            let id = if serial == 0 { market::class_id(&W, 1) } else { market::unit_id(&W, 1, 1) };
            let p = address_word(&[7; 20]);
            let from = address_word(&[8; 20]);
            let burn = EthEvent {
                line: mirror,
                block_number: 70,
                log_index: 0,
                topics: vec![
                    chain_tx::hash::keccak256(b"NftBurned(uint64,bytes32,uint64,uint8,bytes32,address)"),
                    uint_word(1),
                ],
                data_length: 160,
                data: [id, uint_word(q), uint_word(2), p, from].concat(),
            };
            let mint = EthEvent {
                line: 1,
                block_number: 71,
                log_index: 1,
                topics: vec![EventKind::Consumed.topic0()],
                data_length: 128,
                data: [address_word(&e.line), ZERO32, e.entry_id, from].concat(),
            };
            let links = chain_tx::eth_lines::links(&[burn.leaf(&e.line), mint.leaf(&[1; 20])]);
            let head = EthHead { number: 96, timestamp: 1400, ..Default::default() };
            typed::put(&mut s, &keys::eth_input(), &EthInput { seq: 2, head, ..Default::default() }).unwrap();
            lines::on_commit(&mut s, &r, 96, 1400, &links[0]).unwrap();
            let item = EthEvents { number: 96, first: 0, events: vec![burn], rest: links[1] };
            let apply =
                |s: &mut State, it: &EthEvents, r: &Rules| crate::eth::events::apply_item(s, it, r, &BLOCK).unwrap();
            let mut old = r.clone();
            old.version = 18;
            assert!(apply(&mut s, &item, &old).is_err());
            let mut wrong = item.clone();
            wrong.events[0].data[0] ^= 1;
            assert!(apply(&mut s, &wrong, &r).is_err());
            apply(&mut s, &item, &r).unwrap();
            assert!(apply(&mut s, &item, &r).is_err());
            let take = |s: &mut State, a: u8, fee: u128| {
                call(
                    s,
                    &r,
                    a,
                    tx::RETURN,
                    vec![
                        Value::Uint(1),
                        Value::b32(&W),
                        Value::Uint(1),
                        Value::Uint(serial.into()),
                        Value::Uint(2),
                        Value::b32(&p),
                        Value::b32(&from),
                        Value::Uint(q),
                        Value::Uint(fee),
                        Value::Uint(50),
                        Value::b32(&ZERO32),
                    ],
                    5000,
                )
            };
            assert_eq!(take(&mut s, 7, 0), Err(Fail::field(0x34b7, 8)));
            apply(&mut s, &EthEvents { number: 96, first: 1, events: vec![mint], rest: no_events() }, &r).unwrap();
            assert_eq!(take(&mut s, 6, 0), Err(Fail::field(0x1004, 6)));
            let mut c = typed::get::<NftClass, _>(&s, &keys::nft_class(&W, 1)).unwrap();
            c.gift_rule = 2;
            c.gift_fee = 7;
            typed::put(&mut s, &keys::nft_class(&W, 1), &c).unwrap();
            assert_eq!(take(&mut s, 7, 0), Err(Fail::field(0x3417, 9)));
            let due = q * 7;
            assert_eq!(take(&mut s, 7, due), Err(Fail::field(0x1007, 9)));
            let share =
                |i| chain_tx::nft_ops::Share { recipient_kind: 2, recipient: address_word(&[i; 20]), bps: 5000 };
            typed::put(&mut s, &keys::split(&W, 2), &crate::typed::Split { shares: vec![share(10), share(11)] })
                .unwrap();
            money::credit(&mut s, keys::HolderKind::Address, &p, &r.currency_asset, due).unwrap();
            take(&mut s, 7, due).unwrap();
            let balance =
                |i| money::balance(&s, keys::HolderKind::Address, &address_word(&[i; 20]), &r.currency_asset).unwrap();
            assert_eq!((balance(7), balance(10), balance(11)), (0, due - due / 2, due / 2));
            assert_eq!(take(&mut s, 7, 0), Err(Fail::field(0x1002, 7)));
            let h = typed::get::<crate::typed::Holding, _>(&s, &keys::holding(&W, 1, &p)).unwrap();
            assert_eq!((u128::from(h.quantity), h.avg_basis), (q, 50));
        }
    }
}
