//! One payment index per class. Keep the earlier system account
//! separate from deposits held by a registered class.
use super::super::market::class_id;
use super::*;
use crate::money;
use chain_econ::arith::{mul_div, mul_div_rem};
use chain_state::keys::HolderKind::{Address, Principal};
#[cfg(any(test, feature = "test-clock"))]
const POT: u16 = 0xe12d;
mod dated;
pub use dated::{fold, from_account, mode, stake_checkpoint};
pub(in crate::handlers) use dated::{fold_return, prepay_return};
mod registered;
mod retirement;
#[cfg(feature = "test-clock")]
pub use registered::{rehearse_retirement, Retired};
pub(crate) use retirement::{begin_retirement, delete_retired};
pub(super) fn registered_key(work: &B32, class: u8) -> Vec<u8> {
    key(registered::OPEN, &class_id(work, class))
}
const SCALE: u128 = 1_000_000_000;

// Only the earlier private rehearsal wrote a system pot. Choose the
// record before looking in state. No absent row can select a second pot.
fn family(r: &chain_tx::Rules) -> Option<u16> {
    if chain_tx::actions::active(r) {
        return Some(registered::OPEN);
    }
    #[cfg(any(test, feature = "test-clock"))]
    if r.private_base_19() || r.private_full_19() {
        return Some(POT);
    }
    // The earlier handler unit tests construct the base rules directly,
    // without a network that admits signed transactions.
    #[cfg(test)]
    if r.network_id == ZERO32 && r == &chain_tx::Rules::rule19_preview(ZERO32) {
        return Some(POT);
    }
    None
}
pub(super) fn exists(s: &dyn StateView, cx: &Cx<'_>, work: &B32, class: u8) -> Result<bool, Fail> {
    let Some(kind) = family(cx.params) else { return Ok(false) };
    Ok(get(s, &key(kind, &class_id(work, class)))?.is_some())
}
struct Pot {
    family: u16,
    mode: u8,
    work: B32,
    class: u8,
    asset: B32,
    undist: u128,
    terms: B32,
}
impl Pot {
    fn balance(&self) -> (keys::HolderKind, B32) {
        let id = class_id(&self.work, self.class);
        #[cfg(any(test, feature = "test-clock"))]
        if self.family == POT {
            return (keys::HolderKind::System, Abi::tagged("6529.NftPot.v1").bytes32(&id).hash());
        }
        (crate::held_money::KIND, id)
    }
    fn check_currency(&self, cx: &Cx<'_>) -> Result<(), Fail> {
        let active = chain_tx::actions::active(cx.params);
        require(active == (self.family == registered::OPEN), 0x3490, 2)?;
        require(self.asset != ids::asset_fake6529() || cx.params.currency_asset == self.asset, 0x3411, 1)?;
        Ok(())
    }
    fn encode(&self) -> Vec<u8> {
        let mut b = header(self.family);
        b.extend(self.work);
        b.extend([self.class, self.mode, 0]);
        b.extend(self.asset);
        b.extend(self.undist.to_be_bytes());
        b.extend(self.terms);
        b.push(0);
        b
    }
    fn decode(b: &[u8], family: u16) -> Result<Self, u16> {
        let mut r = read(b, family)?;
        let work = r.b32()?;
        let class = r.u8()?;
        let mode = r.u8()?;
        let allowed = mode == 2 || (family == registered::OPEN && mode == 3);
        if !allowed || r.u8()? != 0 {
            return Err(1);
        }
        let p = Self { family, mode, work, class, asset: r.b32()?, undist: r.u128()?, terms: r.b32()? };
        if r.u8()? != 0 {
            return Err(1);
        }
        r.finish()?;
        Ok(p)
    }
    fn load(s: &dyn StateView, work: &B32, class: u8) -> Result<Self, Fail> {
        Self::load_from(s, work, class, registered::OPEN)
    }
    fn load_from(s: &dyn StateView, work: &B32, class: u8, family: u16) -> Result<Self, Fail> {
        let id = class_id(work, class);
        let b = get(s, &key(family, &id))?.ok_or(Fail::field(0x3490, 2))?;
        let p = Self::decode(&b, family).map_err(|_| corrupt())?;
        if p.work != *work || p.class != class {
            return Err(corrupt().into());
        }
        Ok(p)
    }
}
/// Immutable class declaration. List all test-currency pots before funding.
pub fn declare(s: &mut dyn StateWrite, cx: &Cx<'_>, work: B32, class: u8, terms: B32) -> Result<(), Fail> {
    declare_with_mode(s, cx, work, class, terms, 2)
}
pub(in crate::handlers) fn declare_with_mode(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    work: B32,
    class: u8,
    terms: B32,
    mode: u8,
) -> Result<(), Fail> {
    require(enabled(&cx.params.rules), 0x0106, 0)?;
    let family = family(cx.params).ok_or(Fail::field(0x0106, 0))?;
    let w = draft(s, cx, work, cx.header.principal)?;
    require(w.no_export == 1, 0x3496, 35)?;
    let ck = keys::nft_class(&work, class);
    require(records::exists(s, &ck)?, 0x1002, 2)?;
    let c: NftClass = typed::get(s, &ck)?;
    require(matches!(c.numbering, 1 | 2), 0x010d, 35)?;
    let vaultable = if family == registered::OPEN {
        vault::class_enabled(s, &work, class)?
    } else {
        get(s, &vault::legacy_class_key(&work, class))?.is_some()
    };
    require(!vaultable, 0x010d, 35)?;
    let asset = if c.pay_asset != ZERO32 { c.pay_asset } else { w.birth_currency };
    if family == registered::OPEN {
        require(c.patron_index == 0 && !exists(s, cx, &work, class)?, 0x1003, 35)?;
        require(matches!(mode, 2 | 3), 0x010d, 35)?;
        return registered::create(s, cx, Pot { family: registered::OPEN, mode, work, class, asset, terms, undist: 0 });
    }
    require(mode == 2, 0x010d, 35)?;
    require(asset != ids::asset_fake6529(), 0x010a, 35)?;
    require(c.patron_index == 0 && !exists(s, cx, &work, class)?, 0x1003, 35)?;
    let p = Pot { family, mode, work, class, asset, terms, undist: 0 };
    save(s, &key(family, &class_id(&work, class)), Some(p.encode()))
}
fn settle(
    s: &mut dyn StateWrite,
    work: &B32,
    class: u8,
    holder: &B32,
    h: &mut Holding,
    index: u128,
    family: u16,
) -> Result<u128, Fail> {
    let gap = index.checked_sub(h.patron_checkpoint).ok_or_else(corrupt)?;
    let owed = mul_div(h.quantity.into(), gap, SCALE).ok_or_else(corrupt)?;
    if owed != 0 {
        let p = Pot::load_from(s, work, class, family)?;
        let (kind, k) = p.balance();
        money::debit(s, kind, &k, &p.asset, owed)?;
        money::credit(s, Address, holder, &p.asset, owed)?;
    }
    h.patron_checkpoint = index;
    Ok(owed)
}
/// Called only when the class has a nonzero draft index, before a holder
/// quantity is overwritten or its record deleted.
pub(crate) fn checkpoint(
    s: &mut dyn StateWrite,
    work: &B32,
    class: u8,
    h: &mut nft::Holder,
    c: &NftClass,
    rules: Option<&chain_tx::Rules>,
) -> Result<(), Fail> {
    let mut before: Holding = typed::get(s, &keys::holding(work, class, &h.holder))?;
    let index = c.patron_index;
    let gap = index.checked_sub(before.patron_checkpoint).ok_or_else(corrupt)?;
    let q = h.holding.quantity;
    if q > before.quantity {
        // idx - floor((idx-cp) * Q / (Q+q)) equals the desired weighted ceiling.
        h.holding.patron_checkpoint = index - mul_div(gap, before.quantity.into(), q.into()).ok_or_else(corrupt)?;
    } else if q < before.quantity {
        let kind = rules.and_then(family).unwrap_or(registered::OPEN);
        settle(s, work, class, &h.holder, &mut before, index, kind)?;
        h.holding.patron_checkpoint = index;
    }
    Ok(())
}
// A missing meter denotes a prepaid return.
fn units(_s: &dyn StateView, _cx: Option<&Cx<'_>>, _w: &B32, _ci: u8, c: &NftClass) -> Result<u64, Fail> {
    let n = c
        .minted
        .checked_sub(c.burned)
        .and_then(|q| q.checked_sub(c.pending_qty))
        .and_then(|q| q.checked_sub(c.excluded_qty))
        .ok_or_else(corrupt)?;
    if _cx.is_none_or(|cx| chain_tx::actions::active(cx.params)) {
        if let Some(untaken) = crate::handlers::beyond::fund::stake_count(_s, _w, _ci)? {
            // A pending cover and a fully taken cover still cost one read.
            if let Some(cx) = _cx {
                cx.meter.add(1_000)?;
            }
            return Ok(n.checked_add(untaken).ok_or_else(corrupt)?);
        }
    }
    Ok(n)
}

// Return the new index and the amount left over. A step must either do
// both or neither, including when a dated row would overflow the index.
fn payment(index: u128, undist: u128, n: u64, amount: u128) -> Result<(u128, u128), u16> {
    if n == 0 {
        return Err(0x3493);
    }
    let total = amount.checked_add(undist).ok_or(0x3494_u16)?;
    let inc = mul_div(total, SCALE, n.into()).ok_or(0x3494_u16)?;
    if inc == 0 {
        return Err(0x3492);
    }
    let next = index.checked_add(inc).ok_or(0x3494_u16)?;
    let (paid, rem) = mul_div_rem(inc, n.into(), SCALE).ok_or(0x3494_u16)?;
    Ok((next, total - paid - u128::from(rem != 0)))
}
#[allow(clippy::too_many_arguments)]
pub(super) fn distribute(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    work: B32,
    class: u8,
    asset: B32,
    amount: u128,
    min: u64,
    max: u64,
) -> Result<(), Fail> {
    let mut w = open_work(s, cx, &work)?;
    fold(s, cx, &work, class)?;
    let ck = keys::nft_class(&work, class);
    require(records::exists(s, &ck)?, 0x1002, 2)?;
    let mut c: NftClass = typed::get(s, &ck)?;
    let kind = family(cx.params).ok_or(Fail::field(0x3490, 2))?;
    let mut p = Pot::load_from(s, &work, class, kind)?;
    p.check_currency(cx)?;
    require(asset == p.asset, 0x3491, 3)?;
    require(amount >= if asset == cx.params.currency_asset { 10u128.pow(18) } else { 1_000_000 }, 0x3492, 4)?;
    let n = units(s, Some(cx), &work, class, &c)?;
    require(n != 0, 0x3493, 2)?;
    require(n >= min, 0x1001, 5)?;
    require(max == 0 || n <= max, 0x1001, 6)?;
    (c.patron_index, p.undist) = payment(c.patron_index, p.undist, n, amount).map_err(|code| Fail::field(code, 4))?;
    let payer = &cx.header.principal;
    require(money::balance(s, Principal, payer, &asset)? >= amount, 0x1007, 4)?;
    let id = class_id(&work, class);
    money::debit(s, Principal, payer, &asset, amount)?;
    let (kind, account) = p.balance();
    money::credit(s, kind, &account, &asset, amount)?;
    w.provenance_root =
        nft::event_root(&w.provenance_root, 64, cx.block.time_ms, cx.tx_id, payer, &ZERO32, class.into(), amount);
    typed::put(s, &ck, &c)?;
    typed::put(s, &keys::work(&work), &w)?;
    save(s, &key(p.family, &id), Some(p.encode()))
}
pub(super) fn claim(s: &mut dyn StateWrite, cx: &Cx<'_>, claims: &[(B32, u8)]) -> Result<(), Fail> {
    let mut o = chain_state::state::Overlay::new(&*s);
    let mut paid = false;
    for (i, (work, class)) in claims.iter().enumerate() {
        let ck = keys::nft_class(work, *class);
        if !records::exists(&o, &ck)? {
            return Err(Fail::Rule(chain_tx::codes::Reject::field(0x1002, 1, i as u32 + 1)));
        }
        fold(&mut o, cx, work, *class)?;
        let c: NftClass = typed::get(&o, &ck)?;
        if c.patron_index == 0 {
            continue;
        }
        let kind = family(cx.params).ok_or(Fail::field(0x3490, 2))?;
        Pot::load_from(&o, work, *class, kind)?.check_currency(cx)?;
        let who = &cx.header.key_id;
        let hk = keys::holding(work, *class, who);
        if !records::exists(&o, &hk)? {
            continue;
        }
        let mut h: Holding = typed::get(&o, &hk)?;
        let amount = settle(&mut o, work, *class, who, &mut h, c.patron_index, kind)?;
        typed::put(&mut o, &hk, &h)?;
        if amount > 0 {
            paid = true;
            let wk = keys::work(work);
            let mut w: Work = typed::get(&o, &wk)?;
            w.provenance_root = nft::event_root(
                &w.provenance_root,
                65,
                cx.block.time_ms,
                cx.tx_id,
                who,
                &ZERO32,
                (*class).into(),
                amount,
            );
            typed::put(&mut o, &wk, &w)?;
        }
    }
    require(paid, 0x100c, 1)?;
    for (k, v) in o.into_diff() {
        save(s, &k, v)?
    }
    Ok(())
}
