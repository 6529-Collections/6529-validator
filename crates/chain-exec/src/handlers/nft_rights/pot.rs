//! One payment index per class. Draft pots use dedicated domain-separated
//! System balances until UNIT/POT holder kinds are assigned.
use super::super::market::class_id;
use super::*;
use crate::money;
use chain_econ::arith::{mul_div, mul_div_rem};
use chain_state::keys::HolderKind::{Address, Principal, System};
const POT: u16 = 0xe12d;
const SCALE: u128 = 1_000_000_000;

fn account(id: &B32) -> B32 {
    Abi::tagged("6529.NftPot.v1").bytes32(id).hash()
}
pub(super) fn exists(s: &dyn StateView, work: &B32, class: u8) -> Result<bool, Fail> {
    Ok(get(s, &key(POT, &class_id(work, class)))?.is_some())
}
struct Pot {
    work: B32,
    class: u8,
    asset: B32,
    undist: u128,
    terms: B32,
}
impl Pot {
    fn encode(&self) -> Vec<u8> {
        let mut b = header(POT);
        b.extend(self.work);
        b.extend([self.class, 2, 0]);
        b.extend(self.asset);
        b.extend(self.undist.to_be_bytes());
        b.extend(self.terms);
        b.push(0);
        b
    }
    fn decode(b: &[u8]) -> Result<Self, u16> {
        let mut r = read(b, POT)?;
        let work = r.b32()?;
        let class = r.u8()?;
        if r.u8()? != 2 || r.u8()? != 0 {
            return Err(1);
        }
        let p = Self { work, class, asset: r.b32()?, undist: r.u128()?, terms: r.b32()? };
        if r.u8()? != 0 {
            return Err(1);
        }
        r.finish()?;
        Ok(p)
    }
    fn load(s: &dyn StateView, work: &B32, class: u8) -> Result<Self, Fail> {
        let b = get(s, &key(POT, &class_id(work, class)))?.ok_or(Fail::field(0x3490, 2))?;
        let p = Self::decode(&b).map_err(|_| corrupt())?;
        if p.work != *work || p.class != class {
            return Err(corrupt().into());
        }
        Ok(p)
    }
}
/// Immutable CLASS_ADD fixture. No fake-currency pots without PotList.
pub fn declare(s: &mut dyn StateWrite, cx: &Cx<'_>, work: B32, class: u8, terms: B32) -> Result<(), Fail> {
    require(enabled(&cx.params.rules), 0x0106, 0)?;
    let w = draft(s, cx, work, cx.header.principal)?;
    require(w.no_export == 1, 0x3496, 35)?;
    let ck = keys::nft_class(&work, class);
    require(records::exists(s, &ck)?, 0x1002, 2)?;
    let c: NftClass = typed::get(s, &ck)?;
    require(matches!(c.numbering, 1 | 2) && get(s, &vault::class_key(&work, class))?.is_none(), 0x010d, 35)?;
    let asset = if c.pay_asset != ZERO32 { c.pay_asset } else { w.birth_currency };
    require(asset != ids::asset_fake6529(), 0x010a, 35)?;
    require(c.patron_index == 0 && !exists(s, &work, class)?, 0x1003, 35)?;
    let p = Pot { work, class, asset, terms, undist: 0 };
    save(s, &key(POT, &class_id(&work, class)), Some(p.encode()))
}
fn settle(
    s: &mut dyn StateWrite,
    work: &B32,
    class: u8,
    holder: &B32,
    h: &mut Holding,
    index: u128,
) -> Result<u128, Fail> {
    let gap = index.checked_sub(h.patron_checkpoint).ok_or_else(corrupt)?;
    let owed = mul_div(h.quantity.into(), gap, SCALE).ok_or_else(corrupt)?;
    if owed != 0 {
        let p = Pot::load(s, work, class)?;
        money::debit(s, System, &account(&class_id(work, class)), &p.asset, owed)?;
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
) -> Result<(), Fail> {
    let mut before: Holding = typed::get(s, &keys::holding(work, class, &h.holder))?;
    let index = c.patron_index;
    let gap = index.checked_sub(before.patron_checkpoint).ok_or_else(corrupt)?;
    let q = h.holding.quantity;
    if q > before.quantity {
        // idx - floor((idx-cp) * Q / (Q+q)) equals the desired weighted ceiling.
        h.holding.patron_checkpoint = index - mul_div(gap, before.quantity.into(), q.into()).ok_or_else(corrupt)?;
    } else if q < before.quantity {
        settle(s, work, class, &h.holder, &mut before, index)?;
        h.holding.patron_checkpoint = index;
    }
    Ok(())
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
    let ck = keys::nft_class(&work, class);
    require(records::exists(s, &ck)?, 0x1002, 2)?;
    let mut c: NftClass = typed::get(s, &ck)?;
    let mut p = Pot::load(s, &work, class)?;
    require(asset == p.asset, 0x3491, 3)?;
    require(amount >= if asset == cx.params.currency_asset { 10u128.pow(18) } else { 1_000_000 }, 0x3492, 4)?;
    let n = c
        .minted
        .checked_sub(c.burned)
        .and_then(|q| q.checked_sub(c.pending_qty))
        .and_then(|q| q.checked_sub(c.excluded_qty))
        .ok_or_else(corrupt)?;
    require(n != 0, 0x3493, 2)?;
    require(n >= min, 0x1001, 5)?;
    require(max == 0 || n <= max, 0x1001, 6)?;
    let total = amount.checked_add(p.undist).ok_or(Fail::field(0x3494, 4))?;
    let inc = mul_div(total, SCALE, n.into()).ok_or(Fail::field(0x3494, 4))?;
    require(inc > 0, 0x3492, 4)?;
    c.patron_index = c.patron_index.checked_add(inc).ok_or(Fail::field(0x3494, 4))?;
    let (paid, rem) = mul_div_rem(inc, n.into(), SCALE).ok_or_else(corrupt)?;
    p.undist = total - paid - u128::from(rem != 0);
    let payer = &cx.header.principal;
    require(money::balance(s, Principal, payer, &asset)? >= amount, 0x1007, 4)?;
    let id = class_id(&work, class);
    money::debit(s, Principal, payer, &asset, amount)?;
    money::credit(s, System, &account(&id), &asset, amount)?;
    w.provenance_root =
        nft::event_root(&w.provenance_root, 64, cx.block.time_ms, cx.tx_id, payer, &ZERO32, class.into(), amount);
    typed::put(s, &ck, &c)?;
    typed::put(s, &keys::work(&work), &w)?;
    save(s, &key(POT, &id), Some(p.encode()))
}
pub(super) fn claim(s: &mut dyn StateWrite, cx: &Cx<'_>, claims: &[(B32, u8)]) -> Result<(), Fail> {
    let mut o = chain_state::state::Overlay::new(&*s);
    let mut paid = false;
    for (i, (work, class)) in claims.iter().enumerate() {
        let ck = keys::nft_class(work, *class);
        if !records::exists(&o, &ck)? {
            return Err(Fail::Rule(chain_tx::codes::Reject::field(0x1002, 1, i as u32 + 1)));
        }
        let c: NftClass = typed::get(&o, &ck)?;
        if c.patron_index == 0 {
            continue;
        }
        let who = &cx.header.key_id;
        let hk = keys::holding(work, *class, who);
        if !records::exists(&o, &hk)? {
            continue;
        }
        let mut h: Holding = typed::get(&o, &hk)?;
        let amount = settle(&mut o, work, *class, who, &mut h, c.patron_index)?;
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
