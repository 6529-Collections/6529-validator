//! Unanimous resale lowering. Pending signatures cannot silently migrate to new terms.
use super::*;
use crate::{
    heirs,
    typed::{Collection, Covenant, Resale},
};
use chain_tx::nft_ops as no;
#[derive(Clone, Copy)]
struct Families {
    approval: u16,
    slot: u16,
}

const EARLIER: Families = Families { approval: 0xe12b, slot: 0xe12c };
const CURRENT: Families = Families { approval: 0x1754, slot: 0x1755 };
const DAY: u64 = 86400000;

impl Families {
    fn for_block(cx: &Cx<'_>) -> Self {
        if chain_tx::actions::active(cx.params) {
            CURRENT
        } else {
            EARLIER
        }
    }
    fn slot_key(self, id: &B32, c: u8) -> Vec<u8> {
        let mut k = key(self.slot, id);
        k.extend([1, c]);
        k
    }
    fn slot_id(self, s: &dyn StateView, id: &B32, c: u8) -> Result<Option<B32>, Fail> {
        let Some(b) = get(s, &self.slot_key(id, c))? else { return Ok(None) };
        let mut r = read(&b, self.slot).map_err(|_| corrupt())?;
        let id = r.b32().map_err(|_| corrupt())?;
        r.finish().map_err(|_| corrupt())?;
        Ok(Some(id))
    }
}
fn terms(x: &Resale) -> Vec<u8> {
    let mut b = vec![x.base];
    b.extend(x.rate_bps.to_be_bytes());
    b.extend(x.price_rate_bps.to_be_bytes());
    b.extend(x.min_per_sale.to_be_bytes());
    b.extend(x.max_per_sale.to_be_bytes());
    b.extend(x.term_end_ms.to_be_bytes());
    b.push(x.flags);
    b
}
/// ABI dynamic arguments CE(new), CE(old) are 46 bytes, each occupying a 96-byte tail.
fn digest(id: &B32, class: u8, new: &Resale, old: &Resale) -> B32 {
    use chain_tx::hash::{keccak256, tag, uint_word};
    let mut b = tag("6529.NftResaleApproval.v1").to_vec();
    b.extend(id);
    for n in [1, class as u128, 192, 288] {
        b.extend(uint_word(n))
    }
    for x in [new, old] {
        b.extend(uint_word(46));
        b.extend(terms(x));
        b.extend([0; 18])
    }
    keccak256(&b)
}
struct Approval {
    work: B32,
    class: u8,
    opener: B32,
    opened: u64,
    expires: u64,
    signed: u64,
    hash: B32,
    new: Resale,
    wallets: Vec<B32>,
    lower: u64,
}
impl Approval {
    fn encode(&self, f: Families) -> Vec<u8> {
        let mut b = header(f.approval);
        b.extend(self.work);
        b.extend([1, self.class]);
        b.extend(self.opener);
        b.extend(self.opened.to_be_bytes());
        b.extend(self.expires.to_be_bytes());
        b.push(self.wallets.len() as u8);
        b.extend(self.signed.to_be_bytes());
        b.extend(self.hash);
        b.extend(terms(&self.new));
        b.extend((self.wallets.len() as u32).to_be_bytes());
        for w in &self.wallets {
            b.extend(w)
        }
        b.extend(self.lower.to_be_bytes());
        b
    }
    fn decode(b: &[u8], f: Families) -> Result<Self, u16> {
        let mut r = read(b, f.approval)?;
        let work = r.b32()?;
        if r.u8()? != 1 {
            return Err(1);
        }
        let class = r.u8()?;
        let opener = r.b32()?;
        let opened = r.u64()?;
        let expires = r.u64()?;
        let n = r.u8()?;
        let signed = r.u64()?;
        let hash = r.b32()?;
        let new = Resale {
            base: r.u8()?,
            rate_bps: r.u16()?,
            price_rate_bps: r.u16()?,
            min_per_sale: r.u128()?,
            max_per_sale: r.u128()?,
            term_end_ms: r.u64()?,
            flags: r.u8()?,
        };
        if !(1..=64).contains(&n) || u32::from(n) != r.u32()? {
            return Err(1);
        }
        let wallets = (0..n).map(|_| r.b32()).collect::<Result<_, _>>()?;
        let lower = r.u64()?;
        r.finish()?;
        Ok(Self { work, class, opener, opened, expires, signed, hash, new, wallets, lower })
    }
    fn load(s: &dyn StateView, id: &B32, f: Families) -> Result<Self, Fail> {
        let b = get(s, &key(f.approval, id))?.ok_or(Fail::field(0x1002, 1))?;
        Ok(Self::decode(&b, f).map_err(|_| corrupt())?)
    }
    fn remove(&self, s: &mut dyn StateWrite, id: &B32, f: Families) -> Result<(), Fail> {
        save(s, &key(f.approval, id), None)?;
        save(s, &f.slot_key(&self.work, self.class), None)
    }
}
fn royalty(s: &dyn StateView, cx: &Cx<'_>, id: &B32, w: &Work, who: B32) -> Result<u64, Fail> {
    let cov: Covenant = typed::get(s, &keys::covenant(id))?;
    let coll = if w.collection_id == ZERO32 {
        None
    } else {
        Some(typed::get_present::<Collection, _>(s, &keys::collection(&w.collection_id), "missing collection")?)
    };
    let p = nft::in_force(&cov, coll.as_ref(), no::power::ROYALTY, cx.block.time_ms).ok_or(Fail::field(0x3412, 1))?;
    require(heirs::acts_for(s, cx.params, &who, &nft::holder_principal(p, w))?, 0x3412, 1)?;
    Ok(u64::from(cov.delay_days) * DAY)
}
fn mask(s: &dyn StateView, cx: &Cx<'_>, w: &Work) -> Result<u64, Fail> {
    if !(1..=64).contains(&w.creators.len()) {
        return Err(corrupt().into());
    }
    let p = cx.header.principal;
    let aliases = heirs::aliases(s, cx.params, &p)?;
    let mut bits = 0;
    for (i, c) in w.creators.iter().enumerate() {
        if *c == p || aliases.contains(c) {
            bits |= 1u64 << i
        }
    }
    Ok(bits)
}
fn full(n: usize) -> u64 {
    u64::MAX >> (64 - n)
}
fn current(s: &dyn StateView, id: &B32, class: u8, t: u64) -> Result<NftClass, Fail> {
    let k = keys::nft_class(id, class);
    require(records::exists(s, &k)?, 0x1002, 3)?;
    let mut c: NftClass = typed::get(s, &k)?;
    require(c.next_resale_ms <= t, 0x100c, 3)?;
    if c.next_resale_ms != 0 {
        c.resale = c.next_resale.clone()
    }
    Ok(c)
}
fn event(w: &mut Work, cx: &Cx<'_>, kind: u8, hash: &B32, n: u64, v: u64) {
    w.provenance_root =
        nft::event_root(&w.provenance_root, kind, cx.block.time_ms, cx.tx_id, &cx.header.principal, hash, n, v.into());
}
pub(super) fn open(s: &mut dyn StateWrite, cx: &Cx<'_>, work: B32, class: u8, r: no::ResaleTerms) -> Result<(), Fail> {
    let t = cx.block.time_ms;
    let opener = cx.header.principal;
    let mut w = open_work(s, cx, &work)?;
    royalty(s, cx, &work, &w, opener)?;
    let signed = mask(s, cx, &w)?;
    require(signed != full(w.creators.len()), 0x349d, 1)?;
    let c = current(s, &work, class, t)?;
    let new = Resale {
        base: r.base,
        rate_bps: r.rate_bps,
        price_rate_bps: r.price_rate_bps,
        min_per_sale: r.min_per_sale,
        max_per_sale: r.max_per_sale,
        term_end_ms: r.term_end_ms,
        flags: 0,
    };
    require(crate::handlers::market::extended::lower_or_equal(&c.resale, &new), 0x343a, 4)?;
    require(c.resale != new, 0x100c, 4)?;
    let id = ids::object_id(cx.tx_id, 0, 0x1754);
    let f = Families::for_block(cx);
    require(get(s, &key(f.approval, &id))?.is_none(), 0x1003, 1)?;
    let rules = &cx.params.rules;
    let life = if rules.nft_agreement_settings() { rules.approval_life_ms } else { 30 * DAY };
    let expires = t.checked_add(life).ok_or(Fail::field(0x1006, 1))?;
    if let Some(old) = f.slot_id(s, &work, class)? {
        let a = Approval::load(s, &old, f)?;
        let spent = if a.lower != 0 {
            t >= a.lower
        } else {
            t >= a.expires || !heirs::acts_for(s, cx.params, &opener, &a.opener)?
        };
        require(spent, 0x349c, 3)?;
        save(s, &key(f.approval, &old), None)?;
    }
    let wallets = (0..w.creators.len()).map(|i| if signed >> i & 1 == 1 { cx.header.key_id } else { ZERO32 }).collect();
    let hash = digest(&work, class, &new, &c.resale);
    let a = Approval { work, class, opener, opened: t, expires, signed, hash, new, wallets, lower: 0 };
    let mut slot = header(f.slot);
    slot.extend(id);
    event(&mut w, cx, 72, &hash, class.into(), expires);
    typed::put(s, &keys::work(&work), &w)?;
    save(s, &f.slot_key(&work, class), Some(slot))?;
    save(s, &key(f.approval, &id), Some(a.encode(f)))
}
pub(super) fn sign(s: &mut dyn StateWrite, cx: &Cx<'_>, id: B32, mode: u8, bits: u64, hash: B32) -> Result<(), Fail> {
    let f = Families::for_block(cx);
    let mut a = Approval::load(s, &id, f)?;
    let t = cx.block.time_ms;
    let who = cx.header.principal;
    let wk = keys::work(&a.work);
    let mut w: Work = typed::get(s, &wk)?;
    if mode == 3 {
        require(heirs::acts_for(s, cx.params, &who, &a.opener)?, 0x1004, 1)?;
        require(t >= a.lower, 0x100c, 1)?;
        if a.lower == 0 {
            event(&mut w, cx, 73, &a.hash, 3, 0);
            typed::put(s, &wk, &w)?
        }
        return a.remove(s, &id, f);
    }
    require(hash == a.hash, 0x1001, 4)?;
    require(bits & !mask(s, cx, &w)? == 0, 0x1004, 3)?;
    require(a.signed & bits == if mode == 1 { 0 } else { bits }, 0x100c, 3)?;
    require(a.lower == 0, 0x100c, 1)?;
    if mode == 1 {
        require(w.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
        require(t < a.expires, 0x100e, 1)?;
    }
    a.signed ^= bits;
    for (i, wallet) in a.wallets.iter_mut().enumerate() {
        if bits >> i & 1 != 0 {
            *wallet = if mode == 1 { cx.header.key_id } else { ZERO32 }
        }
    }
    if a.signed == full(a.wallets.len()) {
        let opener = heirs::heir(s, &a.opener)?.0;
        let delay = royalty(s, cx, &a.work, &w, opener)?;
        let mut c = current(s, &a.work, a.class, t)?;
        require(digest(&a.work, a.class, &a.new, &c.resale) == hash, 0x1001, 1)?;
        a.lower = t.checked_add(delay).ok_or(Fail::field(0x1006, 1))?;
        c.next_resale = a.new.clone();
        c.next_resale_ms = a.lower;
        c.resale_act_by = who;
        c.resale_act_wallet = cx.header.key_id;
        event(&mut w, cx, 23, &ZERO32, a.class.into(), a.lower);
        event(&mut w, cx, 73, &a.hash, 1, 0);
        typed::put(s, &keys::nft_class(&a.work, a.class), &c)?;
        typed::put(s, &wk, &w)?;
    }
    save(s, &key(f.approval, &id), Some(a.encode(f)))
}
/// POWER_CANCEL slot 4, after the market validates the pending act.
pub fn cancel_approval(s: &mut dyn StateWrite, cx: &Cx<'_>, work: B32, class: u8) -> Result<bool, Fail> {
    if !enabled(&cx.params.rules) {
        return Ok(false);
    }
    let f = Families::for_block(cx);
    let Some(id) = f.slot_id(s, &work, class)? else { return Ok(false) };
    let a = Approval::load(s, &id, f)?;
    if a.lower == 0 || cx.block.time_ms >= a.lower {
        return Ok(false);
    }
    let w: Work = typed::get(s, &keys::work(&work))?;
    let bits = mask(s, cx, &w)?;
    require(bits != 0, 0x1004, 2)?;
    require(
        (cx.params.joint_19() && matches!(cx.signer, Signer::Member { .. }))
            || a.wallets.iter().enumerate().any(|(i, wallet)| bits >> i & 1 != 0 && *wallet != cx.header.key_id),
        chain_tx::codes::CANCEL_SAME_WALLET,
        0,
    )?;
    a.remove(s, &id, f)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{handlers::testkit as t, params::Params};
    use chain_tx::{
        header::TxHeader,
        rules::Rules,
        schema::Value::{Struct as v, Uint as n},
    };
    #[test]
    fn exact_terms_unanimity_and_delayed_cancellation() {
        let mut s = t::state();
        let h = TxHeader { rule_version: 19, ..t::wallet_header() };
        let signer = t::wallet();
        let params = Params::new(Rules::rule19_preview(ZERO32));
        let cx = t::cx(&h, &signer, &params);
        let w = [1; 32];
        let second = [2; 32];
        let other = [2; 20];
        let old = Resale { base: 1, rate_bps: 1000, ..Default::default() };
        let new = Resale { base: 1, rate_bps: 500, ..Default::default() };
        let hash = digest(&w, 1, &new, &old);
        typed::put(
            &mut s,
            &keys::work(&w),
            &Work {
                status: Work::OPEN,
                birth_currency: params.currency_asset,
                creators: vec![t::P, second],
                ..Default::default()
            },
        )
        .unwrap();
        let p = crate::typed::Power { power: 7, holder: 1, rule: 1, ..Default::default() };
        typed::put(&mut s, &keys::covenant(&w), &Covenant { delay_days: 1, powers: vec![p] }).unwrap();
        let ck = keys::nft_class(&w, 1);
        typed::put(&mut s, &ck, &NftClass { resale: old, ..Default::default() }).unwrap();
        let b = Value::b32;
        let body = |rate| v(vec![b(&w), n(1), n(1), v(vec![n(1), n(rate), n(0), n(0), n(0), n(0)])]);
        assert_eq!(t::code_of(run(&mut s, &cx, APPROVAL_OPEN, &body(1200))), 0x343a);
        run(&mut s, &cx, APPROVAL_OPEN, &body(500)).unwrap();
        let id = ids::object_id(&t::TX_ID, 0, 0x1754);
        assert_eq!(EARLIER.slot_id(&s, &w, 1).unwrap(), Some(id));
        assert_eq!(CURRENT.slot_id(&s, &w, 1).unwrap(), None);
        let raw = get(&s, &key(EARLIER.approval, &id)).unwrap().unwrap();
        assert_eq!(&raw[..4], [0xe1, 0x2b, 0, 1]);
        assert!(Approval::decode(&raw, CURRENT).is_err());
        let op = |mode, bits, h| v(vec![b(&id), n(mode), n(bits), b(&h)]);
        assert_eq!(t::code_of(run(&mut s, &cx, APPROVAL_SIGN, &op(1, 2, hash))), 0x1004);
        let h2 = TxHeader { principal: second, key_id: address_word(&other), ..h.clone() };
        let signer2 = Signer::Wallet { address: other };
        let cx2 = t::cx(&h2, &signer2, &params);
        assert_eq!(t::code_of(run(&mut s, &cx2, APPROVAL_SIGN, &op(1, 2, [5; 32]))), 0x1001);
        run(&mut s, &cx2, APPROVAL_SIGN, &op(1, 2, hash)).unwrap();
        let c: NftClass = typed::get(&s, &ck).unwrap();
        assert_eq!(c.next_resale, new);
        assert_eq!(c.next_resale_ms, t::BLOCK.time_ms + DAY);
        assert_eq!(t::code_of(run(&mut s, &cx, APPROVAL_SIGN, &op(3, 0, ZERO32))), 0x100c);
        assert!(cancel_approval(&mut s, &cx, w, 1).is_err());
        let alternate = TxHeader { key_id: address_word(&[7; 20]), ..h.clone() };
        let alt = Signer::Wallet { address: [7; 20] };
        assert!(cancel_approval(&mut s, &t::cx(&alternate, &alt, &params), w, 1).unwrap());
        assert_eq!(EARLIER.slot_id(&s, &w, 1).unwrap(), None);
    }
}
