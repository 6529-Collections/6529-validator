//! D281–D283 on the isolated combined clock. The three canonical families
//! are disjoint from the original preview. Each reserve survives the removal
//! of the active loan. The 668-byte record and receipt are never overwritten.
use super::*;
use crate::{bindings, held_money};
use chain_tx::hash::keccak256;

use crate::handlers::beyond::fund;

const UNIT_HOLD: u16 = 0x1740;
const LOAN: u16 = 0x1753;
const OBLIGATION: u16 = 0x1756;
const PROCEEDS: u8 = 3;
const REFINANCE: u8 = 4;
const REPAY: u8 = 5;
const TITLE: u8 = 6;

fn slot(id: &B32, role: u8) -> Vec<u8> {
    let mut k = key(OBLIGATION, id);
    k.push(role);
    k
}

fn pending(network: &B32, id: &B32, round: u32, role: u8) -> B32 {
    keccak256(&[b"6529.Loan.Pending".as_slice(), network, id, &round.to_be_bytes(), &[role]].concat())
}

fn witness(record: &[u8]) -> B32 {
    keccak256(&[b"6529.Loan.Witness".as_slice(), record].concat())
}

fn encode_hold(h: &Hold) -> Vec<u8> {
    let mut b = h.encode_kind(2);
    b[..2].copy_from_slice(&UNIT_HOLD.to_be_bytes());
    b
}
fn encode_loan(l: &Lien) -> Vec<u8> {
    let mut b = l.encode();
    b[..2].copy_from_slice(&LOAN.to_be_bytes());
    b
}

fn decode(h: &[u8], l: &[u8]) -> Result<(Hold, Lien), Fail> {
    require(h.len() == 167 && h.starts_with(&header(UNIT_HOLD)) && h[4] == 2, 0x1002, 1)?;
    require(l.len() == 172 && l.starts_with(&header(LOAN)), 0x1002, 1)?;
    // The field codecs are identical after the independently checked headers.
    let h = Hold::decode(&[header(HOLD), h[4..].to_vec()].concat(), 2).map_err(|_| corrupt())?;
    let l = Lien::decode(&[header(LIEN), l[4..].to_vec()].concat()).map_err(|_| corrupt())?;
    require(h.item.serial != 0 && h.quantity == 1 && h.owner != ZERO32 && l.principal > 0, 0x1001, 1)?;
    Ok((h, l))
}

#[derive(Clone)]
struct Origin {
    offer: B32,
    owner: B32,
    funding: B32,
    lender: B32,
    at: u64,
}

impl Origin {
    fn bytes(&self) -> Vec<u8> {
        let mut v = header(OBLIGATION);
        for item in [self.offer, self.owner, self.funding, self.lender] {
            v.extend(item)
        }
        v.extend(self.at.to_be_bytes());
        v
    }
    fn read(v: &[u8]) -> Result<Self, Fail> {
        require(v.len() == 140 && v.starts_with(&header(OBLIGATION)), 0x1001, 1)?;
        let parse = || -> Result<Self, u16> {
            let mut r = Reader::new(&v[4..]);
            let out = Self { offer: r.b32()?, owner: r.b32()?, funding: r.b32()?, lender: r.b32()?, at: r.u64()? };
            r.finish()?;
            Ok(out)
        };
        parse().map_err(|_| Fail::field(0x1001, 1))
    }
    fn check(&self, id: &B32, round: u32) -> Result<(), Fail> {
        require(
            self.offer != ZERO32
                && ids::object_id(&self.offer, 0, UNIT_HOLD) == *id
                && word_address(&self.owner).is_some(),
            0x1001,
            1,
        )?;
        if round == 0 {
            require(self.funding == ZERO32 && self.lender == ZERO32 && self.at == 0, 0x1001, 1).map_err(Fail::Rule)
        } else {
            require(
                self.funding != ZERO32
                    && self.lender != self.owner
                    && word_address(&self.lender).is_some()
                    && self.at != 0,
                0x1001,
                1,
            )
            .map_err(Fail::Rule)
        }
    }
    fn bound(&self, net: &B32, id: &B32, h: &Hold, l: &Lien, u: &Unit) -> Vec<u8> {
        let mut v = self.bytes();
        let digest = keccak256(
            &[
                b"6529.Loan.Terms".as_slice(),
                net,
                id,
                &encode_hold(h),
                &encode_loan(l),
                &v,
                &u.holder,
                &u.acquired_ms.to_be_bytes(),
                &u.nonce.to_be_bytes(),
                &u.holder_count.to_be_bytes(),
            ]
            .concat(),
        );
        v.extend(digest);
        v
    }
}

// No implicit succession. For this path the actual signer must be the
// current controlling wallet. The original settlement wallet must still be
// bound on both sides, and a recovery in progress suspends the action.
fn control(s: &dyn StateView, cx: &Cx<'_>) -> Result<u32, Fail> {
    let who = &cx.header.principal;
    let w = word_address(&cx.header.key_id).ok_or(Fail::field(0x1004, 0))?;
    require(w != [0; 20] && matches!(cx.signer,Signer::Wallet{address} if *address==w), 0x1004, 0)?;
    let p: Principal = typed::get(s, &keys::principal(who))?;
    require(
        p.status == Principal::ACTIVE
            && p.kind == Principal::PERSON
            && p.anchor == w
            && p.merged_into == ZERO32
            && p.reconcile_day == 0,
        0x1004,
        0,
    )?;
    let binding = bindings::binding_of(s, &w)?.ok_or(Fail::field(0x1004, 0))?;
    require(
        binding.principal_id == *who
            && binding.index < p.wallets
            && records::exists(s, &keys::principal_address(who, &w))?,
        0x1004,
        0,
    )?;
    let back: typed::BoundAt = typed::get(s, &keys::bound_at(who, binding.index))?;
    require(back.address == w, 0x1004, 0)?;
    for account in [who, &cx.header.key_id] {
        for k in [keys::hold(account), keys::pending_terms(account), keys::pending_starters(account)] {
            require(!records::exists(s, &k)?, 0x1004, 0)?;
        }
    }
    let k = keys::control_pending(who);
    if records::exists(s, &k)? {
        let c: typed::ControlPending = typed::get(s, &k)?;
        require(c.changes.is_empty() && c.proposers.is_empty(), 0x1004, 0)?;
    }
    if let Some(policy) = crate::policy::record_for_handler(s, cx.params, who)? {
        require(crate::policy::settled(policy, cx.block.time_ms)?.pending.is_none(), 0x1004, 0)?;
    }
    Ok(binding.bound_cycle)
}

pub(super) fn start(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, h: &Hold, l: &Lien, u: &Unit) -> Result<(), Fail> {
    control(s, cx)?;
    require(l.state == OFFERED && u.holder == cx.header.key_id && h.owner == cx.header.principal, 0x1004, 1)?;
    for k in [slot(id, 1), slot(id, 2), key(UNIT_HOLD, id), key(LOAN, id)] {
        require(get(s, &k)?.is_none(), 0x1003, 1)?;
    }
    let origin = Origin { offer: *cx.tx_id, owner: u.holder, funding: ZERO32, lender: ZERO32, at: 0 };
    origin.check(id, 0)?;
    save(s, &slot(id, 1), Some(origin.bound(&cx.params.network_id, id, h, l, u)))?;
    save(s, &key(UNIT_HOLD, id), Some(encode_hold(h)))?;
    save(s, &key(LOAN, id), Some(encode_loan(l)))?;
    typed::put(s, &keys::unit(&h.item.work, h.item.class, h.item.serial), u)?;
    Ok(())
}

fn original(s: &dyn StateView, id: &B32) -> Result<(Origin, Vec<u8>), Fail> {
    let b = get(s, &slot(id, 1))?.ok_or(Fail::field(0x1002, 1))?;
    require(b.len() == 172, 0x1001, 1)?;
    Ok((Origin::read(&b[..140])?, b))
}

/// A court can transfer an unfunded offer or an outstanding loan. The
/// former has no earned proceeds yet. After the first funding, the signed
/// payment witnesses retain their original owner for every future claim.
pub(in crate::handlers) fn rebind(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, u: &Unit) -> Result<(), Fail> {
    let get_rec = |family| get(s, &key(family, id))?.ok_or(Fail::field(0x1002, 1));
    let (h, l) = decode(&get_rec(UNIT_HOLD)?, &get_rec(LOAN)?)?;
    let (mut a, _) = original(s, id)?;
    if l.round == 0 {
        a.owner = u.holder;
    }
    a.check(id, l.round)?;
    save(s, &slot(id, 1), Some(a.bound(&cx.params.network_id, id, &h, &l, u)))
}

pub(super) fn load(s: &dyn StateView, cx: &Cx<'_>, id: &B32) -> Result<(Hold, Lien), Fail> {
    control(s, cx)?;
    let get_rec = |family| get(s, &key(family, id))?.ok_or(Fail::field(0x1002, 1));
    let (h, l) = decode(&get_rec(UNIT_HOLD)?, &get_rec(LOAN)?)?;
    let u: Unit = typed::get(s, &keys::unit(&h.item.work, h.item.class, h.item.serial))?;
    let (a, raw) = original(s, id)?;
    a.check(id, l.round)?;
    require(
        (a.owner == u.holder || fund::carried(s, id, &u.holder)?)
            && a.bound(&cx.params.network_id, id, &h, &l, &u) == raw,
        0x1001,
        1,
    )?;
    Ok((h, l))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finish(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    h: &Hold,
    l: &Lien,
    u: &mut Unit,
    ended: bool,
) -> Result<(), Fail> {
    let net = &cx.params.network_id;
    if ended {
        // REPAY and RELEASE have already advanced the stack. A pending
        // TITLE keeps its own lock until the entitled wallet claims.
        if u.lock_ref == *id && get(s, &slot(&pending(net, id, l.round, TITLE), TITLE))?.is_none() {
            u.flags &= !FLAG;
            u.lock_ref = ZERO32;
        }
    } else {
        let (mut a, _) = original(s, id)?;
        if l.state == ACTIVE {
            a.funding = *cx.tx_id;
            a.lender = cx.header.key_id;
            a.at = cx.block.time_ms;
        }
        a.check(id, l.round)?;
        save(s, &slot(id, 1), Some(a.bound(net, id, h, l, u)))?;
    }
    save(s, &key(UNIT_HOLD, id), (!ended).then(|| encode_hold(h)))?;
    save(s, &key(LOAN, id), (!ended).then(|| encode_loan(l)))?;
    typed::put(s, &keys::unit(&h.item.work, h.item.class, h.item.serial), u)?;
    Ok(())
}

struct Leg {
    role: u8,
    net: B32,
    id: B32,
    source: B32,
    payer: B32,
    wallet: B32,
    at: u64,
    amount: u128,
    hold: Hold,
    loan: Lien,
    origin: Origin,
}

impl Leg {
    fn bytes(&self) -> Vec<u8> {
        let mut v = OBLIGATION.to_be_bytes().to_vec();
        v.extend(2u16.to_be_bytes());
        v.push(self.role);
        for item in [self.net, self.id, self.source, self.payer, self.wallet] {
            v.extend(item)
        }
        v.extend(self.at.to_be_bytes());
        v.extend(self.amount.to_be_bytes());
        v.extend(encode_hold(&self.hold));
        v.extend(encode_loan(&self.loan));
        v.extend(self.origin.bytes());
        v
    }
    fn from_bytes(v: &[u8]) -> Result<Self, Fail> {
        require(v.len() == 668 && v.starts_with(&[0x17, 0x56, 0, 2]), 0x1001, 1)?;
        let (hold, loan) = decode(&v[189..356], &v[356..528])?;
        let origin = Origin::read(&v[528..])?;
        let parse = || -> Result<Self, u16> {
            let mut r = Reader::new(&v[4..189]);
            let out = Self {
                role: r.u8()?,
                net: r.b32()?,
                id: r.b32()?,
                source: r.b32()?,
                payer: r.b32()?,
                wallet: r.b32()?,
                at: r.u64()?,
                amount: r.u128()?,
                hold,
                loan,
                origin,
            };
            r.finish()?;
            Ok(out)
        };
        parse().map_err(|_| Fail::field(0x1001, 1))
    }
    fn check(&self, net: &B32, id: &B32, round: u32, role: u8) -> Result<(), Fail> {
        let h = &self.hold;
        let l = &self.loan;
        require(
            self.net == *net && self.id == *id && l.round == round && self.role == role && self.source != ZERO32,
            0x1001,
            1,
        )?;
        self.origin.check(id, round)?;
        require(
            self.payer != ZERO32
                && word_address(&self.wallet).is_some()
                && self.at >= h.made
                && self.at >= self.origin.at,
            0x1001,
            1,
        )?;
        let valid = match role {
            PROCEEDS => {
                round == 0
                    && l.state == OFFERED
                    && self.at < l.offer_end
                    && self.amount == l.principal
                    && self.payer != h.owner
                    && (!l.only || self.payer == h.party)
            }
            REFINANCE => {
                round > 0
                    && l.state == CALLED
                    && self.at >= l.call
                    && self.at < l.call_end
                    && self.amount == l.repay
                    && self.payer != h.party
                    && self.payer != h.owner
            }
            REPAY => round > 0 && matches!(l.state, ACTIVE | CALLED) && self.amount == l.repay,
            TITLE => {
                round > 0
                    && l.state == CALLED
                    && self.at >= l.call_end
                    && self.payer == h.party
                    && self.wallet == self.origin.lender
            }
            _ => false,
        };
        require(valid, 0x1001, 1).map_err(Fail::Rule)
    }
    fn beneficiary(&self) -> (B32, B32) {
        if self.role == PROCEEDS {
            (self.hold.owner, self.origin.owner)
        } else {
            (self.hold.party, self.origin.lender)
        }
    }
    fn verify_funding(&self, s: &dyn StateView) -> Result<(), Fail> {
        let (orig, _) = original(s, &self.id)?;
        require(orig.offer == self.origin.offer && orig.owner == self.origin.owner, 0x1001, 1)?;
        let n = self.loan.round;
        if n == 0 {
            return Ok(());
        }
        let role = if n == 1 { PROCEEDS } else { REFINANCE };
        let pid = pending(&self.net, &self.id, n - 1, role);
        let raw = get(s, &slot(&pid, role))?.ok_or(Fail::field(0x1002, 1))?;
        let prior = Self::from_bytes(&raw)?;
        prior.check(&self.net, &self.id, n - 1, role)?;
        let a = &self.hold;
        let b = &prior.hold;
        require(
            prior.source == self.origin.funding
                && prior.payer == a.party
                && prior.wallet == self.origin.lender
                && prior.at == self.origin.at
                && prior.amount == self.loan.principal
                && prior.loan.asset == self.loan.asset
                && prior.origin.offer == orig.offer
                && prior.origin.owner == orig.owner
                && (a.owner == b.owner || fund::prior_owner(s, &self.id, n, &b.owner)?)
                && a.item.work == b.item.work
                && a.item.serial == b.item.serial
                && a.item.class == b.item.class,
            0x1001,
            1,
        )?;
        Ok(())
    }
}

pub(super) fn reserve(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, role: u8, amount: u128) -> Result<(), Fail> {
    let net = cx.params.network_id;
    let (h, mut l) = load(s, cx, id)?;
    // A refinance receipt attests the effective window as seen at the
    // moment of funding. Later pauses cannot change an earned payment.
    if role == REFINANCE {
        let held = fund::held_ms(s, id)?;
        l.call = l.call.saturating_add(held);
        l.call_end = l.call_end.saturating_add(held);
    }
    let round = l.round;
    let asset = l.asset;
    let pid = pending(&net, id, round, role);
    let leg = Leg {
        role,
        net,
        id: *id,
        source: *cx.tx_id,
        payer: cx.header.principal,
        wallet: cx.header.key_id,
        at: cx.block.time_ms,
        amount,
        hold: h,
        loan: l,
        origin: original(s, id)?.0,
    };
    leg.check(&net, id, round, role)?;
    leg.verify_funding(s)?;
    require(get(s, &slot(&pid, role))?.is_none() && get(s, &slot(&pid, role | 0x80))?.is_none(), 0x1003, 1)?;
    if role != TITLE {
        require(cx.params.held_money && held_money::held(s, &pid, &asset)? == 0, 0x1001, 1)?;
        require(money::balance(s, HolderKind::Principal, &leg.payer, &asset)? >= amount, 0x1007, 3)?;
        money::debit(s, HolderKind::Principal, &leg.payer, &asset, amount)?;
        money::credit(s, held_money::KIND, &pid, &asset, amount)?;
    }
    let bytes = leg.bytes();
    require(bytes.len() == 668, 0x1001, 1)?;
    save(s, &slot(&pid, role), Some(bytes))
}

fn land(s: &mut dyn StateWrite, cx: &Cx<'_>, leg: &Leg, locked: B32) -> Result<(), Fail> {
    let h = &leg.hold;
    let item = h.item;
    let k = keys::unit(&item.work, item.class, item.serial);
    let bytes = get(s, &k)?.ok_or(Fail::field(0x1002, 5))?;
    require(witness(&bytes) == locked, 0x1001, 5)?;
    let mut u: Unit = typed::get(s, &k)?;
    require(
        u.lock_ref == leg.id
            && (u.holder == leg.origin.owner || fund::carried(s, &leg.id, &u.holder)?)
            && u.flags == FLAG
            && u.status == Unit::HELD,
        0x1001,
        5,
    )?;
    require(get(s, &key(UNIT_HOLD, &leg.id))?.is_none() && get(s, &key(LOAN, &leg.id))?.is_none(), 0x1001, 1)?;
    require(leg.origin.bound(&leg.net, &leg.id, h, &leg.loan, &u) == original(s, &leg.id)?.1, 0x1001, 1)?;
    let w = open_work(s, cx, &item.work)?;
    let mut c: NftClass = typed::get(s, &keys::nft_class(&item.work, item.class))?;
    require(
        bind(item, &w, &u) == leg.loan.bind && c.patron_bps == 0 && c.sale_floor == 0 && c.gift_fee == 0,
        0x1001,
        5,
    )?;
    // The SETTLE handler already paid the exact price split atomically with
    // the pending title. Never charge those payees a second time on delivery.
    fund::limit_ordinary(s, cx, &item.work, item.class, Some(&u.holder), Some(&cx.header.key_id), 1)?;
    convey(s, cx, h, &leg.loan, &w, &mut c, &mut u, leg.amount)?;
    u.lock_ref = ZERO32;
    u.flags &= !FLAG;
    typed::put(s, &k, &u)?;
    Ok(())
}

pub(in crate::handlers::nft_rights) fn claim(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Value) -> Result<(), Fail> {
    let f = body.as_struct().ok_or(Fail::field(0x1001, 1))?;
    require(f.len() == 9, 0x1001, 1)?;
    let hash = |i: usize| f[i].as_b32().ok_or(Fail::field(0x1001, i as u32 + 1));
    let number = |i: usize| f[i].as_uint().and_then(|x| u32::try_from(x).ok()).ok_or(Fail::field(0x1001, i as u32 + 1));
    let id = hash(0)?;
    let role = u8::try_from(number(1)?).map_err(|_| Fail::field(0x1001, 2))?;
    let round = number(2)?;
    let net = &cx.params.network_id;
    let pid = pending(net, &id, round, role);
    let spent = slot(&pid, role | 0x80);
    require(get(s, &spent)?.is_none(), 0x100c, 1)?;
    let raw = get(s, &slot(&pid, role))?.ok_or(Fail::field(0x1002, 1))?;
    let receipt = hash(3)?;
    require(receipt == witness(&raw), 0x1001, 4)?;
    let leg = Leg::from_bytes(&raw)?;
    leg.check(net, &id, round, role)?;
    leg.verify_funding(s)?;
    let (who, original) = leg.beneficiary();
    require(hash(5)? == who && cx.header.principal == who && hash(6)? == original, 0x1004, 6)?;
    let to = hash(7)?;
    let cycle = number(8)?;
    require(to == original && to == cx.header.key_id && to != ZERO32, 0x1004, 8)?;
    require(control(s, cx)? == cycle, 0x1001, 9)?;
    let a = word_address(&to).ok_or(Fail::field(0x1004, 8))?;
    require(leg.at <= cx.block.time_ms && *cx.tx_id != ZERO32, 0x1001, 1)?;
    require(leg.loan.asset != ids::asset_fake6529() || cx.params.currency_asset == leg.loan.asset, 0x3411, 1)?;
    if role == TITLE {
        land(s, cx, &leg, hash(4)?)?;
    } else {
        require(hash(4)? == ZERO32 && held_money::held(s, &pid, &leg.loan.asset)? == leg.amount, 0x1001, 5)?;
        held_money::pay_out(s, &pid, &leg.loan.asset, &a, leg.amount, cx.block.height)?;
    }
    let mut record = vec![0x17, 0x56, 0, 3];
    record.extend(receipt);
    record.extend(cx.tx_id);
    record.extend(to);
    record.extend(cycle.to_be_bytes());
    save(s, &spent, Some(record))
}
