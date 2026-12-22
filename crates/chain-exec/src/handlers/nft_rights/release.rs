use super::*;

#[cfg(test)]
mod tests;

// ClassTerms stores the original immutable mask and one optional release.
// The effective binding is a read at the execution time, never a mutation.
#[derive(Clone, Copy)]
pub(super) struct Release {
    pub(super) step: u8,
    pub(super) due: u64,
    pub(super) by: B32,
    pub(super) wallet: B32,
    pub(super) origin: B32,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Terms {
    pub(super) mask: u8,
    pub(super) release: Option<Release>,
}

impl Terms {
    pub(super) fn stored(self) -> Option<Vec<u8>> {
        if self.mask == 0 && self.release.is_none() {
            return None;
        }
        let mut b = header(0x1741);
        b.resize(164, 0);
        b[6] = self.mask;
        if let Some(p) = self.release {
            b[3] = 2;
            b.extend(p.origin);
            b[53] = p.step;
            b[54] = 1;
            b[71..79].copy_from_slice(&p.due.to_be_bytes());
            b[79..111].copy_from_slice(&p.by);
            b[111..143].copy_from_slice(&p.wallet);
        }
        Some(b)
    }

    pub(super) fn decode(b: &[u8]) -> Result<Self, Fail> {
        if !matches!(b.len(), 164 | 196) || b[6] & !0x3e != 0 {
            return Err(corrupt().into());
        }
        let mut terms = Self { mask: b[6], release: None };
        let due = u64::from_be_bytes(b[71..79].try_into().unwrap());
        if due != 0 {
            if b.len() != 196 {
                return Err(corrupt().into());
            }
            let origin: B32 = b[164..].try_into().unwrap();
            if origin == ZERO32 {
                return Err(corrupt().into());
            }
            let by = b[79..111].try_into().unwrap();
            let wallet: B32 = b[111..143].try_into().unwrap();
            if !matches!(b[53], 0 | 255) || by == ZERO32 || wallet == ZERO32 || wallet[..12] != [0; 12] {
                return Err(corrupt().into());
            }
            terms.release = Some(Release { step: b[53], due, by, wallet, origin });
        }
        if terms.stored().as_deref() != Some(b) {
            return Err(corrupt().into());
        }
        Ok(terms)
    }

    pub(super) fn load(s: &dyn StateView, cx: &Cx<'_>, work: &B32, ci: u8) -> Result<Self, Fail> {
        cx.meter.add(cx.params.prices().read())?;
        Self::read_at(s, work, ci)
    }

    fn read_at(s: &dyn StateView, work: &B32, ci: u8) -> Result<Self, Fail> {
        match get(s, &keys::class_terms(work, ci))? {
            None => Ok(Self::default()),
            Some(b) => Self::decode(&b),
        }
    }
}

pub(in crate::handlers) fn release_enabled(rules: &chain_tx::rules::Rules) -> bool {
    rules.joint_19() && rules.accepts_op(0x1446, 1)
}

pub(in crate::handlers) fn effective_binding(
    s: &dyn StateView,
    cx: &Cx<'_>,
    work: &B32,
    ci: u8,
    class: &NftClass,
) -> Result<u8, Fail> {
    let rules = &cx.params.rules;
    if class.binding != binding::IDENTITY || !release_enabled(rules) {
        return Ok(class.binding);
    }
    let terms = Terms::load(s, cx, work, ci)?;
    resolve(terms, cx, class)
}

// The grant operation already budgets the terms lookup.
pub(in crate::handlers) fn binding_and_mask(
    s: &dyn StateView,
    cx: &Cx<'_>,
    work: &B32,
    ci: u8,
    class: &NftClass,
) -> Result<(u8, u8), Fail> {
    let rules = &cx.params.rules;
    if class.binding != binding::IDENTITY || !release_enabled(rules) {
        return Ok((class.binding, identity::no_grant(s, rules, work, ci)?));
    }
    let terms = Terms::read_at(s, work, ci)?;
    Ok((resolve(terms, cx, class)?, terms.mask))
}

fn resolve(terms: Terms, cx: &Cx<'_>, class: &NftClass) -> Result<u8, Fail> {
    if terms.release.is_some_and(|p| cx.block.time_ms >= p.due) {
        if !identity::numbered(class) || class.binding_ref != ZERO32 || class.binding_arg != 0 {
            return Err(corrupt().into());
        }
        return Ok(binding::FREE);
    }
    Ok(class.binding)
}

fn release_actor(cx: &Cx<'_>) -> Result<B32, Fail> {
    let who = cx.header.principal;
    let address = match cx.signer {
        Signer::Wallet { address } => address_word(address),
        _ => return Err(Fail::field(0x020d, 0)),
    };
    require(
        who != ZERO32
            && address == cx.header.key_id
            && address != ZERO32
            && cx.header.key_type == 1
            && cx.header.auth_ref == ZERO32
            && cx.header.sponsor_ref == ZERO32
            && cx.header.fee_mode == 3,
        0x1004,
        0,
    )?;
    Ok(who)
}

fn write(s: &mut dyn StateWrite, id: &B32, ci: u8, terms: Terms, work: &Work) -> Result<(), Fail> {
    let k = keys::class_terms(id, ci);
    save(s, &k, terms.stored())?;
    typed::put(s, &keys::work(id), work)?;
    Ok(())
}

// Only a static numbered edition is supported. A release does not
// clear a holder's flags, change ownership or rewrite the birth binding.
pub(super) fn start(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: B32,
    ci: u8,
    step: u8,
    change: u8,
    value: u128,
) -> Result<(), Fail> {
    use crate::typed::Covenant;
    use chain_tx::nft_ops as no;
    let tau = cx.block.time_ms;
    require(release_enabled(&cx.params.rules), chain_tx::codes::UNKNOWN_VERSION, 0)?;
    let who = release_actor(cx)?;
    let mut work = open_work(s, cx, &id)?;
    let ck = keys::nft_class(&id, ci);
    require(records::exists(s, &ck)?, 0x1002, 2)?;
    let class: NftClass = typed::get(s, &ck)?;
    require(
        work.collection_id == ZERO32
            && class.binding_ref == ZERO32
            && class.binding_arg == 0
            && class.schedule_steps == 0
            && class.numbering == numbering::AT_MINT
            && class.role == no::role::EDITION
            && class.variation == no::variation::IDENTICAL
            && class.supply_rule == no::supply::FIXED
            && class.sale_handler == no::sale::NONE
            && class.gift_rule == no::gift::FREE
            && class.gift_fee == 0
            && class.sale_floor == 0,
        chain_tx::codes::UNKNOWN_VERSION,
        2,
    )?;
    let cov: Covenant = typed::get(s, &keys::covenant(&id))?;
    let power = nft::in_force(&cov, None, no::power::BIND_RELEASE, tau).ok_or(Fail::field(0x3412, 1))?;
    require(crate::heirs::acts_for(s, cx.params, &who, &nft::holder_principal(power, &work))?, 0x3412, 1)?;
    let mut terms = Terms::load(s, cx, &id, ci)?;
    require(terms.release.is_none_or(|r| tau >= r.due), 0x3488, 2)?;
    require(matches!(step, 0 | 255), 0x1002, 3)?;
    require(class.binding == binding::IDENTITY && change == 1 && terms.release.is_none(), 0x347c, 4)?;
    require(value == 0, 0x010d, 5)?;
    let due =
        tau.checked_add(u64::from(cov.delay_days) * 86_400_000).filter(|&t| t != 0).ok_or(Fail::field(0x1006, 1))?;
    require(*cx.tx_id != ZERO32, 0x010d, 0)?;
    terms.release = Some(Release { step, due, by: who, wallet: cx.header.key_id, origin: *cx.tx_id });
    let n = nft::class_quantity(ci, u64::from(step) * 256 + u64::from(change));
    work.provenance_root = nft::event_root(&work.provenance_root, 57, tau, cx.tx_id, &who, &ZERO32, n, due.into());
    write(s, &id, ci, terms, &work)
}

fn cancel(s: &mut dyn StateWrite, cx: &Cx<'_>, id: B32, ci: u8, origin: B32) -> Result<(), Fail> {
    let who = release_actor(cx)?;
    let tau = cx.block.time_ms;
    let key = keys::work(&id);
    require(records::exists(s, &key)?, 0x1002, 2)?;
    let mut w: Work = typed::get(s, &key)?;
    require(w.birth_currency == cx.params.currency_asset, 0x3411, 2)?;
    let mut terms = Terms::load(s, cx, &id, ci)?;
    let p = terms.release.filter(|r| tau < r.due).ok_or(Fail::field(0x341f, 4))?;
    require(p.origin == origin, 0x341f, 6)?;
    require(crate::heirs::acts_for(s, cx.params, &who, &p.by)?, 0x1004, 2)?;
    require(cx.header.key_id != p.wallet, chain_tx::codes::CANCEL_SAME_WALLET, 0)?;
    terms.release = None;
    let n = u64::from(chain_tx::binding_release::SLOT) * 256 + u64::from(ci);
    w.provenance_root =
        nft::event_root(&w.provenance_root, nft::event::ACT_CANCELLED, tau, cx.tx_id, &who, &ZERO32, n, 255);
    write(s, &id, ci, terms, &w)
}

pub(in crate::handlers) fn dispatch(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    use chain_tx::binding_release::{self, Action};
    require(release_enabled(&cx.params.rules), chain_tx::codes::UNKNOWN_VERSION, 0)?;
    let op = binding_release::check(code, body, cx.header, &cx.params.rules)?;
    let mut pending = chain_state::Overlay::new(&*s);
    match op {
        Action::Release { work, class, step, change, value } => {
            start(&mut pending, cx, work, class, step, change, value)?;
        }
        Action::Cancel { work, class, origin } => cancel(&mut pending, cx, work, class, origin)?,
    }
    for (k, v) in pending.into_diff() {
        save(s, &k, v)?;
    }
    Ok(())
}
