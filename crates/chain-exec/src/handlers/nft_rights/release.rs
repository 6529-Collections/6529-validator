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
        Self::decode_under(b, false)
    }

    fn decode_under(b: &[u8], collective: bool) -> Result<Self, Fail> {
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
            if !matches!(b[53], 0 | 255) || by == ZERO32 || (!collective && wallet == ZERO32) || wallet[..12] != [0; 12]
            {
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
        Ok(Self::load_pair(s, cx, work, ci)?.1)
    }

    fn load_pair(s: &dyn StateView, cx: &Cx<'_>, work: &B32, ci: u8) -> Result<(u16, Self), Fail> {
        cx.meter.add(cx.params.prices().read())?;
        Self::read_at(s, Some(cx), work, ci)
    }

    // A release adds a deadline and origin to the same class record.
    // Decode the rest strictly under its original schema, including the
    // requirement that a v2 row contains a nonempty release.
    pub(super) fn trial_release(b: &[u8]) -> Result<(u16, Self), Fail> {
        if b.len() != 196 {
            return Err(corrupt().into());
        }
        let bits = u16::from_be_bytes([b[4], b[5]]);
        if bits > 15 {
            return Err(corrupt().into());
        }
        let mut plain = b.to_vec();
        plain[4..6].fill(0);
        Ok((bits, Self::decode_under(&plain, true)?))
    }

    fn read_at(s: &dyn StateView, _cx: Option<&Cx<'_>>, work: &B32, ci: u8) -> Result<(u16, Self), Fail> {
        match get(s, &keys::class_terms(work, ci))? {
            None => Ok((0, Self::default())),
            Some(b)
                if _cx.is_none_or(|cx| chain_tx::actions::active(cx.params))
                    && (b.len() == 196 || identity::extended(&b)) =>
            {
                if b.len() == 196 {
                    return Self::trial_release(&b);
                }
                let (bits, mask) = identity::static_mask(&b)?;
                // This reader is only used for IDENTITY releases. A CAPPED
                // fee term cannot be dropped by treating it as an empty mask.
                if b[147] != 0 {
                    return Err(corrupt().into());
                }
                Ok((bits, Self { mask, release: None }))
            }
            Some(b) => Ok((0, Self::decode(&b)?)),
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
    let (_, terms) = Terms::read_at(s, Some(cx), work, ci)?;
    Ok((resolve(terms, cx, class)?, terms.mask))
}

fn resolve(terms: Terms, cx: &Cx<'_>, class: &NftClass) -> Result<u8, Fail> {
    if terms.release.is_some_and(|p| cx.block.time_ms >= p.due) {
        let numbered = identity::numbered(class);
        let numbered = if chain_tx::actions::active(cx.params) {
            class.binding == binding::IDENTITY
                && !matches!(class.role, 11 | 12 | 17 | 18)
                && identity::numbered_trial(class)
        } else {
            numbered
        };
        if !numbered || class.binding_ref != ZERO32 || class.binding_arg != 0 {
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

fn write(s: &mut dyn StateWrite, id: &B32, ci: u8, _bits: u16, terms: Terms, work: &Work) -> Result<(), Fail> {
    let k = keys::class_terms(id, ci);
    let bytes = terms.stored();
    let bytes = if _bits != 0 {
        // Cancelling the last act must retain even a declaration with no
        // grant mask if it carries composition flags.
        let mut b = bytes.unwrap_or_else(|| {
            let mut blank = header(0x1741);
            blank.resize(164, 0);
            blank
        });
        b[4..6].copy_from_slice(&_bits.to_be_bytes());
        Some(b)
    } else {
        bytes
    };
    save(s, &k, bytes)?;
    typed::put(s, &keys::work(id), work)?;
    Ok(())
}

// Only a numbered class without a schedule can be released. A release does not
// clear a holder's flags, change ownership or rewrite the birth binding.
fn start(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    action: chain_tx::binding_release::Action,
    authorized: Option<&Value>,
) -> Result<(), Fail> {
    use crate::typed::Covenant;
    use chain_tx::binding_release::Action;
    use chain_tx::nft_ops as no;
    let Action::Release { work: id, class: ci, step, change, value } = action else {
        return Err(Fail::field(chain_tx::codes::MALFORMED, 0));
    };
    let tau = cx.block.time_ms;
    require(release_enabled(&cx.params.rules), chain_tx::codes::UNKNOWN_VERSION, 0)?;
    let sender = release_actor(cx)?;
    let (who, wallet) = (sender, cx.header.key_id);
    let (who, wallet) = if let Some(body) = authorized {
        use crate::handlers::beyond::authority::{self, Who};
        // Read the work after authorization so the release event follows
        // any AUTHORITY_USED event. Both writes share the same overlay.
        let office = Who::Holder(no::power::BIND_RELEASE);
        authority::authorize(s, cx, &id, office, chain_tx::binding_release::OPEN, body, 6)?;
        authority::actor(s, cx, &id, office)?
    } else {
        (who, wallet)
    };
    let mut work = open_work(s, cx, &id)?;
    let ck = keys::nft_class(&id, ci);
    require(records::exists(s, &ck)?, 0x1002, 2)?;
    let class: NftClass = typed::get(s, &ck)?;
    if chain_tx::actions::active(cx.params) {
        require(!matches!(class.role, 11 | 12 | 17 | 18), 0x3812, 2)?;
    }
    let supported = work.collection_id == ZERO32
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
        && class.sale_floor == 0;
    let supported = if chain_tx::actions::active(cx.params) { identity::numbered_trial(&class) } else { supported };
    require(supported, chain_tx::codes::UNKNOWN_VERSION, 2)?;
    let cov: Covenant = typed::get(s, &keys::covenant(&id))?;
    if authorized.is_none() {
        let power = nft::in_force(&cov, None, no::power::BIND_RELEASE, tau).ok_or(Fail::field(0x3412, 1))?;
        if chain_tx::actions::active(cx.params) {
            // The earlier body carries no authority object.
            require(nft::holder_principal(power, &work) != ZERO32, 0x3412, 1)?;
            crate::handlers::beyond::authority::in_force(s, cx, &id, no::power::BIND_RELEASE)?;
        }
        require(crate::heirs::acts_for(s, cx.params, &who, &nft::holder_principal(power, &work))?, 0x3412, 1)?;
    }
    let (bits, mut terms) = Terms::load_pair(s, cx, &id, ci)?;
    require(terms.release.is_none_or(|r| tau >= r.due), 0x3488, 2)?;
    require(matches!(step, 0 | 255), 0x1002, 3)?;
    require(class.binding == binding::IDENTITY && change == 1 && terms.release.is_none(), 0x347c, 4)?;
    require(value == 0, 0x010d, 5)?;
    let due =
        tau.checked_add(u64::from(cov.delay_days) * 86_400_000).filter(|&t| t != 0).ok_or(Fail::field(0x1006, 1))?;
    require(*cx.tx_id != ZERO32, 0x010d, 0)?;
    terms.release = Some(Release { step, due, by: who, wallet, origin: *cx.tx_id });
    let n = nft::class_quantity(ci, u64::from(step) * 256 + u64::from(change));
    work.provenance_root = nft::event_root(&work.provenance_root, 57, tau, cx.tx_id, &who, &ZERO32, n, due.into());
    write(s, &id, ci, bits, terms, &work)
}

fn cancel(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: B32,
    ci: u8,
    origin: B32,
    authorized: Option<(B32, B32)>,
) -> Result<(), Fail> {
    let who = release_actor(cx)?;
    let tau = cx.block.time_ms;
    let key = keys::work(&id);
    require(records::exists(s, &key)?, 0x1002, 2)?;
    let mut w: Work = typed::get(s, &key)?;
    require(w.birth_currency == cx.params.currency_asset, 0x3411, 2)?;
    let (bits, mut terms) = Terms::load_pair(s, cx, &id, ci)?;
    let p = terms.release.filter(|r| tau < r.due).ok_or(Fail::field(0x341f, 4))?;
    require(p.origin == origin, 0x341f, 6)?;
    if chain_tx::actions::active(cx.params) && authorized.is_none() {
        let cov: crate::typed::Covenant = typed::get(s, &keys::covenant(&id))?;
        let direct = cov
            .powers
            .iter()
            .any(|term| term.power == chain_tx::nft_ops::power::BIND_RELEASE && matches!(term.holder, 1 | 2));
        require(direct && p.wallet != ZERO32, 0x1004, 2)?;
    }
    if let Some((actor, ZERO32)) = authorized {
        require(p.wallet == ZERO32 && actor == p.by, 0x1004, 2)?;
    } else {
        require(crate::heirs::acts_for(s, cx.params, &who, &p.by)?, 0x1004, 2)?;
        require(cx.header.key_id != p.wallet, chain_tx::codes::CANCEL_SAME_WALLET, 0)?;
    }
    terms.release = None;
    let n = u64::from(chain_tx::binding_release::SLOT) * 256 + u64::from(ci);
    w.provenance_root =
        nft::event_root(&w.provenance_root, nft::event::ACT_CANCELLED, tau, cx.tx_id, &who, &ZERO32, n, 255);
    write(s, &id, ci, bits, terms, &w)
}

pub(in crate::handlers) fn dispatch(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    use chain_tx::binding_release::{self, Action};
    require(release_enabled(&cx.params.rules), chain_tx::codes::UNKNOWN_VERSION, 0)?;
    let op = binding_release::check(code, body, cx.header, &cx.params.rules)?;
    let mut pending = chain_state::Overlay::new(&*s);
    match op {
        Action::Release { .. } => {
            start(&mut pending, cx, op, None)?;
        }
        Action::Cancel { work, class, origin } => cancel(&mut pending, cx, work, class, origin, None)?,
    }
    for (k, v) in pending.into_diff() {
        save(s, &k, v)?;
    }
    Ok(())
}

pub(in crate::handlers) fn authorized(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    code: u16,
    body: &Value,
) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) {
        return Err(Fail::field(chain_tx::codes::UNKNOWN_VERSION, 0));
    }
    let op = chain_tx::beyond::binding::parse(code, body, cx.header, &cx.params.rules)?;
    let mut pending = chain_state::Overlay::new(&*s);
    start(&mut pending, cx, op, Some(body))?;
    for (k, v) in pending.into_diff() {
        save(s, &k, v)?;
    }
    Ok(())
}

pub(in crate::handlers) fn cancel_authorized(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    ci: u8,
    body: &Value,
) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) {
        return Err(Fail::field(chain_tx::codes::UNKNOWN_VERSION, 0));
    }
    use crate::handlers::beyond::authority::{self, Who};
    let origin = body
        .as_struct()
        .and_then(|v| v.get(6))
        .and_then(Value::as_b32)
        .filter(|b| *b != ZERO32)
        .ok_or(Fail::field(0x010d, 7))?;
    let office = Who::Holder(chain_tx::nft_ops::power::BIND_RELEASE);
    authority::authorize(s, cx, id, office, chain_tx::binding_release::CANCEL, body, 6)?;
    let actor = authority::actor(s, cx, id, office)?;
    cancel(s, cx, *id, ci, origin, Some(actor))
}

pub(in crate::handlers) fn still_bound(s: &dyn StateView, w: &B32, c: u8, now: u64) -> Result<bool, Fail> {
    // The court runs only on the private clock, including at read time.
    Ok(Terms::read_at(s, None, w, c)?.1.release.is_none_or(|p| now < p.due))
}
