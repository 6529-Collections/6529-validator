//! The vote digest locates the book but cannot authorize it. Each use must
//! reconstruct the exact approved reservation and match the unique origin.
use super::*;
use chain_tx::schema::Reader;

const DETAIL: u8 = 23;

fn encode(t: &Reservation) -> Vec<u8> {
    let c = t.capacity;
    let mut v = tag(PENDING).to_vec();
    v.push(DETAIL);
    v.extend(c.profile);
    v.extend(c.rules.to_be_bytes());
    for n in [c.until, c.per_slot, c.crossing_extra, c.crossing_slack, c.other_system_ru, c.guaranteed_ru, c.opening_ru]
    {
        v.extend(n.to_be_bytes());
    }
    v.extend(c.opening_limit.to_be_bytes());
    v.extend(t.policy.terms);
    v.extend([u8::from(t.policy.exclude_shared), u8::from(t.policy.exclude_champions)]);
    v.extend(t.group);
    v.extend(t.group_version.to_be_bytes());
    v.push(u8::from(t.before_transactions));
    v.extend(t.session);
    for n in [t.starts, t.ends, t.deadline] {
        v.extend(n.to_be_bytes());
    }
    v
}

pub(super) fn retain(s: &mut dyn StateWrite, id: &B32, t: &Reservation) -> Result<(), Fail> {
    let key = subkey(id, DETAIL);
    require(s.get(&key).map_err(AccessError::State)?.is_none(), codes::ALREADY_EXISTS)?;
    s.set(&key, encode(t)).map_err(AccessError::State)?;
    Ok(())
}

fn flag(b: u8) -> Result<bool, u16> {
    match b {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(codes::MALFORMED),
    }
}

fn reservation(raw: &[u8]) -> Result<Reservation, u16> {
    let mut r = Reader::new(raw);
    if r.take(4)? != tag(PENDING) || r.u8()? != DETAIL {
        return Err(codes::MALFORMED);
    }
    let t = Reservation {
        capacity: Capacity {
            profile: r.b32()?,
            rules: r.u32()?,
            until: r.u64()?,
            per_slot: r.u64()?,
            crossing_extra: r.u64()?,
            crossing_slack: r.u64()?,
            other_system_ru: r.u64()?,
            guaranteed_ru: r.u64()?,
            opening_ru: r.u64()?,
            opening_limit: r.u128()?,
        },
        policy: ClosePolicy { terms: r.b32()?, exclude_shared: flag(r.u8()?)?, exclude_champions: flag(r.u8()?)? },
        group: r.b32()?,
        group_version: r.u32()?,
        before_transactions: flag(r.u8()?)?,
        session: r.b32()?,
        starts: r.u64()?,
        ends: r.u64()?,
        deadline: r.u64()?,
    };
    if r.remaining() != 0 {
        return Err(codes::MALFORMED);
    }
    Ok(t)
}

fn unpack(raw: &[u8]) -> Result<(Domain, Plan, Tariff), u16> {
    let mut r = Reader::new(raw);
    let prefix = b"6529/champion/counted-vote/v2";
    if r.take(4)? != tag(PENDING) || r.take(prefix.len())? != prefix || r.u16()? != wire::VOTE {
        return Err(codes::MALFORMED);
    }
    let network = r.b32()?;
    let binding = Binding::parse(r.take(94)?).map_err(|_| codes::MALFORMED)?;
    let action = r.b32()?;
    let policy = r.b32()?;
    let plan = r.b32()?;
    let kind = r.u16()?;
    let mode = r.u8()?;
    let n = r.u8()?;
    let quorum_bps = r.u16()?;
    let ranked = match (mode, n) {
        (3, 1..=8) => (0..n).map(|_| r.b32()).collect::<Result<Vec<_>, _>>()?,
        (1 | 2, 2) => vec![],
        _ => return Err(codes::MALFORMED),
    };
    let d = Domain { network, binding, action, policy, plan, kind, mode, quorum_bps, ranked };
    let rate = Tariff {
        per_ru: r.u128()?,
        page: r.u64()?,
        pair: r.u64()?,
        lookup_limit: r.u64()?,
        empty: r.u64()?,
        finish: r.u64()?,
    };
    let p = Plan {
        owner: r.b32()?,
        asset: r.b32()?,
        allocation: r.b32()?,
        bound: r.u64()?,
        pairs: r.u64()?,
        close_slot: r.u64()?,
        per_slot: r.u64()?,
        session_start: r.u64()?,
        cutoff: r.u64()?,
        proof_slots: r.u64()?,
        signing_slots: r.u64()?,
        per_page: r.u128()?,
        per_pair: r.u128()?,
        empty: r.u128()?,
        finish: r.u128()?,
    };
    if r.remaining() != 0 {
        return Err(codes::MALFORMED);
    }
    Ok((d, p, rate))
}

pub(in super::super) fn load(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
) -> Result<(Domain, Plan, Tariff, Reservation), Fail> {
    joint(cx)?;
    cx.meter.add(cx.params.rules.prices().read().checked_mul(3).ok_or_else(invariant)?)?;
    let raw = s.get(&subkey(id, 1)).map_err(AccessError::State)?.ok_or_else(|| Fail::field(codes::NOT_FOUND, 1))?;
    let (d, p, r) = unpack(&raw).map_err(|_| invariant())?;
    if digest(&d)? != *id || book(&d, &p, r)? != raw || d.network != cx.params.network_id || p.required().is_none() {
        return Err(invariant());
    }
    // A valid historical record in a retired currency is ineligible.
    // Do not treat it as corrupt state or attempt to refund its balance.
    require(p.asset == cx.params.currency_asset, codes::FIELD_RULE)?;
    let v = s.get(&subkey(id, DETAIL)).map_err(AccessError::State)?.ok_or_else(invariant)?;
    let t = reservation(&v).map_err(|_| invariant())?;
    let receipt = t.commitment(&d, &p, r)?;
    if receipt == ZERO32
        || t.policy.commitment() != d.policy
        || !ordinary_limits::terms(&cx.params.rules, &p, &t)
        || s.get(&origin(&d)).map_err(AccessError::State)? != Some(record(id, &receipt))
    {
        return Err(invariant());
    }
    r.terms(&p, cx.params.rules.max_tx_work)?;
    Ok((d, p, r, t))
}

pub(in super::super) fn wanted(body: &Value) -> Result<Expected, Fail> {
    let a = wire::advance(body)?;
    Ok(Expected { vote: a.vote, cut: a.cut, index: a.index, prior: a.prior })
}

pub(crate) fn cast(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Value, branch: B32) -> Result<(), Fail> {
    let (id, _) = wire::vote(body)?;
    let (d, p, r, t) = load(s, cx, &id)?;
    let voter = issuance::live::voter(s, cx, &d, &t, branch)?;
    submit(s, cx, &voter, &d, (&p, r), &t, body)
}

#[cfg(test)]
mod tests {
    use super::super::super::tests::with_completed;
    use super::*;

    fn example(cx: &Cx<'_>, d: &Domain, p: &Plan) -> Reservation {
        Reservation {
            capacity: Capacity {
                profile: [51; 32],
                rules: cx.params.rules.version,
                until: p.cutoff,
                per_slot: 1,
                crossing_extra: 0,
                crossing_slack: 0,
                other_system_ru: 0,
                guaranteed_ru: 0,
                opening_ru: 2000,
                opening_limit: p.required().unwrap(),
            },
            policy: ClosePolicy { terms: [52; 32], exclude_shared: true, exclude_champions: false },
            group: [53; 32],
            group_version: 1,
            before_transactions: true,
            session: [54; 32],
            starts: d.binding.closes + 1,
            ends: d.binding.expires,
            deadline: d.binding.expires,
        }
    }

    #[test]
    fn details_and_ranked_or_binary_books_are_exact() {
        with_completed(|_, cx, d, p, r, _, _| {
            let t = example(cx, d, p);
            let mut raw = encode(&t);
            assert_eq!(raw.len(), 240);
            assert_eq!(encode(&reservation(&raw).unwrap()), raw);
            for n in 0..raw.len() {
                assert!(reservation(&raw[..n]).is_err());
            }
            for n in [145, 146, 183] {
                let mut wrong = raw.clone();
                wrong[n] = 2;
                assert!(reservation(&wrong).is_err());
            }
            raw.push(0);
            assert!(reservation(&raw).is_err());
            for mode in [1, 2, 3] {
                let mut d = d.clone();
                d.mode = mode;
                if mode != 3 {
                    d.ranked.clear();
                }
                let mut bytes = book(&d, p, r)?;
                let (got, plan, rate) = unpack(&bytes).unwrap();
                assert_eq!(got, d);
                assert_eq!(book(&got, &plan, rate)?, bytes);
                for n in 0..bytes.len() {
                    assert!(unpack(&bytes[..n]).is_err());
                }
                bytes.push(0);
                assert!(unpack(&bytes).is_err());
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn details_do_not_issue_or_replace_an_approval() {
        with_completed(|s, cx, d, p, r, _, _| {
            let mut ordinary = *p;
            ordinary.per_slot = 0;
            ordinary.proof_slots = 0;
            ordinary.signing_slots = 0;
            ordinary.allocation = ordinary.ordinary_tag();
            let p = &ordinary;
            let t = example(cx, d, p);
            let mut d = d.clone();
            d.plan = p.commitment();
            d.policy = t.policy.commitment();
            let id = digest(&d)?;
            let key = subkey(&id, DETAIL);
            let detail = encode(&t);
            assert_eq!(chain_tx::work::record_size(&key, Some(&detail)), 339);
            s.set(&subkey(&id, 1), book(&d, p, r)?).map_err(AccessError::State)?;
            assert!(load(s, cx, &id).is_err());
            retain(s, &id, &t)?;
            assert!(retain(s, &id, &t).is_err());
            assert!(load(s, cx, &id).is_err());
            let receipt = t.commitment(&d, p, r)?;
            s.set(&origin(&d), record(&id, &receipt)).map_err(AccessError::State)?;
            let before = cx.meter.ru_used();
            let (actual, plan, rate, terms) = load(s, cx, &id)?;
            assert_eq!(cx.meter.ru_used() - before, 3 * cx.params.rules.prices().read());
            assert_eq!(actual, d);
            assert_eq!(terms.commitment(&actual, &plan, rate)?, receipt);
            // A same-currency successor keeps the approval. Retirement
            // requires a separate proof that old escrows have drained.
            let mut active = cx.params.rules.clone();
            active.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            assert_eq!(terms.capacity.rules, 19);
            assert_eq!(plan.asset, chain_tx::ids::asset_fake6529());
            assert!(ordinary_limits::terms(&active, &plan, &terms));
            let mut lane = terms;
            lane.capacity.guaranteed_ru = 1;
            assert!(!ordinary_limits::terms(&active, &plan, &lane));
            let mut same = terms;
            same.capacity.rules = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            assert!(ordinary_limits::terms(&active, &plan, &same));
            active.currency_asset = chain_tx::ids::asset_6529();
            assert!(!ordinary_limits::terms(&active, &plan, &terms));
            let mut converted = plan;
            converted.asset = active.currency_asset;
            converted.allocation = converted.ordinary_tag();
            assert!(!ordinary_limits::terms(&active, &converted, &terms));
            let mut future = terms;
            future.capacity.rules = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            assert!(ordinary_limits::terms(&active, &converted, &future));
            assert!(!ordinary_limits::terms(&cx.params.rules, &converted, &future));
            let mut changed = t;
            changed.deadline -= 1;
            s.set(&key, encode(&changed)).map_err(AccessError::State)?;
            assert!(load(s, cx, &id).is_err());
            s.set(&key, detail).map_err(AccessError::State)?;
            s.set(&origin(&d), record(&[1; 32], &receipt)).map_err(AccessError::State)?;
            assert!(load(s, cx, &id).is_err());
            Ok(())
        })
        .unwrap();
    }
}
