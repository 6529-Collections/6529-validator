//! Direct ACT v3 under the ordinary measured Network fee. The signed
//! maximum is an admission bound, not an amount to debit or an
//! independent grant of payment authority.
use super::super::super::p61_flex;
use super::super::{flex_decision_bytes, flex_position, flex_rows, flex_terms, immutable_flex};
use super::*;

const FLEX: u8 = 2;

fn prices(r: &Request, max_fee: u128) -> (Charge, Charge) {
    let direct = Price { budget: ZERO32, quote: ZERO32, amount: max_fee };
    let empty = Price { amount: 0, ..direct };
    (direct.bill(r, lifecycle::ACT), empty.bill(r, APPLY))
}

pub(crate) fn flex_preimage(a: &Action) -> Result<Vec<u8>, Fail> {
    let r = &a.request;
    if r.term.checked_add(1) != Some(r.revision)
        || a.charge.amount == 0
        || (a.charge, a.hold) != prices(r, a.charge.amount)
    {
        return Err(malformed());
    }
    payment::choices(a, None)?;
    let mut raw = Vec::with_capacity(DIRECT_BYTES);
    raw.push(FLEX);
    raw.extend(r.term.to_be_bytes());
    raw.extend(r.revision.to_be_bytes());
    Price::from_bill(&a.charge).write(&mut raw);
    Price::from_bill(&a.hold).write(&mut raw);
    raw.push(0);
    Ok(raw)
}

fn terms(mut raw: &[u8], maximum: u128) -> Result<(u32, u32), Fail> {
    if raw.len() != DIRECT_BYTES || take::<1>(&mut raw)?[0] != FLEX || maximum == 0 {
        return Err(malformed());
    }
    let term = u32::from_be_bytes(take(&mut raw)?);
    let revision = u32::from_be_bytes(take(&mut raw)?);
    let a = Price::decode(&mut raw)?;
    let hold = Price::decode(&mut raw)?;
    if term.checked_add(1) != Some(revision)
        || a.amount != maximum
        || a.budget != ZERO32
        || a.quote != ZERO32
        || !hold.unused()
        || raw != [0]
    {
        return Err(malformed());
    }
    Ok((term, revision))
}

fn permission(parent: &dyn StateView, s: &dyn StateView, a: &Action, now: u64) -> Result<(), Fail> {
    let [pay] = a.payments.as_slice() else { return Err(malformed()) };
    if pay.mandate == 0 {
        return check_policy(parent, s, a, None);
    }
    let r = &a.request;
    let account = crate::handlers::shared_mandates::bound_account(
        (parent, s),
        &r.champion,
        &r.network,
        &a.asset,
        &pay.recipient,
        pay.mandate,
        now,
    )?;
    let first = amendments::payment_terms(parent, &r.champion)?;
    let current = amendments::payment_terms(s, &r.champion)?;
    if first != current {
        return Err(unavailable());
    }
    let (protected, founder, life) = current;
    let c = &life.rules;
    if protected != 1
        || life.version != r.version
        || life.resigned
        || life.dissolved
        || c.kind != 4
        || !c.valid()
        || life.charter != c.commitment()
        || life.constitution != c.constitution
        || founder == r.champion
        || pay.recipient == r.champion
        || pay.recipient == r.runner
        || pay.recipient == r.auditor
        || c.recipient != pay.recipient
        || pay.amount == 0
        || pay.amount > c.per_act
        || pay.amount > c.per_day
        || c.document
            != crate::handlers::shared_mandates::account_document(
                &r.network,
                &founder,
                &account,
                &a.asset,
                &c.recipient,
                c.per_act,
                c.per_day,
            )?
    {
        return Err(unavailable());
    }
    // The current fee step independently checks the live account policy,
    // sequence and inclusive limits before a payment can proceed.
    Ok(())
}

pub(crate) fn resolve_flex(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    source: &B32,
    limits: &p61_flex::Terms,
) -> Result<(Action, Option<Proposal>), Fail> {
    let (p, admitted) = flex_position(cx)?;
    let h = cx.header;
    if p.op != lifecycle::ACT
        || *source != admitted
        || *source == ZERO32
        || limits.asset != cx.params.currency_asset
        || !limits.matches(h, p.wire_size())
        || limits.encode() != flex_terms(p, source)?.encode()
    {
        return Err(malformed());
    }
    let compact = flex_decision_bytes(p, source)?;
    let (term, revision) = terms(compact, limits.max_fee)?;
    let (id, version, proofs) = flex_rows(p, source)?;
    let [proof] = proofs.as_slice() else { return Err(malformed()) };
    let act = &proof.act;
    if h.principal != id
        || h.key_type != 2
        || h.fee_mode != 3
        || h.sponsor_ref != ZERO32
        || h.key_id == ZERO32
        || h.auth_ref == ZERO32
        || act.expires > h.expires_at
        || act.expires <= p.time_ms
        || act.wake != p.time_ms / DAY_MS
    {
        return Err(unavailable());
    }
    let d = immutable_flex(p, &id, term, revision)?.ok_or_else(unavailable)?;
    if d.key_id != h.key_id || d.grant_id != h.auth_ref {
        return Err(unavailable());
    }
    let r = Request {
        network: p.network,
        champion: id,
        digest: act.digest(&p.network, &limits.asset, &id, version),
        version,
        source: admitted,
        at: Point { height: p.height, transaction: p.transaction, ordinal: p.ordinal },
        committee_source: d.source,
        authority_at: d.at,
        term: d.term,
        revision: d.revision,
        roster_root: d.roster_root,
        wake: act.wake,
        index: act.index,
        leaf: act.leaf,
        runner: act.runner,
        auditor: act.auditor,
        expires: act.expires,
    };
    let (charge, hold) = prices(&r, limits.max_fee);
    let pay = Payment { recipient: act.recipient, amount: act.amount, mandate: act.mandate };
    if payment::body(&r, &pay) != *act {
        return Err(malformed());
    }
    let a = Action { request: r, asset: limits.asset, charge, hold, payments: vec![pay] };
    if flex_preimage(&a)? != compact
        || p61_flex::action_source(cx.params.rules.version, &a, None, limits).map_err(|code| Fail::field(code, 1))?
            != admitted
    {
        return Err(malformed());
    }
    permission(p.parent_state, s, &a, p.time_ms)?;
    Ok((a, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action() -> Action {
        let network = [1; 32];
        let champion = [2; 32];
        let asset = [3; 32];
        let verdict = lifecycle::Act {
            wake: 0,
            index: 1,
            kind: 1,
            recipient: [4; 32],
            amount: 13,
            mandate: 0,
            leaf: [5; 32],
            runner: [6; 32],
            auditor: [7; 32],
            expires: 50,
        };
        let r = Request {
            network,
            champion,
            digest: verdict.digest(&network, &asset, &champion, 1),
            version: 1,
            source: [8; 32],
            at: Point { height: 20, transaction: 2, ordinal: 0 },
            authority_at: Point { height: 10, transaction: 1, ordinal: 0 },
            committee_source: [9; 32],
            term: 0,
            revision: 1,
            roster_root: [10; 32],
            wake: verdict.wake,
            index: verdict.index,
            leaf: verdict.leaf,
            runner: verdict.runner,
            auditor: verdict.auditor,
            expires: verdict.expires,
        };
        let (charge, hold) = prices(&r, 11);
        Action {
            request: r,
            asset,
            charge,
            hold,
            payments: vec![Payment { recipient: verdict.recipient, amount: 13, mandate: 0 }],
        }
    }

    #[test]
    fn ordinary_and_prepaid_openings_are_disjoint() {
        let a = action();
        let raw = flex_preimage(&a).unwrap();
        assert_eq!(terms(&raw, 11).unwrap(), (0, 1));
        assert!(preimage(&a, None).is_err());
        for i in 0..10 {
            let mut bad = a.clone();
            match i {
                0 => bad.charge.budget = [11; 32],
                1 => bad.charge.quote = [12; 32],
                2 => bad.hold.amount = 1,
                3 => bad.hold.op = lifecycle::ACT,
                4 => bad.charge.subject[0] ^= 1,
                5 => bad.charge.amount = 0,
                6 => bad.hold.revision += 1,
                7 => bad.payments[0].mandate = 1,
                8 => bad.payments[0].amount += 1,
                _ => bad.payments.push(bad.payments[0]),
            }
            assert!(flex_preimage(&bad).is_err());
        }
    }

    #[test]
    fn ordinary_header_reserve_cannot_become_a_prepaid_quote() {
        let price = Price { budget: ZERO32, quote: ZERO32, amount: 11 };
        let mut b = vec![2];
        b.extend(0u32.to_be_bytes());
        b.extend(1u32.to_be_bytes());
        price.write(&mut b);
        b.extend([0; 81]);
        assert_eq!(b.len(), 170);
        assert_eq!(terms(&b, 11).unwrap(), (0, 1));
        assert!(Terms::decode(&b).is_err());
        assert!(terms(&b, 10).is_err());
        assert!(terms(&b, 0).is_err());
        for i in 0..b.len() {
            let mut altered = b.clone();
            altered[i] ^= 1;
            assert!(terms(&altered, 11).is_err());
            assert!(terms(&b[..i], 11).is_err());
        }
        b.push(0);
        assert!(terms(&b, 11).is_err());
    }
}
