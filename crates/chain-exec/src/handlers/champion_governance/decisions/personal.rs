//! A single direct personal payment under an explicit prior NONE charter.
//! The fee driver owns the outer transaction and the discardable action
//! overlay. None of these checks can supply the missing committee approval.
use super::{
    authority::VerifiedApproval, budget, codes, flex_position, flex_rows, invariant, lifecycle, require, Action,
    CheckedFee, Cx, Env, Fail, Payment, APPLY, B32, ZERO32,
};
use crate::{handlers::champion_lifecycle::amendments, Signer};
use chain_state::state::{StateView, StateWrite};

pub(crate) use super::flex::economic;

fn payment(id: &B32, payments: &[Payment]) -> Result<Payment, Fail> {
    let [p] = payments else {
        return Err(Fail::field(codes::FIELD_RULE, 0));
    };
    require(
        *id != ZERO32 && p.recipient != ZERO32 && p.recipient != *id && p.amount != 0 && p.mandate == 0,
        codes::NOT_RELEASED,
    )?;
    Ok(*p)
}

fn verdict(principal: &B32, id: &B32, act: &lifecycle::Act) -> Result<(), Fail> {
    require(id == principal && act.kind == 1, codes::NOT_RELEASED)?;
    let p = Payment { recipient: act.recipient, amount: act.amount, mandate: act.mandate };
    payment(id, &[p])?;
    require(p.recipient != act.runner && p.recipient != act.auditor, 0x3122)
}

pub(crate) fn session(cx: &Cx<'_>) -> Result<(), Fail> {
    let h = cx.header;
    let Signer::SessionKey { key_id, grant_id, grant } = cx.signer else {
        return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0));
    };
    require(
        h.key_type == 2
            && *key_id == h.key_id
            && h.key_id != ZERO32
            && *grant_id == h.auth_ref
            && h.auth_ref != ZERO32
            && grant.grantor == h.principal
            && grant.grantee_kind == chain_tx::ops::GRANTEE_KEY
            && grant.grantee == *key_id
            && grant.ops == [lifecycle::ACT]
            && grant.live_at(cx.block.time_ms),
        codes::OP_NOT_GRANTED,
    )
}

/// Refuse other action kinds before resolving any other payment policy.
pub(crate) fn gate(cx: &Cx<'_>) -> Result<(), Fail> {
    let (position, source) = flex_position(cx)?;
    require(position.op == lifecycle::ACT, codes::UNKNOWN_OP)?;
    session(cx)?;
    let (id, _, proofs) = flex_rows(position, &source)?;
    let [proof] = proofs.as_slice() else {
        return Err(Fail::field(codes::FIELD_RULE, 0));
    };
    verdict(&cx.header.principal, &id, &proof.act)
}

// The fee cap is the maximum for a single ordinary Network charge.
// A prepaid service or a hold is outside this operation.
fn fee_limit(charge: &budget::Charge, hold: &budget::Charge, ceiling: u128) -> Result<(), Fail> {
    let empty = budget::Charge { op: APPLY, amount: 0, ..*charge };
    require(
        ceiling > 0
            && charge.op == lifecycle::ACT
            && charge.amount == ceiling
            && charge.budget == ZERO32
            && charge.quote == ZERO32
            && *hold == empty,
        codes::FIELD_RULE,
    )
}

fn payment_limit(a: &Action, ceiling: u128) -> Result<Payment, Fail> {
    let r = &a.request;
    let p = payment(&r.champion, &a.payments)?;
    require(p.recipient != r.runner && p.recipient != r.auditor, 0x3122)?;
    fee_limit(&a.charge, &a.hold, ceiling)?;
    require(
        a.charge.term == r.term
            && a.charge.revision == r.revision
            && a.charge.champion == r.champion
            && a.charge.subject == r.digest,
        codes::FIELD_RULE,
    )?;
    Ok(p)
}

/// Called after preflight has reconstructed the action and before the
/// authority module can return an approved decision. A missing ballot
/// cannot stand in for an explicit, eligible, prior NONE instruction.
pub(crate) fn check_action(s: &dyn StateView, cx: &Cx<'_>, a: &Action) -> Result<(), Fail> {
    let (position, source) = flex_position(cx)?;
    let h = cx.header;
    let r = &a.request;
    require(
        position.op == lifecycle::ACT
            && r.champion == h.principal
            && r.network == position.network
            && r.source == source
            && r.at.height == position.height
            && r.at.transaction == position.transaction
            && r.at.ordinal == 0
            && a.asset == cx.params.rules.currency_asset
            && r.expires <= h.expires_at
            && position.time_ms < r.expires,
        codes::FIELD_RULE,
    )?;
    let p = payment_limit(a, h.max_fee)?;
    amendments::direct_none(
        (position.parent_state, s),
        &r.champion,
        &r.network,
        r.version,
        &a.asset,
        &p.recipient,
        p.amount,
    )
}

// VerifiedApproval has a private constructor. Recheck its operation and
// payment at each handoff to keep all other uses of CheckedFee separate.
fn direct(d: &VerifiedApproval) -> Result<(), Fail> {
    let c = d.claims();
    let Some(a) = d.action() else {
        return Err(Fail::field(codes::NOT_RELEASED, 0));
    };
    let p = payment_limit(a, c.max_fee)?;
    let r = &a.request;
    require(
        c.op == lifecycle::ACT
            && c.champion == r.champion
            && c.payment == Some(p)
            && c.asset == a.asset
            && c.network == r.network
            && c.at == r.at
            && c.at.ordinal == 0
            && c.term == r.term
            && c.revision == r.revision
            && c.source == r.source
            && c.tip_per_ru == 0,
        codes::NOT_RELEASED,
    )
}

fn bound(d: &VerifiedApproval, cx: &Cx<'_>) -> Result<(), Fail> {
    direct(d)?;
    session(cx)?;
    let key = d.committee();
    require(
        d.matches(cx)
            && cx.header.principal == d.claims().champion
            && cx.header.key_id == key.key_id
            && cx.header.auth_ref == key.grant_id,
        codes::NOT_RELEASED,
    )
}

/// Run before reserving funds. Only the authenticated direct action can
/// reach the current role, balance, permission and spending-limit checks.
pub(crate) fn verify_network_fee(
    s: &dyn StateView,
    d: VerifiedApproval,
    cx: &Cx<'_>,
    reserve: u128,
) -> Result<CheckedFee, Fail> {
    bound(&d, cx)?;
    super::verify_network_fee(s, d, cx, reserve)
}

/// The driver discards the action overlay on a late refusal. A mismatched
/// authorization after reservation must abort the enclosing transaction.
pub(crate) fn execute_approved(s: &mut dyn StateWrite, cx: &Cx<'_>, checked: &CheckedFee) -> Result<(), Fail> {
    bound(checked.approval(), cx).map_err(|_| invariant())?;
    super::execute_approved(s, cx, checked)
}

/// Called once on the selected state after unused funds have returned to
/// the same payer. The existing accounting path owns all counter writes.
pub(crate) fn record_network_fee(
    s: &mut dyn StateWrite,
    checked: &CheckedFee,
    env: &Env<'_>,
    actual: u128,
    applied: bool,
) -> Result<(), Fail> {
    direct(checked.approval()).map_err(|_| invariant())?;
    super::record_network_fee(s, checked, env, actual, applied)
}

const DAY_BYTES: u64 = 126 + 159;

/// Only the day counters and fixed network-fee entry are added here.
/// The payer refund, pool, recipient and action effects are metered apart.
/// A first charge pairs both day counters even when no principal moves.
pub(crate) fn ledger_bytes(checked: &CheckedFee) -> u64 {
    218 + if checked.opens_day() { DAY_BYTES } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::super::fees::aggregate::Before;
    use super::*;
    use crate::{
        meter::{Meter, Metered},
        typed::{self, Champion},
    };
    use chain_state::{keys, Overlay, State};
    use chain_tx::champions::DAY_MS;

    const OWNER: B32 = [1; 32];
    const ASSET: B32 = [2; 32];

    // Scalar inputs exercise policy boundaries only. These are never
    // treated as accepted transactions or authorized decisions.
    fn row() -> lifecycle::Act {
        lifecycle::Act {
            wake: 0,
            index: 1,
            kind: 1,
            recipient: [3; 32],
            amount: 7,
            mandate: 0,
            leaf: [4; 32],
            runner: [5; 32],
            auditor: [6; 32],
            expires: 20,
        }
    }

    #[test]
    fn only_the_principal_and_one_unmandated_payment_are_eligible() {
        let act = row();
        assert!(verdict(&OWNER, &OWNER, &act).is_ok());
        assert!(verdict(&ZERO32, &ZERO32, &act).is_err());
        assert!(verdict(&[8; 32], &OWNER, &act).is_err());
        for i in 0..8 {
            let mut bad = row();
            match i {
                0 => bad.kind = 0,
                1 => bad.kind = 4,
                2 => bad.amount = 0,
                3 => bad.mandate = 1,
                4 => bad.recipient = ZERO32,
                5 => bad.recipient = OWNER,
                6 => bad.recipient = bad.runner,
                _ => bad.recipient = bad.auditor,
            }
            assert!(verdict(&OWNER, &OWNER, &bad).is_err(), "case {i}");
        }
        let p = Payment { recipient: act.recipient, amount: 7, mandate: 0 };
        assert!(payment(&OWNER, &[]).is_err());
        assert!(payment(&OWNER, &[p, p]).is_err());
        assert_eq!(payment(&OWNER, &[p]).unwrap(), p);
    }

    #[test]
    fn a_paid_service_or_changed_cap_cannot_be_a_personal_network_fee() {
        let charge = budget::Charge {
            champion: OWNER,
            budget: ZERO32,
            quote: ZERO32,
            op: lifecycle::ACT,
            term: 0,
            revision: 1,
            subject: [8; 32],
            amount: 11,
        };
        let hold = budget::Charge { op: APPLY, amount: 0, ..charge };
        assert!(fee_limit(&charge, &hold, 11).is_ok());
        for fee in [0, 10, 12, u128::MAX] {
            assert!(fee_limit(&charge, &hold, fee).is_err());
        }
        for i in 0..10 {
            let (mut a, mut b) = (charge, hold);
            match i {
                0 => a.budget = [15; 32],
                1 => a.quote = [16; 32],
                2 => a.subject[0] ^= 1,
                3 => a.revision += 1,
                4 => b.amount = 1,
                5 => b.op = lifecycle::ACT,
                6 => a.op = APPLY,
                7 => b.champion[0] ^= 1,
                8 => b.term += 1,
                _ => a.amount = 0,
            }
            assert!(fee_limit(&a, &b, a.amount).is_err(), "case {i}");
        }
    }

    fn empty() -> State {
        let mut s = State::new();
        let champion =
            Champion { founder: [17; 32], charter_hash: [18; 32], daily_out_cap: 1000, ..Default::default() };
        typed::put(&mut s, &keys::champion(&OWNER), &champion).unwrap();
        s
    }

    #[test]
    fn a_metered_first_fee_adds_both_current_day_counters_exactly_once() {
        let mut s = empty();
        let now = 20_800 * DAY_MS;
        for (time, prior, added) in
            [(now, 0, DAY_BYTES), (now + 1, 7, 0), (now + DAY_MS - 1, 14, 0), (now + DAY_MS, 0, DAY_BYTES)]
        {
            let day = Before::load(&s, &OWNER, time, &ASSET).unwrap();
            assert_eq!(day.totals(), (0, prior));
            let mut overlay = Overlay::new(&s);
            let meter = Meter::new(u64::MAX, 0, 50);
            let mut counted = Metered::new(&mut overlay, &s, &meter);
            day.commit(&mut counted, &OWNER, time, &ASSET, 0, 7).unwrap();
            assert_eq!(meter.handler_bytes(), added);
            let changes = overlay.into_diff();
            s.apply(&changes).unwrap();
            let updated = Before::load(&s, &OWNER, time, &ASSET).unwrap();
            assert_eq!(updated.totals(), (0, prior + 7));
        }
        assert_eq!(DAY_BYTES, 285);
    }

    #[test]
    fn zero_or_incomplete_current_day_totals_cannot_look_like_a_new_day() {
        use super::super::{write, ACTS};
        use chain_state::keys::KeyBuilder;
        let now = 20_800 * DAY_MS;
        let day = now / DAY_MS;
        let principal = KeyBuilder::new(0xe156).b32(&OWNER).u64(day).build();
        let fee = KeyBuilder::new(ACTS).u8(2).b32(&OWNER).u64(day).b32(&ASSET).build();
        for fields in 1..=3 {
            let mut s = empty();
            if fields & 1 != 0 {
                write(&mut s, &principal, &0u128.to_be_bytes()).unwrap();
            }
            if fields & 2 != 0 {
                write(&mut s, &fee, &0u128.to_be_bytes()).unwrap();
            }
            let before = s.roots();
            assert!(Before::load(&s, &OWNER, now, &ASSET).is_err());
            assert_eq!(s.roots(), before);
        }
    }
}
