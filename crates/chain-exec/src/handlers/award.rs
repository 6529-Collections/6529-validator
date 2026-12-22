//! CHAIN-SPEC 1.13's operations: AWARD_DELIVERY_SET, an account's choice
//! of AUTO or CLAIM, and AWARD_CLAIM, a claim of what CLAIM has kept. The
//! account is the principal, or at principal zero the signing wallet's
//! address account (`delivery::account_of`). chain-econ's `delivery`
//! holds the rules.

use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::{word_address, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{AwardClaim, AwardDeliverySet};

use super::Cx;
use crate::error::{ExecError, Fail};
use chain_econ::daily;

use crate::{awards, delivery, money, settle};

/// AWARD_DELIVERY_SET's handler (1.13): the mode is written and the
/// claimable kept. A switch to AUTO with claimable above 0 lists the
/// account, 1,000 RU more, so its next settle pays the claimable by its
/// routes.
pub fn set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &AwardDeliverySet) -> Result<(), Fail> {
    let (account, cur) = (delivery::account_of(cx.header), &cx.params.currency_asset);
    let d = delivery::get(&*s, &account, cur)?;
    let set = chain_econ::delivery::set_mode(d, o.mode)
        .map_err(|_| Fail::Stop(ExecError::Invariant("a delivery mode step 6 refuses")))?;
    delivery::put(s, &account, cur, &set.delivery)?;
    if set.lists {
        cx.meter.add(chain_econ::delivery::work::LIST)?;
        awards::list_account(s, &account)?;
    }
    Ok(())
}

/// Step 9's checks of an AWARD_CLAIM at the claim's items (1.13): the
/// amount at most the claimable (0x1007, body field 1), then the credits
/// the account's default route in force makes for the claimed amount, at
/// most `maxCredits` (0x2907, body field 2), the count stopping once it
/// passes `maxCredits`. The claimable is in the currency `cur`.
pub fn check<V: StateView + ?Sized>(
    view: &V,
    h: &TxHeader,
    o: &AwardClaim,
    cx_day: u32,
    rules: &daily::SettleRules,
    cur: &B32,
) -> Result<(), Fail> {
    let account = delivery::account_of(h);
    let x = o.claimed(delivery::get(view, &account, cur)?.claimable)?;
    let counted = if h.principal == ZERO32 {
        0
    } else {
        settle::claim_count(view, &h.principal, x, cx_day, rules, o.max_credits)?
    };
    o.check_credits(counted)?;
    Ok(())
}

/// AWARD_CLAIM's handler (1.13). The fee's reservation has left the
/// claimable before it (6.3); the handler pays the rest of the claimed
/// amount: `amount` less the reservation, or all that is left for 0. A
/// principal's goes by its default route as one settle unit pays it,
/// within `min(maxCredits, maxPayoutCredits)` credits, the routes read
/// without moving a due `next`. An address account's is credited to its
/// address. A rest of 0 makes no credit and is charged none.
pub fn claim(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &AwardClaim) -> Result<(), Fail> {
    let h = cx.header;
    let (account, cur) = (delivery::account_of(h), &cx.params.currency_asset);
    let d = delivery::get(&*s, &account, cur)?;
    let reserve = cx.fee.and_then(|f| f.terms()).filter(|t| t.due()).map_or(0, |t| t.reserve());
    let rest = if o.amount == 0 {
        d.claimable
    } else {
        chain_econ::delivery::claim_rest(o.amount, reserve)
            .map_err(|_| Fail::Stop(ExecError::Invariant("a claim's reservation past its amount")))?
    };
    if rest > d.claimable {
        return Err(Fail::Stop(ExecError::Invariant("a claim past its claimable")));
    }
    delivery::take(s, &account, cur, rest)?;
    if rest == 0 {
        return Ok(());
    }
    if h.principal == ZERO32 {
        cx.meter.add(cx.params.rules.prices().credit())?;
        let a =
            word_address(&h.key_id).ok_or(Fail::Stop(ExecError::Invariant("an address account with no address")))?;
        money::credit_unbound(s, &a, cur, rest, cx.block.height)?;
        return Ok(());
    }
    // A claim's payout reads section 7's values and prices, never the
    // vesting rule: under vestRule 2 too (D181), no day A.
    let rules = cx.params.settle_tables().ok_or(Fail::Stop(ExecError::Invariant("section 7's rule values")))?;
    let at = settle::At { block: *cx.block, params: cx.params, rules: &rules };
    let cap = o.max_credits.min(rules.max_payout_credits);
    let mut credits = daily::Credits { account: cap, day: u32::MAX };
    let day = u32::try_from(cx.block.time_ms / crate::params::DAY_MS)
        .map_err(|_| Fail::Stop(ExecError::Invariant("a day past 2^32")))?;
    let work = settle::pay_claim(s, &at, &h.principal, rest, day, &mut credits)?;
    cx.meter.add(work)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::{self, PayoutRoute, Principal};
    use chain_state::{keys, State};
    use chain_tx::codes;
    use chain_tx::hash::{address_word, B32};
    use chain_tx::ops::{PayoutRecipient, RECIPIENT_ADDRESS, RECIPIENT_PRINCIPAL};

    const P: B32 = [0x51; 32];
    const Q: B32 = [0x52; 32];

    #[test]
    fn a_claim_past_its_max_credits_is_refused_before_a_route_it_never_reads() {
        // draft A 1.13: step 9's count stops once it passes maxCredits.
        // P's route: Q, whose route of two addresses makes 2 credits, then
        // an ACCOUNT recipient with no principal. With maxCredits 1 the
        // count stops after Q and the claim is refused (0x2907); with 2 it
        // reaches the broken record, which stops the block.
        let mut s = State::new();
        for p in [P, Q] {
            let pr = Principal { kind: 1, status: Principal::ACTIVE, ..Principal::default() };
            typed::put(&mut s, &keys::principal(&p), &pr).unwrap();
        }
        let to = |kind, id, bps| PayoutRecipient { kind, id, bps };
        let route = |s: &mut State, p: &B32, current| {
            let r = PayoutRoute { current, next: vec![], next_from_day: 0 };
            typed::put(s, &keys::payout_route(p, &ZERO32), &r).unwrap();
        };
        route(&mut s, &P, vec![to(RECIPIENT_PRINCIPAL, Q, 5_000), to(RECIPIENT_PRINCIPAL, [0x60; 32], 5_000)]);
        route(
            &mut s,
            &Q,
            vec![
                to(RECIPIENT_ADDRESS, address_word(&[0xa1; 20]), 5_000),
                to(RECIPIENT_ADDRESS, address_word(&[0xa2; 20]), 5_000),
            ],
        );
        let x = 100 * 10u128.pow(18);
        delivery::put(
            &mut s,
            &P,
            &chain_tx::ids::asset_fake6529(),
            &chain_econ::delivery::Delivery { mode: chain_econ::delivery::CLAIM, claimable: x },
        )
        .unwrap();
        let h = TxHeader { principal: P, ..TxHeader::default() };
        let rules = crate::Params::with_later_ops().settle_rules().unwrap();
        let claim = |max_credits| {
            check(&s, &h, &AwardClaim { amount: x, max_credits }, 20_770, &rules, &chain_tx::ids::asset_fake6529())
        };
        match claim(1) {
            Err(Fail::Rule(r)) => assert_eq!(r.code, codes::CLAIM_CREDITS_EXCEEDED),
            other => panic!("{other:?}"),
        }
        assert_eq!(claim(2), Err(Fail::Stop(ExecError::Invariant("a route naming no principal"))));
    }
}
