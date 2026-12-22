//! Held money, holder kind 5 (`chain_tx::held_money`): an amount held at an
//! object's id until the object pays it out.
//!
//! ```text
//! the held amount = Balance[(5, objectId, assetId)]
//! ```
//!
//! - `hold`: `Balance[ADDRESS a]` to the object's record. The caller has
//!   checked that the address holds the amount, after the fee reservation
//!   (its own code and field, as BALANCE_TRANSFER's 0x1007).
//! - `pay_out`: the record to `Balance[ADDRESS b]` at once, signed or not:
//!   a held payout never pends, so a release or refund can't fail on its
//!   recipient's state. b's first credit assigns its ADDRESS number (1.6).
//! - `pay_fee`: the record into FEE_POOL and `FeeShares.unassigned`, as a
//!   base fee with no tip (6.4).
//! - `held`: the amount, 0 with no record. A record at 0 is deleted (4.1).
//!
//! Every move keeps the sum of balances, FEE_POOL's included. Each takes
//! the asset it moves; the callers move the currency in force (1.6), and
//! the fee pool holds only that. An amount of 0 writes nothing.
//!
//! The switch to $6529 (3.6): an object that ends while the deletion runs
//! takes its held balance of the retired asset with it, burned
//! (`drop_retired`), as a pending credit's close does (1.10).

use chain_state::keys::{self, HolderKind};
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::{address_word, B32};
use chain_tx::rules::Rules;

use crate::error::ExecError;
use crate::money;

/// The holder kind: 5, reserved until a rule version opens it.
pub const KIND: HolderKind = HolderKind::Escrow;

/// `Balance[(5, object_id, asset)]`, 0 when it has no record.
pub fn held<V: StateView + ?Sized>(view: &V, object_id: &B32, asset: &B32) -> Result<u128, ExecError> {
    money::balance(view, KIND, object_id, asset)
}

/// Moves `amount` of `asset` from `Balance[ADDRESS from]` to the record of
/// `object_id`. A rule set that doesn't open holder kind 5, or an amount
/// past the address's balance (the caller checks it first), stops the
/// block.
pub fn hold(
    s: &mut dyn StateWrite,
    rules: &Rules,
    from: &[u8; 20],
    object_id: &B32,
    asset: &B32,
    amount: u128,
) -> Result<(), ExecError> {
    if !rules.held_money {
        return Err(ExecError::Invariant("held money under a rule set that doesn't open holder kind 5"));
    }
    if amount == 0 {
        return Ok(());
    }
    money::debit(s, HolderKind::Address, &address_word(from), asset, amount)?;
    money::credit(s, KIND, object_id, asset, amount)
}

/// Pays `amount` of `asset` from the record of `object_id` to
/// `Balance[ADDRESS to]` at once, never pending, in the block at `height`:
/// the address's first credit assigns its ADDRESS number. An amount past
/// the record stops the block.
pub fn pay_out(
    s: &mut dyn StateWrite,
    object_id: &B32,
    asset: &B32,
    to: &[u8; 20],
    amount: u128,
    height: u64,
) -> Result<(), ExecError> {
    if amount == 0 {
        return Ok(());
    }
    money::debit(s, KIND, object_id, asset, amount)?;
    money::credit_unbound(s, to, asset, amount, height)
}

/// Pays `amount` of the currency `cur` from the record of `object_id` into
/// FEE_POOL and `FeeShares.unassigned`, a base fee with no tip (6.4): the
/// block's FeeShare pays it to the keys that vote for its slot. An amount
/// past the record stops the block.
pub fn pay_fee(s: &mut dyn StateWrite, object_id: &B32, cur: &B32, amount: u128) -> Result<(), ExecError> {
    if amount == 0 {
        return Ok(());
    }
    money::debit(s, KIND, object_id, cur, amount)?;
    crate::fees::pool_add(s, cur, amount)
}

/// An object that ends holding money in an asset other than the currency
/// in force, `cur`, holds the asset the switch retired (3.6): its held
/// balance of `asset` is deleted, added to that asset's `burned` and paid
/// to no one, at whatever time after the switch the object ends, not only
/// while the switch's deletion runs. Returns the amount; 0 when `asset` is
/// the currency or nothing is held. The asset's Asset record must exist.
pub fn drop_retired(s: &mut dyn StateWrite, object_id: &B32, asset: &B32, cur: &B32) -> Result<u128, ExecError> {
    if asset == cur {
        return Ok(0);
    }
    let x = held(&*s, object_id, asset)?;
    if x > 0 {
        money::debit(s, KIND, object_id, asset, x)?;
        crate::switch::burn(s, asset, x)?;
    }
    Ok(x)
}

/// The key of the record of `object_id` in `asset`.
pub fn key(object_id: &B32, asset: &B32) -> Vec<u8> {
    keys::balance(KIND, object_id, asset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fees::fee_pool;
    use crate::numbers;
    use crate::typed::{self, FeeShares};
    use chain_state::records;
    use chain_state::state::StateScan;
    use chain_state::{Overlay, State};
    use chain_tx::hash::ZERO32;
    use chain_tx::ids;
    use chain_tx::versions::Definition;

    const ONE: u128 = 1_000_000_000_000_000_000;
    const FUNDER: [u8; 20] = [0xf1; 20];
    const PAYEE: [u8; 20] = [0xe2; 20];
    const ESCROW: B32 = [0x0b; 32];
    const ALLOWANCE: B32 = [0x0a; 32];

    fn cur() -> B32 {
        ids::asset_fake6529()
    }

    /// Rule set L with holder kind 5 opened by `open`, pending credits on.
    fn opened() -> Rules {
        let mut r = Rules::with_later_ops([0; 32]);
        let mut d = Definition::of(&r);
        chain_tx::held_money::open(&mut d);
        r.define(&d);
        assert!(r.held_money && r.pending_credits);
        r
    }

    /// The funder's address holding 10 $fake6529.
    fn state() -> State {
        let mut s = State::new();
        money::credit(&mut s, HolderKind::Address, &address_word(&FUNDER), &cur(), 10 * ONE).unwrap();
        s
    }

    /// The sum of every Balance record in the state, of every kind.
    fn total<V: StateScan>(v: &V) -> u128 {
        v.range(&keys::family::BALANCE.to_be_bytes(), None, usize::MAX)
            .unwrap()
            .iter()
            .map(|(k, _)| typed::get::<typed::Balance, _>(v, k).unwrap().amount)
            .sum()
    }

    fn address(v: &dyn StateView, a: &[u8; 20]) -> u128 {
        money::balance(v, HolderKind::Address, &address_word(a), &cur()).unwrap()
    }

    #[test]
    fn hold_moves_from_the_address_to_the_record() {
        let s = state();
        let mut o = Overlay::new(&s);
        let r = opened();
        hold(&mut o, &r, &FUNDER, &ESCROW, &cur(), 3 * ONE).unwrap();
        hold(&mut o, &r, &FUNDER, &ESCROW, &cur(), ONE).unwrap();
        hold(&mut o, &r, &FUNDER, &ALLOWANCE, &cur(), 2 * ONE).unwrap();
        assert_eq!(held(&o, &ESCROW, &cur()), Ok(4 * ONE));
        assert_eq!(held(&o, &ALLOWANCE, &cur()), Ok(2 * ONE), "each object its own record");
        assert_eq!(address(&o, &FUNDER), 4 * ONE);
        assert_eq!(total(&o), 10 * ONE, "the sum of balances is kept");
        assert!(records::exists(&o, &key(&ESCROW, &cur())).unwrap());
        assert_eq!(key(&ESCROW, &cur())[2], 5, "holder kind 5");
    }

    #[test]
    fn hold_stops_the_block_unopened_or_past_the_balance() {
        let s = state();
        let mut o = Overlay::new(&s);
        let closed = Rules::with_later_ops([0; 32]);
        assert!(matches!(hold(&mut o, &closed, &FUNDER, &ESCROW, &cur(), ONE), Err(ExecError::Invariant(_))));
        assert!(matches!(hold(&mut o, &opened(), &FUNDER, &ESCROW, &cur(), 11 * ONE), Err(ExecError::Invariant(_))));
        // Neither wrote.
        assert_eq!(held(&o, &ESCROW, &cur()), Ok(0));
        assert_eq!(address(&o, &FUNDER), 10 * ONE);
        assert!(!records::exists(&o, &key(&ESCROW, &cur())).unwrap());
    }

    #[test]
    fn pay_out_never_pends_and_deletes_the_record_at_zero() {
        let s = state();
        let mut o = Overlay::new(&s);
        let r = opened();
        hold(&mut o, &r, &FUNDER, &ESCROW, &cur(), 5 * ONE).unwrap();
        // PAYEE never signed and pending credits are on: a held payout
        // still lands at once, with no Pending, and numbers the address.
        assert!(!money::proven(&o, &PAYEE).unwrap());
        pay_out(&mut o, &ESCROW, &cur(), &PAYEE, 2 * ONE, 9).unwrap();
        assert_eq!(address(&o, &PAYEE), 2 * ONE);
        assert_eq!(held(&o, &ESCROW, &cur()), Ok(3 * ONE));
        assert_eq!(numbers::number_of(&o, numbers::kind::ADDRESS, &ZERO32, &address_word(&PAYEE)), Ok(Some(1)));
        let rk = keys::pending_count(typed::PendingCount::RECIPIENT, &address_word(&PAYEE));
        assert!(!records::exists(&o, &rk).unwrap(), "nothing pends");
        // The rest back to the funder: the record goes at 0.
        pay_out(&mut o, &ESCROW, &cur(), &FUNDER, 3 * ONE, 9).unwrap();
        assert_eq!(held(&o, &ESCROW, &cur()), Ok(0));
        assert!(!records::exists(&o, &key(&ESCROW, &cur())).unwrap(), "deleted at 0");
        assert_eq!(address(&o, &FUNDER), 8 * ONE);
        assert_eq!(total(&o), 10 * ONE);
        // Past the record stops the block.
        assert!(matches!(pay_out(&mut o, &ESCROW, &cur(), &PAYEE, 1, 9), Err(ExecError::Invariant(_))));
    }

    #[test]
    fn pay_fee_joins_the_pool_unassigned_with_no_tip() {
        let s = state();
        let mut o = Overlay::new(&s);
        let r = opened();
        hold(&mut o, &r, &FUNDER, &ALLOWANCE, &cur(), 2 * ONE).unwrap();
        let before = typed::get::<FeeShares, _>(&o, &keys::fee_shares()).unwrap();
        pay_fee(&mut o, &ALLOWANCE, &cur(), ONE / 4).unwrap();
        assert_eq!(money::balance(&o, HolderKind::System, &fee_pool(), &cur()), Ok(ONE / 4));
        let after = typed::get::<FeeShares, _>(&o, &keys::fee_shares()).unwrap();
        assert_eq!(after, FeeShares { unassigned: before.unassigned + ONE / 4, ..before });
        assert_eq!(held(&o, &ALLOWANCE, &cur()), Ok(2 * ONE - ONE / 4));
        // No FEE_ACCRUAL anywhere: the only balances are the funder's,
        // the record and the pool.
        let kinds: Vec<u8> = o
            .range(&keys::family::BALANCE.to_be_bytes(), None, usize::MAX)
            .unwrap()
            .iter()
            .map(|(k, _)| k[2])
            .collect();
        assert_eq!(kinds, vec![2, 5, 11]);
        pay_fee(&mut o, &ALLOWANCE, &cur(), 2 * ONE - ONE / 4).unwrap();
        assert!(!records::exists(&o, &key(&ALLOWANCE, &cur())).unwrap(), "deleted at 0");
        assert_eq!(total(&o), 10 * ONE, "the pool is a Balance too: nothing made or lost");
        assert!(matches!(pay_fee(&mut o, &ALLOWANCE, &cur(), 1), Err(ExecError::Invariant(_))));
    }

    #[test]
    fn zero_writes_nothing() {
        let s = state();
        let mut o = Overlay::new(&s);
        let r = opened();
        hold(&mut o, &r, &FUNDER, &ESCROW, &cur(), 0).unwrap();
        pay_out(&mut o, &ESCROW, &cur(), &PAYEE, 0, 9).unwrap();
        pay_fee(&mut o, &ESCROW, &cur(), 0).unwrap();
        assert_eq!(o.diff().len(), 0, "no record and no ADDRESS number");
        assert_eq!(drop_retired(&mut o, &ESCROW, &cur(), &cur()), Ok(0), "the currency is never burned");
    }

    #[test]
    fn a_retired_held_balance_burns_whenever_its_object_ends() {
        // After the switch the currency is $6529 and the record holds the
        // retired $fake6529: whenever the object ends, the balance goes to
        // $fake6529's `burned`, with no switch deletion running.
        let mut s = state();
        let asset = typed::Asset { kind: 1, decimals: 18, issued: 10 * ONE, ..typed::Asset::default() };
        typed::put(&mut s, &keys::asset(&cur()), &asset).unwrap();
        hold(&mut s, &opened(), &FUNDER, &ESCROW, &cur(), 4 * ONE).unwrap();
        let before = total(&s);
        let mut o = Overlay::new(&s);
        assert_eq!(drop_retired(&mut o, &ESCROW, &cur(), &ids::asset_6529()), Ok(4 * ONE));
        assert_eq!(held(&o, &ESCROW, &cur()), Ok(0));
        assert!(!records::exists(&o, &key(&ESCROW, &cur())).unwrap(), "deleted at 0");
        assert_eq!(typed::get::<typed::Asset, _>(&o, &keys::asset(&cur())).unwrap().burned, 4 * ONE);
        assert_eq!(total(&o), before - 4 * ONE, "out of every balance, into burned");
        assert_eq!(address(&o, &FUNDER), 6 * ONE, "paid to no one");
        // Nothing held: nothing burned.
        assert_eq!(drop_retired(&mut o, &ALLOWANCE, &cur(), &ids::asset_6529()), Ok(0));
        // The currency is never burned.
        assert_eq!(drop_retired(&mut Overlay::new(&s), &ESCROW, &cur(), &cur()), Ok(0));
    }

    #[test]
    fn a_first_held_record_is_151_state_bytes() {
        let s = state();
        let mut o = Overlay::new(&s);
        hold(&mut o, &opened(), &FUNDER, &ESCROW, &cur(), ONE).unwrap();
        let k = key(&ESCROW, &cur());
        let v = o.get(&k).unwrap();
        assert_eq!(crate::work::record_size(&k, v.as_deref()), chain_tx::held_money::FIRST_HELD_RECORD_STATE_BYTES);
        // The same at the largest amount: a Balance value has one width.
        let mut big = State::new();
        money::credit(&mut big, KIND, &ESCROW, &cur(), u128::MAX).unwrap();
        assert_eq!(
            crate::work::record_size(&k, big.get(&k).unwrap().as_deref()),
            chain_tx::held_money::FIRST_HELD_RECORD_STATE_BYTES
        );
    }
}
