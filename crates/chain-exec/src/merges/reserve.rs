//! A merge's reserve (P61, "Identity merges", "The reserve"): held money at
//! holder kind 5 under the merge's own id, `mergeId`, in the currency in
//! force (`held_money`, the money section's three moves: a hold from an
//! address, a payment out to an address and a payment into FEE_POOL). This
//! module is the merges' one door to it.
//!
//! Each move reads the reserve at `reserveAsset`, the currency in force at
//! the merge's start, and is made only while that record exists (point
//! 5). A merge begun in $fake6529 and under way at the switch to
//! $6529 holds its reserve in `reserveAsset`, the retired asset: the first
//! unit run at or after the switch burns it (`merges::unit_of`,
//! `held_money::drop_retired`), and no move is made again, whoever runs
//! the unit.

use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;
use chain_tx::rules::Rules;

use crate::error::ExecError;
use crate::held_money;

/// What the reserve holds in the currency `cur`, or `None` while it has no
/// record: never put down, ended, or deleted by the switch.
pub fn held<V: StateView + ?Sized>(view: &V, merge_id: &B32, cur: &B32) -> Result<Option<u128>, ExecError> {
    if !records::exists(view, &held_money::key(merge_id, cur))? {
        return Ok(None);
    }
    Ok(Some(held_money::held(view, merge_id, cur)?))
}

/// The hold: `amount` from `Balance[ADDRESS payer]` to the reserve, under a
/// rule set that opens holder kind 5 (`merges::open` opens it). The caller
/// has checked the address holds it (handler check 7, 0x1007); it is never
/// taken from an identity.
pub fn hold(
    s: &mut dyn StateWrite,
    rules: &Rules,
    payer: &[u8; 20],
    merge_id: &B32,
    cur: &B32,
    amount: u128,
) -> Result<(), ExecError> {
    held_money::hold(s, rules, payer, merge_id, cur, amount)
}

/// A payment out to an address: `amount` from the reserve to
/// `Balance[ADDRESS to]`, whose record it writes again if `to` spent it to
/// 0 since (151 bytes the transaction pays for), its ADDRESS number kept
/// (1.6). Nothing moves while the reserve has no record. Returns what
/// moved.
pub fn pay_out(
    s: &mut dyn StateWrite,
    merge_id: &B32,
    to: &[u8; 20],
    cur: &B32,
    amount: u128,
    height: u64,
) -> Result<u128, ExecError> {
    if amount == 0 || held(&*s, merge_id, cur)?.is_none() {
        return Ok(0);
    }
    held_money::pay_out(s, merge_id, cur, to, amount, height)?;
    Ok(amount)
}

/// A payment into FEE_POOL: `amount` from the reserve joins FEE_POOL and
/// `FeeShares.unassigned`, as a transaction's base fee does (6.4); none of
/// it is a tip. Nothing moves while the reserve has no record. Returns
/// what moved.
pub fn pay_fee(s: &mut dyn StateWrite, merge_id: &B32, cur: &B32, amount: u128) -> Result<u128, ExecError> {
    if amount == 0 || held(&*s, merge_id, cur)?.is_none() {
        return Ok(0);
    }
    held_money::pay_fee(s, merge_id, cur, amount)?;
    Ok(amount)
}

/// The reserve's end (point 4, after its fees): the rest to
/// `Balance[ADDRESS to]`, and the record deleted. Returns what moved.
pub fn end(s: &mut dyn StateWrite, merge_id: &B32, to: &[u8; 20], cur: &B32, height: u64) -> Result<u128, ExecError> {
    let Some(rest) = held(&*s, merge_id, cur)? else { return Ok(0) };
    pay_out(s, merge_id, to, cur, rest, height)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fees;
    use crate::money;
    use crate::typed::{self, Balance, FeeShares};
    use chain_state::keys::{self, HolderKind};
    use chain_state::State;
    use chain_tx::hash::address_word;
    use chain_tx::versions::Definition;

    const ID: B32 = [0x5f; 32];
    const R: [u8; 20] = [0xea; 20];

    fn cur() -> B32 {
        chain_tx::ids::asset_fake6529()
    }

    /// Rule version 7's rule set with the merges, and so holder kind 5,
    /// opened over it.
    fn rules() -> Rules {
        let mut r = Rules::row7_preview([0; 32]);
        let mut d = Definition::of(&r);
        chain_tx::merges::open(&mut d);
        r.define(&d);
        assert!(r.held_money);
        r
    }

    fn addr(s: &State, a: &[u8; 20]) -> u128 {
        money::balance(s, HolderKind::Address, &address_word(a), &cur()).unwrap()
    }

    #[test]
    fn hold_pay_and_end_conserve_and_need_the_record() {
        let mut s = State::new();
        typed::put(&mut s, &keys::balance(HolderKind::Address, &address_word(&R), &cur()), &Balance { amount: 1_000 })
            .unwrap();
        assert_eq!(held(&s, &ID, &cur()), Ok(None));
        hold(&mut s, &rules(), &R, &ID, &cur(), 600).unwrap();
        assert_eq!((addr(&s, &R), held(&s, &ID, &cur())), (400, Ok(Some(600))));
        // A payment out to the payer and one to FEE_POOL.
        assert_eq!(pay_out(&mut s, &ID, &R, &cur(), 100, 9), Ok(100));
        assert_eq!(pay_fee(&mut s, &ID, &cur(), 50), Ok(50));
        let pool = money::balance(&s, HolderKind::System, &fees::fee_pool(), &cur()).unwrap();
        let unassigned = typed::get::<FeeShares, _>(&s, &keys::fee_shares()).unwrap().unassigned;
        assert_eq!((addr(&s, &R), held(&s, &ID, &cur()), pool, unassigned), (500, Ok(Some(450)), 50, 50));
        // The end: the rest to the payer, the record gone.
        assert_eq!(end(&mut s, &ID, &R, &cur(), 9), Ok(450));
        assert_eq!((addr(&s, &R), held(&s, &ID, &cur())), (950, Ok(None)));
        assert_eq!(addr(&s, &R) + pool, 1_000, "nothing created or burned");
        // With no record (the switch deleted it, or it ended) nothing moves.
        assert_eq!(pay_out(&mut s, &ID, &R, &cur(), 10, 9), Ok(0));
        assert_eq!(pay_fee(&mut s, &ID, &cur(), 10), Ok(0));
        assert_eq!(end(&mut s, &ID, &R, &cur(), 9), Ok(0));
        assert_eq!(addr(&s, &R), 950);
    }

    #[test]
    fn a_return_writes_the_payers_record_again() {
        let mut s = State::new();
        typed::put(&mut s, &keys::balance(HolderKind::Address, &address_word(&R), &cur()), &Balance { amount: 300 })
            .unwrap();
        hold(&mut s, &rules(), &R, &ID, &cur(), 300).unwrap();
        assert!(!records::exists(&s, &keys::balance(HolderKind::Address, &address_word(&R), &cur())).unwrap());
        assert_eq!(pay_out(&mut s, &ID, &R, &cur(), 120, 9), Ok(120));
        assert_eq!(addr(&s, &R), 120);
        let number = crate::numbers::number_of(&s, crate::numbers::kind::ADDRESS, &[0; 32], &address_word(&R));
        assert!(number.unwrap().is_some(), "its ADDRESS number");
    }

    /// Under a rule set that doesn't open holder kind 5 the hold stops the
    /// block: no merge runs there.
    #[test]
    fn the_kind_must_be_open() {
        let mut s = State::new();
        let closed = Rules::row7_preview([0; 32]);
        assert!(hold(&mut s, &closed, &R, &ID, &cur(), 1).is_err());
    }
}
