//! CHAIN-SPEC 1.13's award delivery over state: an
//! account's AwardDelivery record, which holds its mode, and its
//! claimable, `Balance[(27 CLAIMABLE, account, currencyAsset)]`. No record
//! reads as AUTO, and a claimable of 0 is no Balance record. The claimable
//! is a balance like any other, so 7.4's conservation holds with no pool
//! beside it, and the switch to $6529 deletes a $fake6529 claimable as any
//! balance (3.6). chain-econ's `delivery` holds the rules; this module
//! reads and writes them, in the currency the caller names (`cur`).

use chain_econ::delivery::{self, Delivery};
use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;

use crate::error::ExecError;
use crate::money;
use crate::typed::{self, AwardDelivery, Balance};

fn econ(_: chain_econ::Error) -> ExecError {
    ExecError::Invariant("an AwardDelivery record no rule makes")
}

/// `account`'s delivery in the currency `cur`: its mode, AUTO when it has
/// no record, and its claimable balance.
pub fn get<V: StateView + ?Sized>(s: &V, account: &B32, cur: &B32) -> Result<Delivery, ExecError> {
    let k = keys::award_delivery(account);
    let mode = match records::exists(s, &k)? {
        true => Some(typed::get::<AwardDelivery, _>(s, &k)?.mode),
        false => None,
    };
    Delivery::read(mode, money::balance(s, HolderKind::Claimable, account, cur)?).map_err(econ)
}

/// Writes `account`'s delivery in the currency `cur`: the record goes for
/// AUTO, and the claimable's balance for 0 (4.1).
pub fn put(s: &mut dyn StateWrite, account: &B32, cur: &B32, d: &Delivery) -> Result<(), ExecError> {
    let k = keys::award_delivery(account);
    match d.record() {
        Some(mode) => typed::put(s, &k, &AwardDelivery { mode })?,
        None => records::remove(s, &k)?,
    }
    typed::put(s, &keys::balance(HolderKind::Claimable, account, cur), &Balance { amount: d.claimable() })
}

/// `x` leaves `account`'s claimable: an AWARD_CLAIM's reservation (6.3).
/// Step 9 has refused a claim above the claimable.
pub fn take(s: &mut dyn StateWrite, account: &B32, cur: &B32, x: u128) -> Result<(), ExecError> {
    if x == 0 {
        return Ok(());
    }
    let d = get(&*s, account, cur)?.take(x).map_err(econ)?;
    put(s, account, cur, &d)
}

/// An AWARD_CLAIM's refund `x` (6.3, 1.13; `chain_econ::delivery::
/// claim_refund`): it joins `account`'s claimable, whose balance the
/// handler may have emptied. An account in AUTO is listed in the settle
/// (7.3), whose own bucket's next unit pays the refund (vector `edgeLog`).
pub fn refund(s: &mut dyn StateWrite, account: &B32, cur: &B32, x: u128) -> Result<(), ExecError> {
    if x == 0 {
        return Ok(());
    }
    let r = delivery::claim_refund(get(&*s, account, cur)?, x).map_err(econ)?;
    put(s, account, cur, &r.delivery)?;
    if r.lists {
        crate::awards::list_account(s, account)?;
    }
    Ok(())
}

/// A merge's step 2 (q into p) or a binding (an address into its
/// principal), in the currency `cur`: `from`'s record and claimable go,
/// and its claimable joins `to`'s, whose mode stays. The receiver of
/// something moved is listed in the settle whatever its mode (1.13): in
/// AUTO its next settle pays it, in CLAIM that settle only visits it.
/// Returns the move's work: the read of `from`'s record, and 1,500 more
/// when a claimable moves (`chain_econ::delivery::move_claimable`).
pub fn move_claimable(s: &mut dyn StateWrite, from: &B32, to: &B32, cur: &B32) -> Result<u64, ExecError> {
    let src = get(&*s, from, cur)?;
    let k = keys::award_delivery(from);
    if records::exists(&*s, &k)? {
        records::remove(s, &k)?;
    }
    if src.claimable == 0 {
        return Ok(delivery::work::READ);
    }
    typed::put(s, &keys::balance(HolderKind::Claimable, from, cur), &Balance { amount: 0 })?;
    let m = delivery::move_claimable(src, get(&*s, to, cur)?).map_err(econ)?;
    put(s, to, cur, &m.to)?;
    if m.lists {
        crate::awards::list_account(s, to)?;
    }
    Ok(m.work)
}

/// The account an address-account operation names (1.13): the principal,
/// or at principal zero the signing wallet's address word.
pub fn account_of(h: &chain_tx::header::TxHeader) -> B32 {
    if h.principal == chain_tx::hash::ZERO32 {
        h.key_id
    } else {
        h.principal
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;

    fn cur() -> B32 {
        chain_tx::ids::asset_fake6529()
    }

    #[test]
    fn the_claimable_is_a_balance_in_the_currency() {
        // 1.13: the record holds the mode alone; the claimable
        // is Balance[27, account, currencyAsset]. A refund to an AUTO
        // account's claimable lists it in the settle; taking it all back
        // deletes the record and the balance.
        let mut s = State::new();
        let a = [0x41; 32];
        put(&mut s, &a, &cur(), &Delivery { mode: delivery::CLAIM, claimable: 10 }).unwrap();
        assert_eq!(typed::get::<AwardDelivery, _>(&s, &keys::award_delivery(&a)), Ok(AwardDelivery { mode: 2 }));
        assert_eq!(money::balance(&s, HolderKind::Claimable, &a, &cur()), Ok(10));
        take(&mut s, &a, &cur(), 4).unwrap();
        assert_eq!(get(&s, &a, &cur()).unwrap(), Delivery { mode: delivery::CLAIM, claimable: 6 });
        // Another asset's claimable is not this one's.
        assert_eq!(get(&s, &a, &chain_tx::ids::asset_6529()).unwrap().claimable, 0);
        put(&mut s, &a, &cur(), &Delivery { mode: delivery::AUTO, claimable: 6 }).unwrap();
        assert!(!records::exists(&s, &keys::award_delivery(&a)).unwrap(), "AUTO: no record");
        refund(&mut s, &a, &cur(), 1).unwrap();
        assert!(records::exists(&s, &keys::settle_account(&a)).unwrap(), "an AUTO account with claimable is listed");
        take(&mut s, &a, &cur(), 7).unwrap();
        assert!(!records::exists(&s, &keys::balance(HolderKind::Claimable, &a, &cur())).unwrap(), "0: no balance");
    }

    #[test]
    fn a_move_lists_the_receiver_whatever_its_mode() {
        // 1.13: a claimable moved lists its receiver, in CLAIM
        // too; the source's record and balance go.
        let mut s = State::new();
        let (q, p) = ([0x0a; 32], [0x0b; 32]);
        put(&mut s, &q, &cur(), &Delivery { mode: delivery::CLAIM, claimable: 5 }).unwrap();
        put(&mut s, &p, &cur(), &Delivery { mode: delivery::CLAIM, claimable: 2 }).unwrap();
        assert_eq!(move_claimable(&mut s, &q, &p, &cur()), Ok(delivery::work::READ + delivery::work::MOVE));
        assert_eq!(get(&s, &p, &cur()).unwrap(), Delivery { mode: delivery::CLAIM, claimable: 7 });
        assert!(records::exists(&s, &keys::settle_account(&p)).unwrap(), "a CLAIM receiver is listed");
        assert!(!records::exists(&s, &keys::award_delivery(&q)).unwrap());
        assert!(!records::exists(&s, &keys::balance(HolderKind::Claimable, &q, &cur())).unwrap());
        // Nothing to move: the read alone, no list.
        let r = [0x0c; 32];
        assert_eq!(move_claimable(&mut s, &r, &[0x0d; 32], &cur()), Ok(delivery::work::READ));
        assert!(!records::exists(&s, &keys::settle_account(&[0x0d; 32])).unwrap());
    }
}
