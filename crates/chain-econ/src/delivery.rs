//! CHAIN-SPEC 1.13, award delivery: AUTO or CLAIM, as pure functions over
//! an account's AwardDelivery record (chain-state's family 0x0919) and its
//! claimable balance, which the caller reads and writes (the network
//! draft A):
//!
//! ```text
//! AwardDelivery[account] = (uint8 mode)     mode 2 CLAIM; no record: 1 AUTO
//! the claimable          = Balance[(27 CLAIMABLE, account, currencyAsset)]
//! ```
//!
//! An account in AUTO, the default, has its awards paid out at each daily
//! settle by its routes. One in CLAIM keeps them in its claimable until the
//! holder claims them with AWARD_CLAIM. No record reads as AUTO, and AUTO
//! deletes the record (4.1); a claimable of 0 is no Balance record. The
//! claimable is a Balance keyed by the currency like any other, so 7.4's
//! conservation holds as it is and the switch to $6529 deletes a
//! $fake6529 claimable as any balance (3.6). A `Delivery` is the two read
//! together: `read` from them, `record` and `claimable` to write back.
//!
//! **What chain-exec calls:**
//! - the settle (7.5): `own_bucket` for the claimable an own bucket adds
//!   to its payout, then `payout` for where the payout goes by the mode of
//!   the account it reaches, with its price;
//! - AWARD_DELIVERY_SET's handler: `set_mode`;
//! - AWARD_CLAIM: step 9's credit count, `claim_credits`, which 0x2907
//!   checks against `maxCredits` (chain-tx's `AwardClaim::check_credits`),
//!   stopping once it passes `maxCredits` and reading each ACCOUNT
//!   recipient's route only when the count reaches it;
//!   the handler's `claim_rest`; and `Delivery::take` and `Delivery::add`
//!   for the reservation and the refund, which leave and return to the
//!   claimable (6.3);
//! - a merge's step 2 (q into p) and a binding (an address into its
//!   principal): `move_claimable`, with the prices in `work`.
//!
//! Which account a payout reaches (the account itself, or for a MERGING or
//! MERGED principal the account 5.7 sends its credits to, and for a bound
//! address its principal), and the routes and credits in AUTO, are
//! chain-exec's (1.11, 5.7).

use crate::awards::split_largest_remainder;
use crate::Error;

/// The holder kind of an account's claimable balance (1.6, 1.13).
pub const CLAIMABLE: u8 = 27;

/// `mode`: AUTO pays awards out at each settle; CLAIM keeps them.
pub const AUTO: u8 = 1;
pub const CLAIM: u8 = 2;

/// An account's delivery: its AwardDelivery mode and its claimable,
/// `Balance[CLAIMABLE, account, currencyAsset]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub mode: u8,
    pub claimable: u128,
}

impl Default for Delivery {
    /// No record: AUTO with nothing claimable.
    fn default() -> Delivery {
        Delivery { mode: AUTO, claimable: 0 }
    }
}

impl Delivery {
    /// An account's delivery from its AwardDelivery record's mode, `None`
    /// for no record, and its claimable balance, 0 for no record. A record
    /// of AUTO, which AUTO deletes, or of another mode is one no rule
    /// makes.
    pub fn read(mode: Option<u8>, claimable: u128) -> Result<Delivery, Error> {
        match mode {
            None => Ok(Delivery { mode: AUTO, claimable }),
            Some(CLAIM) => Ok(Delivery { mode: CLAIM, claimable }),
            Some(_) => Err(Error::InvalidRecord),
        }
    }

    /// The AwardDelivery record to write: CLAIM's mode, or `None`, the
    /// record deleted, for AUTO.
    pub fn record(&self) -> Option<u8> {
        (self.mode == CLAIM).then_some(CLAIM)
    }

    /// The claimable balance to write; 0 deletes its Balance record (4.1).
    pub fn claimable(&self) -> u128 {
        self.claimable
    }

    pub fn in_claim(&self) -> bool {
        self.mode == CLAIM
    }

    /// `x` joins the claimable.
    pub fn add(&self, x: u128) -> Result<Delivery, Error> {
        Ok(Delivery { claimable: self.claimable.checked_add(x).ok_or(Error::Overflow)?, ..*self })
    }

    /// `x` leaves the claimable. Refused above the claimable, which step 9
    /// refuses first (0x1007, 0x0305).
    pub fn take(&self, x: u128) -> Result<Delivery, Error> {
        Ok(Delivery { claimable: self.claimable.checked_sub(x).ok_or(Error::InvalidRecord)?, ..*self })
    }
}

/// What AWARD_DELIVERY_SET's handler writes (1.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModeSet {
    /// The record after: the new mode, the claimable kept.
    pub delivery: Delivery,
    /// A switch to AUTO with claimable above 0: the account is listed in
    /// the settle (7.3) if it is not, and its next settle pays the
    /// claimable with its own bucket.
    pub lists: bool,
    /// Its opWork (5.4): 10,300, and 1,000 for the settle's list when it
    /// lists.
    pub op_work: u64,
}

/// AWARD_DELIVERY_SET's handler for an account whose delivery is `d`.
/// Refused for a mode step 6 refuses (0x010A).
pub fn set_mode(d: Delivery, mode: u8) -> Result<ModeSet, Error> {
    if !matches!(mode, AUTO | CLAIM) {
        return Err(Error::InvalidRecord);
    }
    let lists = mode == AUTO && d.claimable > 0;
    let op_work = work::SET + if lists { work::LIST } else { 0 };
    Ok(ModeSet { delivery: Delivery { mode, ..d }, lists, op_work })
}

/// What an account's own bucket adds to its payout at the settle (7.5):
/// for an account in AUTO, all of its claimable, whose balance goes. The own bucket pays the sum, `R + Phi` and this, as
/// one amount by the default route. In CLAIM nothing is added. Returns
/// what is added and the delivery after.
pub fn own_bucket(d: Delivery) -> (u128, Delivery) {
    match d.mode {
        AUTO => (d.claimable, Delivery::default()),
        _ => (0, d),
    }
}

/// Where a payout goes by the mode of the account it reaches (1.13, 7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payout {
    /// A payout of 0: nothing is read or paid.
    Nothing,
    /// In CLAIM: the payout joins that account's claimable, given after.
    /// No route is read, no credit made and no credit fee charged.
    Claimable(Delivery),
    /// In AUTO: by the routes, chain-exec's (1.11).
    Routes,
}

impl Payout {
    /// Its price beside the unit's at a rule set's settle prices
    /// (`SettleRules::work`, 7.5): the AwardDelivery read for a payout
    /// above 0, and its CLAIMABLE balance when it goes to claimable, 3,700
    /// each in rule version 1 and 500 under rule set L.
    pub fn work_at(&self, p: &crate::daily::work::Prices) -> u64 {
        match self {
            Payout::Nothing => 0,
            Payout::Claimable(_) => p.mode_read() + p.to_claimable(),
            Payout::Routes => p.mode_read(),
        }
    }
}

/// A payout of `x` reaching an account whose delivery is `to`.
pub fn payout(x: u128, to: Delivery) -> Result<Payout, Error> {
    Ok(match (x, to.mode) {
        (0, _) => Payout::Nothing,
        (_, CLAIM) => Payout::Claimable(to.add(x)?),
        _ => Payout::Routes,
    })
}

/// A claimable moved (1.13, 5.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moved {
    /// What moved: all of the source's claimable. The source's record and
    /// claimable balance are deleted.
    pub moved: u128,
    /// The receiving account's delivery after: its mode kept.
    pub to: Delivery,
    /// The receiver of something moved is listed in the settle, whatever
    /// its mode (1.13): in AUTO its next settle pays
    /// it with its own bucket, and in CLAIM that settle only visits it.
    pub lists: bool,
    /// IDENTITY_CREATE's price for the move (5.4): the source's CLAIMABLE
    /// balance read, 500, its AwardDelivery record's deletion being a
    /// write, and 1,500 more when a claimable moves (the receiver's
    /// CLAIMABLE balance and the settle's list, 1.13). A binding's and
    /// MERGE_WORK step 2's whole rows are `work::binding` and
    /// `work::merge_step_2`.
    pub work: u64,
}

/// A merge's step 2 (q's claimable into p's) or a binding (an address's
/// into its principal's, at IDENTITY_CREATE or by 5.7).
pub fn move_claimable(from: Delivery, to: Delivery) -> Result<Moved, Error> {
    let moved = from.claimable;
    let to = to.add(moved)?;
    let lists = moved > 0;
    let work = work::READ + if moved > 0 { work::MOVE } else { 0 };
    Ok(Moved { moved, to, lists, work })
}

/// One recipient of the default route an AWARD_CLAIM pays by, for step 9's
/// count (1.13, 1.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recipient {
    /// An ADDRESS recipient: a part above the fee counts one.
    Address { bps: u16 },
    /// An ACCOUNT recipient q. The count reads q's default route only when
    /// it reaches q with a part above the fee and a credit left
    /// (`claim_credits`'s `route_of`). Its part is expanded when q's route
    /// splits it into at least one part above the fee and at most the
    /// credits left of them, and then counts those; otherwise it counts
    /// one, all its level-two parts at or below the fee included.
    Account { bps: u16 },
}

/// `amount` by the recipients' bps, rounding down; the units left go one
/// each to the largest remainders, ties to the earlier recipient (1.11).
/// The bps of a route add up to 10,000 (PAYOUT_SET), so a list that does
/// not, and is not empty, is a route no rule writes (`InvalidRecord`). An
/// empty list splits into nothing.
pub fn split_by_bps(amount: u128, bps: &[u16]) -> Result<Vec<u128>, Error> {
    if !bps.is_empty() && bps.iter().map(|b| u32::from(*b)).sum::<u32>() != 10_000 {
        return Err(Error::InvalidRecord);
    }
    let weights: Vec<(u32, u128)> = bps.iter().enumerate().map(|(i, b)| (i as u32, u128::from(*b))).collect();
    let split = split_largest_remainder(amount, &weights, 10_000)?;
    Ok((0..bps.len() as u32).map(|i| split.shares.get(&i).copied().unwrap_or(0)).collect())
}

/// Step 9's count of an AWARD_CLAIM's credits (1.13): the credits the
/// claiming principal's default route in force, `route`, makes for the
/// claimed `amount`, as 1.11 counts them within `maxPayoutCredits`. Each
/// part above `payoutCreditFee` counts one, or, for an ACCOUNT part that
/// is expanded, its level-two parts above the fee. The principal's own
/// credit is not counted, so a principal with no route, or whose parts all
/// fall at or below the fee, needs none. The caller counts none for an
/// address account, and step 9 has refused a principal that is not ACTIVE.
/// A count above `maxCredits` fails 0x2907.
///
/// The count goes recipient by recipient, over the split of the full bps
/// list, and ends once it passes `stop`, the claim's `maxCredits`: then it
/// is above `maxCredits` whatever comes after, so the verdict is the full
/// count's, and the number returned can be below the full count. For
/// ACCOUNT recipient `i` (its index in `route`) the count calls
/// `route_of(i)` for the bps of its default route in force for the claim's
/// cycle day, read without moving a due `next`, empty when it has no route
/// or is not ACTIVE: only for a part above the fee with a credit left, and
/// never past the stop. So step 9 reads at most the principal's route and
/// one route per recipient the count reaches (1.13).
pub fn claim_credits<E: From<Error>>(
    amount: u128,
    route: &[Recipient],
    fee: u128,
    max_payout_credits: u16,
    stop: u16,
    mut route_of: impl FnMut(usize) -> Result<Vec<u16>, E>,
) -> Result<u32, E> {
    if amount == 0 {
        return Ok(0);
    }
    let bps: Vec<u16> = route
        .iter()
        .map(|r| match r {
            Recipient::Address { bps } | Recipient::Account { bps } => *bps,
        })
        .collect();
    let (mut left, mut used) = (u32::from(max_payout_credits), 0u32);
    for (i, (r, x)) in route.iter().zip(split_by_bps(amount, &bps)?).enumerate() {
        if x <= fee || left == 0 {
            continue;
        }
        let n = match r {
            Recipient::Address { .. } => 1,
            Recipient::Account { .. } => {
                let q = route_of(i)?;
                let need = split_by_bps(x, &q)?.into_iter().filter(|x2| *x2 > fee).count() as u32;
                if !q.is_empty() && (1..=left).contains(&need) {
                    need
                } else {
                    1
                }
            }
        };
        used += n;
        left -= n;
        if used > u32::from(stop) {
            break;
        }
    }
    Ok(used)
}

/// AWARD_CLAIM's handler (1.13): its `reserve` has left the claimable
/// before it (6.3), and it pays the rest of the claimed amount, `claimed -
/// reserve`, which leaves it too. A rest of 0 makes no credit and pays no
/// credit fee. Refused when `reserve` passes `claimed`, which step 9's fee
/// coverage refuses first (0x0305). The refund returns to the claimable
/// (`claim_refund`).
pub fn claim_rest(claimed: u128, reserve: u128) -> Result<u128, Error> {
    claimed.checked_sub(reserve).ok_or(Error::InvalidRecord)
}

/// What AWARD_CLAIM's refund writes (1.13, 6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refunded {
    /// The delivery after: the refund back in the claimable.
    pub delivery: Delivery,
    /// An account in AUTO is listed in the settle when it is not, as a
    /// switch to AUTO lists it, so its own bucket's next unit pays the
    /// refund. One that claimed all was left with no claimable by its
    /// handler, and the refund writes its balance again (vector
    /// `edgeLog`).
    pub lists: bool,
}

/// AWARD_CLAIM's refund of `refund` to an account whose delivery after its
/// handler is `d`: `d` with no claimable when the handler emptied it.
pub fn claim_refund(d: Delivery, refund: u128) -> Result<Refunded, Error> {
    Ok(Refunded { delivery: d.add(refund)?, lists: d.mode == AUTO && refund > 0 })
}

/// The work 1.13 adds (5.4), in RU. A binding prices its delivery part
/// with `work::binding`, MERGE_WORK's step 2 with `work::merge_step_2`, and
/// IDENTITY_CREATE with `Moved::work` for each wallet it binds.
pub mod work {
    /// AWARD_DELIVERY_SET: the start, and the settle's list when it lists.
    pub const SET: u64 = 10_300;
    pub const LIST: u64 = 1_000;
    /// A read of the source's CLAIMABLE balance, its AwardDelivery
    /// record's deletion being a write, and moving a claimable (the
    /// receiver's CLAIMABLE balance and the settle's list, 1.13, 5.4).
    pub const READ: u64 = 500;
    pub const MOVE: u64 = 1_500;
    // At the settle, a payout's AwardDelivery and CLAIMABLE reads are the
    // rule set's (`daily::work::Prices`' `mode_read` and `to_claimable`,
    // `Payout::work_at`).
    /// A binding (5.7's effect 3), with the address's CLAIMABLE balance
    /// read, its AwardDelivery record deleted (a write), and its incident
    /// move (`daily::work::INCIDENT_MOVE`, draft B):
    /// 4,000, and `MOVE` more when it moves the address's claimable. A
    /// merge's start pays `BINDING` for each wallet it moves: a bound
    /// wallet's address holds no claimable, its binding having moved it to
    /// the principal.
    pub const BINDING: u64 = 3_000 + crate::daily::work::INCIDENT_MOVE;
    /// MERGE_WORK's step 2, with q's CLAIMABLE balance read: 5,500, and
    /// `MOVE` more when it moves q's claimable.
    pub const MERGE_STEP_2: u64 = 5_500;

    /// A binding's work, given what it moved of the address's claimable.
    pub fn binding(moved: u128) -> u64 {
        BINDING + if moved > 0 { MOVE } else { 0 }
    }

    /// MERGE_WORK step 2's work, given what it moved of q's claimable.
    pub fn merge_step_2(moved: u128) -> u64 {
        MERGE_STEP_2 + if moved > 0 { MOVE } else { 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FEE: u128 = 2_400_000_000_000_000;
    const ONE: u128 = 1_000_000_000_000_000_000;

    #[test]
    fn the_record() {
        // The mode's record and the claimable balance, read together
        // (draft C): no record is AUTO, whatever the claimable.
        assert_eq!(Delivery::read(None, 0), Ok(Delivery { mode: AUTO, claimable: 0 }));
        assert_eq!(Delivery::read(None, 5), Ok(Delivery { mode: AUTO, claimable: 5 }));
        assert_eq!(Delivery::read(Some(CLAIM), 0), Ok(Delivery { mode: CLAIM, claimable: 0 }));
        // AUTO deletes the record; other modes are none.
        for bad in [AUTO, 0, 3] {
            assert_eq!(Delivery::read(Some(bad), 5), Err(Error::InvalidRecord), "{bad}");
        }
        assert_eq!(Delivery::default().record(), None);
        assert_eq!(Delivery { mode: AUTO, claimable: 5 }.record(), None);
        assert_eq!(Delivery { mode: CLAIM, claimable: 0 }.record(), Some(CLAIM));
        assert_eq!(Delivery { mode: CLAIM, claimable: 7 }.claimable(), 7);
        let d = Delivery { mode: CLAIM, claimable: 10 };
        assert_eq!(d.take(10), Ok(Delivery { mode: CLAIM, claimable: 0 }));
        assert_eq!(d.take(11), Err(Error::InvalidRecord));
        assert_eq!(d.add(u128::MAX), Err(Error::Overflow));
    }

    #[test]
    fn the_mode() {
        // To AUTO with claimable outstanding: listed, 11,300 RU.
        let held = Delivery { mode: CLAIM, claimable: 7 };
        let s = set_mode(held, AUTO).unwrap();
        assert_eq!((s.delivery, s.lists, s.op_work), (Delivery { mode: AUTO, claimable: 7 }, true, 11_300));
        // To CLAIM, or to AUTO with nothing claimable, which deletes the
        // record: 10,300 RU.
        let s = set_mode(Delivery::default(), CLAIM).unwrap();
        assert_eq!((s.delivery.record(), s.lists, s.op_work), (Some(CLAIM), false, 10_300));
        let s = set_mode(Delivery { mode: CLAIM, claimable: 0 }, AUTO).unwrap();
        assert_eq!((s.delivery.record(), s.lists, s.op_work), (None, false, 10_300));
        assert_eq!(set_mode(held, 0), Err(Error::InvalidRecord));
        assert_eq!(set_mode(held, 3), Err(Error::InvalidRecord));
        // In CLAIM with claimable outstanding, setting CLAIM again lists
        // nothing: only a switch to AUTO does (1.13). 10,300 RU.
        let s = set_mode(held, CLAIM).unwrap();
        assert_eq!((s.delivery, s.lists, s.op_work), (held, false, 10_300));
    }

    #[test]
    fn the_settle() {
        // An own bucket in AUTO adds the claimable and the record goes; in
        // CLAIM it adds nothing.
        assert_eq!(own_bucket(Delivery { mode: AUTO, claimable: 9 }), (9, Delivery::default()));
        let c = Delivery { mode: CLAIM, claimable: 9 };
        assert_eq!(own_bucket(c), (0, c));
        // A payout: nothing for 0; in CLAIM to claimable at 7,400 RU in
        // rule version 1 (1,000 under rule set L); in AUTO by the routes at
        // 3,700 more than the route's own (500).
        let (v1, l) = (crate::daily::work::Prices::V1, crate::daily::work::Prices::L);
        assert_eq!(payout(0, c).map(|p| (p, p.work_at(&v1), p.work_at(&l))), Ok((Payout::Nothing, 0, 0)));
        assert_eq!(
            payout(5, c).map(|p| (p, p.work_at(&v1), p.work_at(&l))),
            Ok((Payout::Claimable(c.add(5).unwrap()), 7_400, 1_000))
        );
        assert_eq!(
            payout(5, Delivery::default()).map(|p| (p, p.work_at(&v1), p.work_at(&l))),
            Ok((Payout::Routes, 3_700, 500))
        );
        assert_eq!(payout(1, Delivery { mode: CLAIM, claimable: u128::MAX }), Err(Error::Overflow));
    }

    #[test]
    fn moves() {
        // Something moved lists the receiver, whatever its mode.
        // Nothing to move: the read alone.
        let m = move_claimable(Delivery { mode: CLAIM, claimable: 4 }, Delivery::default()).unwrap();
        assert_eq!((m.moved, m.to, m.lists, m.work), (4, Delivery { mode: AUTO, claimable: 4 }, true, 2_000));
        let m = move_claimable(Delivery { mode: AUTO, claimable: 4 }, Delivery { mode: CLAIM, claimable: 1 }).unwrap();
        assert_eq!((m.moved, m.to, m.lists, m.work), (4, Delivery { mode: CLAIM, claimable: 5 }, true, 2_000));
        let m = move_claimable(Delivery::default(), Delivery::default()).unwrap();
        assert_eq!((m.moved, m.lists, m.work), (0, false, 500));
        // 5.4's rows: a binding 3,000 and MERGE_WORK step 2 5,500, each
        // 1,500 more when it moves a claimable.
        assert_eq!((work::binding(0), work::binding(1)), (4_000, 5_500));
        assert_eq!((work::merge_step_2(0), work::merge_step_2(1)), (5_500, 7_000));
    }

    /// The count with no stop, ACCOUNT recipient `i`'s route `routes[i]`.
    fn count(amount: u128, route: &[Recipient], routes: &[&[u16]], fee: u128, max: u16) -> Result<u32, Error> {
        claim_credits(amount, route, fee, max, u16::MAX, |i| Ok::<_, Error>(routes[i].to_vec()))
    }

    #[test]
    fn the_claims_count() {
        // Three addresses: three credits; 100 $fake6529 split 3,334, 3,333
        // and 3,333 bps.
        let three =
            [Recipient::Address { bps: 3_334 }, Recipient::Address { bps: 3_333 }, Recipient::Address { bps: 3_333 }];
        assert_eq!(count(100 * ONE, &three, &[], FEE, 1_024), Ok(3));
        assert_eq!(count(0, &three, &[], FEE, 1_024), Ok(0));
        // No route: none. Every part at or below the fee: none.
        assert_eq!(count(100 * ONE, &[], &[], FEE, 1_024), Ok(0));
        assert_eq!(count(2 * FEE, &three, &[], FEE, 1_024), Ok(0));
        assert_eq!(count(3 * FEE, &three, &[], FEE, 1_024), Ok(1), "3,334 bps of 3 fees is above one");
        // An ACCOUNT recipient at 9,999 bps whose route is two addresses,
        // and an address at 1 bps whose part is at or below the fee: the
        // ACCOUNT part is expanded to two.
        let two: &[u16] = &[5_000, 5_000];
        let e1 = [Recipient::Account { bps: 9_999 }, Recipient::Address { bps: 1 }];
        assert_eq!(count(10 * ONE, &e1, &[two, &[]], FEE, 1_024), Ok(2));
        // With one credit left it is not expanded and counts one; with no
        // route, or not ACTIVE, one.
        assert_eq!(count(10 * ONE, &e1, &[two, &[]], FEE, 1), Ok(1));
        let none = [Recipient::Account { bps: 10_000 }];
        assert_eq!(count(10 * ONE, &none, &[&[]], FEE, 1_024), Ok(1));
        // Past maxPayoutCredits, the rest is not counted.
        let many: Vec<Recipient> = (0..4).map(|_| Recipient::Address { bps: 2_500 }).collect();
        assert_eq!(count(10 * ONE, &many, &[], FEE, 3), Ok(3));
        // The split: by bps, rounding down, the units left to the largest
        // remainders, ties to the earlier.
        assert_eq!(split_by_bps(10, &[3_334, 3_333, 3_333]), Ok(vec![4, 3, 3]));
        assert_eq!(split_by_bps(2, &[5_000, 5_000]), Ok(vec![1, 1]));
        assert_eq!(split_by_bps(1, &[5_000, 5_000]), Ok(vec![1, 0]));
        // A route's bps add up to 10,000; an empty list splits into
        // nothing.
        assert_eq!(split_by_bps(10, &[5_000, 4_999]), Err(Error::InvalidRecord));
        assert_eq!(split_by_bps(10, &[5_000, 5_001]), Err(Error::InvalidRecord));
        assert_eq!(split_by_bps(10, &[]), Ok(vec![]));
    }

    /// The boundaries 1.13 and 1.11 draw at the fee: a part exactly at the
    /// fee makes no credit, at level one and at level two, and an ACCOUNT
    /// part whose level-two parts are all at or below the fee is not
    /// expanded, so it counts one.
    #[test]
    fn the_counts_at_the_fee() {
        // Level one: a part of exactly the fee counts nothing, one unit
        // more counts one.
        let one = [Recipient::Address { bps: 10_000 }];
        assert_eq!(count(FEE, &one, &[], FEE, 1_024), Ok(0));
        assert_eq!(count(FEE + 1, &one, &[], FEE, 1_024), Ok(1));
        // Level two: q's halves of exactly the fee each, so no part above
        // it: not expanded, one credit. One unit more makes one half above
        // the fee (the tie to the earlier): expanded to one. Two more, two.
        let halves: &[&[u16]] = &[&[5_000, 5_000]];
        let q = [Recipient::Account { bps: 10_000 }];
        assert_eq!(count(2 * FEE, &q, halves, FEE, 1_024), Ok(1));
        assert_eq!(count(2 * FEE + 1, &q, halves, FEE, 1_024), Ok(1));
        assert_eq!(count(2 * FEE + 2, &q, halves, FEE, 1_024), Ok(2));
        // Halves below the fee: still one.
        assert_eq!(count(FEE + 3, &q, halves, FEE, 1_024), Ok(1));
    }

    /// The stop (1.13): the count ends once it passes `maxCredits`, and
    /// reads no route past it; the verdict is the full count's.
    #[test]
    fn the_count_stops_past_max_credits() {
        // Five ACCOUNT recipients of 2,000 bps, each q's route two halves:
        // ten credits in all, two a recipient.
        let five = [Recipient::Account { bps: 2_000 }; 5];
        let mut read = Vec::new();
        let by = |stop: u16, read: &mut Vec<usize>| {
            claim_credits(100 * ONE, &five, FEE, 1_024, stop, |i| {
                read.push(i);
                Ok::<_, Error>(vec![5_000, 5_000])
            })
        };
        assert_eq!(by(u16::MAX, &mut read), Ok(10));
        assert_eq!(read, [0, 1, 2, 3, 4]);
        // maxCredits 2: the second recipient takes the count to 4, past 2,
        // and the last three routes are never read.
        read.clear();
        assert_eq!(by(2, &mut read), Ok(4));
        assert_eq!(read, [0, 1]);
        // maxCredits 4: the count stops at 6 after the third; at 10 or
        // more it runs to the end. Each verdict is the full count's.
        for (stop, n, reads) in [(4u16, 6u32, 3usize), (9, 10, 5), (10, 10, 5)] {
            read.clear();
            let got = by(stop, &mut read).unwrap();
            assert_eq!((got, read.len()), (n, reads), "stop {stop}");
            assert_eq!(got > u32::from(stop), 10 > u32::from(stop), "stop {stop}");
        }
        // An address's part needs no read, and a part at or below the fee
        // or with no credit left reads none: 1 bps of 10 $fake6529 is
        // 0.001, below the fee; of 100, 0.01, above it.
        read.clear();
        let mixed = [Recipient::Address { bps: 9_999 }, Recipient::Account { bps: 1 }];
        assert_eq!(by_route(&mixed, 10 * ONE, 1_024, &mut read), Ok(1));
        assert!(read.is_empty(), "q's part of 1 bps is at or below the fee");
        assert_eq!(by_route(&mixed, 100 * ONE, 1_024, &mut read), Ok(2));
        assert_eq!(read, [1]);
        read.clear();
        assert_eq!(by_route(&five, 100 * ONE, 0, &mut read), Ok(0));
        assert!(read.is_empty(), "no credit left");
        // A route_of error stops the count with it.
        let failed = claim_credits(100 * ONE, &five, FEE, 1_024, u16::MAX, |_| Err::<Vec<u16>, _>(Error::Overflow));
        assert_eq!(failed, Err(Error::Overflow));
    }

    fn by_route(route: &[Recipient], amount: u128, max: u16, read: &mut Vec<usize>) -> Result<u32, Error> {
        claim_credits(amount, route, FEE, max, u16::MAX, |i| {
            read.push(i);
            Ok::<_, Error>(vec![10_000])
        })
    }

    #[test]
    fn the_rest() {
        // The rest after the reserve; a claim of exactly its reserve rests
        // 0, which makes no credit.
        assert_eq!(claim_rest(10 * ONE, 251_168_000_000_000_000), Ok(10 * ONE - 251_168_000_000_000_000));
        assert_eq!(claim_rest(5, 5), Ok(0));
        assert_eq!(claim_rest(4, 5), Err(Error::InvalidRecord));
        // An account in AUTO that claimed all has no claimable after its
        // handler; the refund writes it again and lists the account. In
        // CLAIM it joins the claimable and lists nothing; a refund of 0
        // lists nothing.
        let emptied = Delivery { mode: AUTO, claimable: 0 };
        assert_eq!((emptied.record(), emptied.claimable()), (None, 0));
        let r = claim_refund(emptied, 7).unwrap();
        assert_eq!((r.delivery.record(), r.delivery.claimable(), r.lists), (None, 7, true));
        let held = Delivery { mode: CLAIM, claimable: 3 };
        assert_eq!(
            claim_refund(held, 7),
            Ok(Refunded { delivery: Delivery { mode: CLAIM, claimable: 10 }, lists: false })
        );
        assert_eq!(claim_refund(emptied, 0).map(|r| (r.delivery, r.lists)), Ok((Delivery::default(), false)));
        assert_eq!(claim_refund(Delivery { mode: AUTO, claimable: u128::MAX }, 1), Err(Error::Overflow));
    }
}
