//! Splitting amounts by weight against the whole weight `W`: a block's
//! base fees among its included voters, a day's awards among validator
//! accounts.
//!
//! The recipients are listed strictly ascending by key, and their weights
//! add up to at most `W`. The weight nobody listed (`W` less the sum: keys
//! that didn't vote, slots with no block) is the absent weight, and its
//! share is never paid to anyone listed. Every split returns what it didn't
//! pay, so the caller can keep it (FEE_POOL), not issue it (issuance) or
//! put it back (the forfeit pool). Shares depend on the keys and weights,
//! never on the order of the arithmetic.

use std::collections::{BTreeMap, BTreeSet};

use crate::arith::mul_div_rem;
use crate::Error;

/// Shares by key, and what the split didn't pay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Split<K: Ord> {
    /// Only keys with a share above zero.
    pub shares: BTreeMap<K, u128>,
    pub unpaid: u128,
}

/// The listed weights' sum, after checking the keys are strictly
/// ascending and the sum is at most `total`.
fn listed_weight<K: Ord>(weights: &[(K, u128)], total: u128) -> Result<u128, Error> {
    if !weights.windows(2).all(|w| w[0].0 < w[1].0) {
        return Err(Error::NotAscending);
    }
    let sum = weights.iter().try_fold(0u128, |s, (_, w)| s.checked_add(*w)).ok_or(Error::Overflow)?;
    if sum > total {
        return Err(Error::WeightsAboveTotal);
    }
    Ok(sum)
}

/// All of `amount` by weight among the keys and the absent weight, by the
/// largest-remainder rule: each takes `floor(amount * w / W)`, and the
/// units the floors leave go one each to the largest fractional parts.
/// Ties go to the smaller key, and the absent weight sorts after every key,
/// so the listed keys win every tie. The absent weight's share is unpaid.
/// So when the listed weights are all of `W`, everything is paid. With `W`
/// zero nothing is paid.
pub fn split_largest_remainder<K: Ord + Clone>(
    amount: u128,
    weights: &[(K, u128)],
    total: u128,
) -> Result<Split<K>, Error> {
    let listed = listed_weight(weights, total)?;
    if total == 0 {
        return Ok(Split { shares: BTreeMap::new(), unpaid: amount });
    }
    // Index `weights.len()` is the absent weight; sorting by (fraction
    // descending, index ascending) puts it after every key on a tie,
    // because the keys are ascending in `weights`.
    let absent = total - listed;
    let mut floors = Vec::with_capacity(weights.len() + 1);
    let mut fractions = Vec::with_capacity(weights.len() + 1);
    for (i, w) in weights.iter().map(|(_, w)| *w).chain([absent]).enumerate() {
        let (share, frac) = mul_div_rem(amount, w, total).ok_or(Error::Overflow)?;
        floors.push(share);
        if frac > 0 {
            fractions.push((frac, i));
        }
    }
    // The weights add up to W exactly, so the fractions add up to a
    // multiple of W, which is the units left: fewer than the fractions
    // above zero, so each goes to a different recipient.
    let left = amount - floors.iter().sum::<u128>();
    fractions.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    for &(_, i) in fractions.iter().take(left as usize) {
        floors[i] += 1;
    }
    let unpaid = floors.pop().expect("the absent weight");
    let shares = weights
        .iter()
        .zip(floors)
        .filter(|(_, s)| *s > 0)
        .map(|((k, _), s)| (k.clone(), s))
        .collect::<BTreeMap<_, _>>();
    Ok(Split { shares, unpaid })
}

/// One slot's base fees waiting for the slot's votes (D171; P34 §5.3;
/// P61's "Settled for sections 5 to 7"). At the end of the slot's block it
/// takes everything unassigned in FEE_POOL: the block's base fees and the
/// carry. Each key whose vote for the slot a later block first includes
/// gets `floor(amount * w / W)`, with `W` the weight of the committees
/// assigned to the slot. When the slot's vote window closes, what the share
/// didn't pay (missing votes, floors) becomes unassigned again and joins
/// the next share opened. So a proposer that leaves votes out moves at most
/// its own share toward itself. Every block opens one, of zero too. In
/// state the live shares also form a chain (`nextSlot`) under a FeeShares
/// singleton holding the unassigned amount; both follow from the shares
/// and FEE_POOL, which is all `block_end` reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeShare {
    amount: u128,
    total_weight: u128,
    paid: u128,
}

impl FeeShare {
    pub fn open(amount: u128, total_weight: u128) -> FeeShare {
        FeeShare { amount, total_weight, paid: 0 }
    }

    /// A share as a record holds it; refused when it has paid more than
    /// its amount.
    pub fn new(amount: u128, total_weight: u128, paid: u128) -> Result<FeeShare, Error> {
        if paid > amount {
            return Err(Error::InvalidRecord);
        }
        Ok(FeeShare { amount, total_weight, paid })
    }

    pub fn amount(&self) -> u128 {
        self.amount
    }

    pub fn total_weight(&self) -> u128 {
        self.total_weight
    }

    /// Credited so far.
    pub fn paid(&self) -> u128 {
        self.paid
    }

    /// What the share has not paid.
    pub fn unpaid(&self) -> u128 {
        self.amount - self.paid
    }

    /// The share of a key of weight `weight` whose vote is first included,
    /// added to `paid`. Refused, with nothing changed, when the weight is
    /// above `W` or the credit would take the credits past `amount`, which
    /// only a key counted twice can do.
    pub fn credit(&mut self, weight: u128) -> Result<u128, Error> {
        if weight > self.total_weight {
            return Err(Error::WeightsAboveTotal);
        }
        let share =
            if weight == 0 { 0 } else { mul_div_rem(self.amount, weight, self.total_weight).ok_or(Error::Overflow)?.0 };
        match self.paid.checked_add(share) {
            Some(paid) if paid <= self.amount => {
                self.paid = paid;
                Ok(share)
            }
            _ => Err(Error::WeightsAboveTotal),
        }
    }
}

/// Which votes a block may include, and when a slot's FeeShare closes
/// (P61 §3.2 `voteInclusionEpochs`, "the current and previous epoch", as
/// Ethereum since EIP-7045): a vote for slot `s` may be included only in a
/// block at a later slot whose epoch is at most `epoch(s) +
/// voteInclusionEpochs - 1`, and the share closes at the end of the first
/// block whose epoch is `epoch(s) + voteInclusionEpochs` or later. Epochs
/// come from the slot clock (P61 §3.4), which counts them across schedule
/// entries, so the caller supplies `epoch`.
#[derive(Clone, Copy)]
pub struct VoteWindow<'a> {
    pub inclusion_epochs: u64,
    pub epoch: &'a dyn Fn(u64) -> u64,
}

impl VoteWindow<'_> {
    /// Whether a block at `block_slot` may include a vote for `vote_slot`.
    pub fn includable(&self, vote_slot: u64, block_slot: u64) -> bool {
        vote_slot < block_slot && !self.closed(vote_slot, block_slot)
    }

    /// Whether no block from `block_slot` on can include a vote for
    /// `share_slot`, so its FeeShare closes.
    pub fn closed(&self, share_slot: u64, block_slot: u64) -> bool {
        (self.epoch)(share_slot).saturating_add(self.inclusion_epochs) <= (self.epoch)(block_slot)
    }
}

/// The epoch of a slot under a schedule of one entry, active from slot 0
/// with rule version 1's 8 slots an epoch (P61 §3.4 with `k = 0`). The
/// vectors use it.
pub fn epoch_v1(slot: u64) -> u64 {
    slot / 8
}

/// Rule version 1's `voteInclusionEpochs`.
pub const INCLUSION_EPOCHS_V1: u64 = 2;

/// The most a slot's committees weigh, `W_s` (7.2):
/// at most the roster's `W`, a uint64 (8.1, 8.2), so 2^64 - 1. A day holds
/// at most 86,400 slots, since 3.2 holds a slot to whole seconds, so its
/// `T_v`, the sum of its slots' `W_s`, stays below 2^81.
pub const MAX_SLOT_WEIGHT: u128 = u64::MAX as u128;
const _: () = assert!(86_400 * MAX_SLOT_WEIGHT < 1 << 81, "a day's T_v below 2^81");

/// Slot processing (5.1, 7.2): slot weight `w`, its `W_s`, joins its day's
/// `T_v`, `vote_total`. Refused when `w` is above `MAX_SLOT_WEIGHT`
/// (`SlotWeight`), which section 8 never gives.
pub fn add_slot_weight(vote_total: u128, w: u128) -> Result<u128, Error> {
    if w > MAX_SLOT_WEIGHT {
        return Err(Error::SlotWeight);
    }
    vote_total.checked_add(w).ok_or(Error::Overflow)
}

/// What a block's end does to the fees in FEE_POOL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockEnd<K> {
    /// One credit per included vote whose slot has a FeeShare, in the
    /// votes' order: to the key's account's FEE_ACCRUAL, from FEE_POOL.
    pub credits: Vec<(K, u128)>,
    /// The live FeeShares after the block, by slot.
    pub shares: BTreeMap<u64, FeeShare>,
}

/// The end of the block at `slot` (CHAIN-SPEC 7.3), given the live
/// FeeShares, FEE_POOL's balance, the weight `W` of the committees
/// assigned to the slot (its `W_s`, the weight slot processing adds to
/// `T_v` for it, so the slot's FeeShare pays its votes against the weight
/// they count in `T_v`), and the votes the block first includes,
/// `(slot, key, weight)` in the block's order, which is section 8's. The
/// credits come in that order, so the caller enrolls the buckets they
/// reach in it. `K` must be the validator key's keyId alone: the check
/// that no key votes twice for a slot compares whole `K`s, so a `K`
/// carrying more than the keyId (a holder, say) would let one key vote
/// twice under two values. A caller that needs more per vote keeps it
/// beside the keyId.
/// 1. each vote whose slot has a FeeShare is credited from it;
/// 2. the FeeShares no later block can pay close, their unpaid part
///    becoming unassigned;
/// 3. the slot's FeeShare opens with everything unassigned in FEE_POOL:
///    the block's base fees, the carry and what step 2 released.
///
/// A vote for a slot with no block finds no FeeShare and pays no fees (it
/// still earns voter weight for the day's awards). Whether a vote is the
/// key's first for its slot is the caller's to know (the included bit
/// section 7's awards use). A vote of weight 0 is credited 0 when its slot
/// has a share; 7.3 has it do nothing, so a caller leaves those out.
/// Refused when `W` is above `MAX_SLOT_WEIGHT` (`SlotWeight`), the slot
/// isn't after every live share's, a key votes twice for a slot, a vote is
/// for slot 0, the anchor's, which no committee holds (`VoteSlotZero`,
/// 0x0414 VOTE_SLOT_ZERO), or outside its window, one block's votes for a
/// slot weigh more than the slot's committees, or FEE_POOL holds less than
/// the live shares owe. Whether a vote's day has a settle under way or
/// finished (0x0413) is the cursor's (`SettleCursor::day_closed`).
pub fn block_end<K: Ord + Clone>(
    window: VoteWindow<'_>,
    shares: &BTreeMap<u64, FeeShare>,
    fee_pool: u128,
    slot: u64,
    total_weight: u128,
    votes: &[(u64, K, u128)],
) -> Result<BlockEnd<K>, Error> {
    if total_weight > MAX_SLOT_WEIGHT {
        return Err(Error::SlotWeight);
    }
    if shares.keys().next_back().is_some_and(|&last| last >= slot) {
        return Err(Error::SlotOrder);
    }
    let mut seen = BTreeSet::new();
    if !votes.iter().all(|(s, k, _)| seen.insert((*s, k))) {
        return Err(Error::VoteTwice);
    }
    let mut shares = shares.clone();
    let mut credits = Vec::new();
    // What this block counts for each slot's share.
    let mut counted: BTreeMap<u64, u128> = BTreeMap::new();
    for (vote_slot, key, weight) in votes {
        if *vote_slot == 0 {
            return Err(Error::VoteSlotZero);
        }
        if !window.includable(*vote_slot, slot) {
            return Err(Error::VoteOutsideWindow);
        }
        if let Some(share) = shares.get_mut(vote_slot) {
            let c = counted.entry(*vote_slot).or_insert(0);
            *c = c.checked_add(*weight).ok_or(Error::Overflow)?;
            if *c > share.total_weight() {
                return Err(Error::WeightsAboveTotal);
            }
            credits.push((key.clone(), share.credit(*weight)?));
        }
    }
    shares.retain(|&s, _| !window.closed(s, slot));
    let owed = shares.values().try_fold(0u128, |t, f| t.checked_add(f.unpaid())).ok_or(Error::Overflow)?;
    let paid: u128 = credits.iter().try_fold(0u128, |t, c| t.checked_add(c.1)).ok_or(Error::Overflow)?;
    let unassigned = fee_pool.checked_sub(paid).and_then(|p| p.checked_sub(owed)).ok_or(Error::PoolShort)?;
    shares.insert(slot, FeeShare::open(unassigned, total_weight));
    Ok(BlockEnd { credits, shares })
}

/// One day's awards for one half of the budget, kept apart by source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DayAwards<K: Ord> {
    /// Each account's award from this half, both sources together.
    pub awards: BTreeMap<K, u128>,
    /// New tokens: the issuance shares paid.
    pub issued: u128,
    /// The returned forfeits' absent share, back to the forfeit pool.
    pub back_to_pool: u128,
}

/// Splits an issuance and a part of the returned forfeits by the same
/// weights against the same total, both by largest remainders with the
/// absent weight as one more recipient (award vesting specification §6,
/// DESIGN.md 3.4, the spec lane's answer for CHAIN-SPEC section 7):
/// - the issuance's absent share is never issued, as "unproduced slots and
///   missing votes issue nothing";
/// - the returned forfeits already exist, so their absent share goes back
///   to the pool; a day the weights cover all of `W` pays them all, so the
///   pool drains.
pub fn split_day<K: Ord + Clone>(
    issuance: u128,
    returned: u128,
    weights: &[(K, u128)],
    total_weight: u128,
) -> Result<DayAwards<K>, Error> {
    let issue = split_largest_remainder(issuance, weights, total_weight)?;
    let back = split_largest_remainder(returned, weights, total_weight)?;
    let mut awards = issue.shares;
    for (k, v) in back.shares {
        let e = awards.entry(k).or_insert(0);
        *e = e.checked_add(v).ok_or(Error::Overflow)?;
    }
    Ok(DayAwards { awards, issued: issuance - issue.unpaid, back_to_pool: back.unpaid })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals() {
        assert_eq!(split_largest_remainder(1, &[("a", 5)], 4), Err(Error::WeightsAboveTotal));
        assert_eq!(split_largest_remainder(1, &[("b", 1), ("a", 1)], 4), Err(Error::NotAscending));
        assert_eq!(split_largest_remainder(1, &[("a", 1), ("a", 1)], 4), Err(Error::NotAscending));
        assert_eq!(split_largest_remainder(1, &[("a", u128::MAX), ("b", 1)], u128::MAX), Err(Error::Overflow));
    }

    #[test]
    fn largest_remainders() {
        // 10 among 1:1:1 with all of W: 3 each and one left, to the
        // smallest key.
        let s = split_largest_remainder(10, &[("a", 1), ("b", 1), ("c", 1)], 3).unwrap();
        assert_eq!((s.shares["a"], s.shares["b"], s.shares["c"], s.unpaid), (4, 3, 3, 0));
        // 7 among 5:3 is 4.375 and 2.625: the larger fraction takes the unit.
        let s = split_largest_remainder(7, &[("x", 5), ("y", 3)], 8).unwrap();
        assert_eq!((s.shares["x"], s.shares["y"], s.unpaid), (4, 3, 0));
        // The absent weight takes its share, and loses ties: 1 unit, an
        // account and the absent weight at 1 each, goes to the account.
        let s = split_largest_remainder(1, &[("a", 1)], 2).unwrap();
        assert_eq!((s.shares["a"], s.unpaid), (1, 0));
        // But not a larger fraction: 1 unit, weight 1 of 3, goes back.
        let s = split_largest_remainder(1, &[("a", 1)], 3).unwrap();
        assert_eq!((s.shares.get("a"), s.unpaid), (None, 1));
        // 100 with weight 1 of 4: 25 paid, 75 back.
        let s = split_largest_remainder(100, &[("a", 1)], 4).unwrap();
        assert_eq!((s.shares["a"], s.unpaid), (25, 75));
        assert_eq!(split_largest_remainder::<u8>(5, &[], 0).unwrap().unpaid, 5);
    }

    #[test]
    fn a_day_keeps_issuance_and_returns_apart() {
        let d = split_day(1000, 91, &[(1u8, 1), (2u8, 1)], 3).unwrap();
        // Issuance: 333.33 each and 333.33 absent; the unit the floors
        // leave goes to the first key on the three-way tie; the absent
        // 333 is not issued.
        assert_eq!(d.issued, 667);
        // Returns: 30.33 each and 30.33 absent, the same way; the absent
        // 30 goes back.
        assert_eq!((d.awards[&1], d.awards[&2], d.back_to_pool), (334 + 31, 333 + 30, 30));
        // No weight at all: nothing issued, all returns back.
        let none = split_day::<u8>(1000, 91, &[], 0).unwrap();
        assert_eq!((none.issued, none.back_to_pool, none.awards.len()), (0, 91, 0));
    }

    #[test]
    fn fee_shares() {
        // 1,005 with 3 of 4 weight voting: 502 and 251; 252 unpaid.
        let mut f = FeeShare::open(1005, 4);
        assert_eq!((f.credit(2), f.credit(1)), (Ok(502), Ok(251)));
        assert_eq!(f.unpaid(), 252);
        // A key counted twice would pay past the amount, and is refused
        // with nothing changed; so is a weight above W.
        let before = f;
        assert_eq!(f.credit(2), Err(Error::WeightsAboveTotal));
        assert_eq!(f, before);
        assert_eq!(f.credit(5), Err(Error::WeightsAboveTotal));
        assert_eq!(FeeShare::new(5, 1, 6), Err(Error::InvalidRecord));
        assert_eq!(FeeShare::new(5, 1, 5).map(|f| f.unpaid()), Ok(0));
        // No committee: nothing paid, all of it unpaid.
        let mut z = FeeShare::open(9, 0);
        assert_eq!((z.credit(0), z.credit(1), z.unpaid()), (Ok(0), Err(Error::WeightsAboveTotal), 9));
    }

    fn v1() -> VoteWindow<'static> {
        VoteWindow { inclusion_epochs: INCLUSION_EPOCHS_V1, epoch: &epoch_v1 }
    }

    #[test]
    fn block_end_refusals() {
        let mut shares = BTreeMap::new();
        shares.insert(10, FeeShare::new(100, 4, 0).unwrap());
        // FEE_POOL below what the live shares owe: a state no rule makes.
        assert_eq!(block_end::<u8>(v1(), &shares, 99, 11, 4, &[]), Err(Error::PoolShort));
        assert!(block_end::<u8>(v1(), &shares, 100, 11, 4, &[]).is_ok());
        // Votes in the block's order, credited in it; one key twice for a
        // slot, even apart, is refused.
        let out = block_end(v1(), &shares, 100, 11, 4, &[(10, 2u8, 1), (10, 1, 2)]).unwrap();
        assert_eq!(out.credits, vec![(2, 25), (1, 50)]);
        assert_eq!(block_end(v1(), &shares, 100, 11, 4, &[(10, 1u8, 1), (10, 1, 1)]), Err(Error::VoteTwice));
        assert_eq!(block_end(v1(), &shares, 100, 11, 4, &[(10, 1u8, 1), (9, 1, 1), (10, 1, 1)]), Err(Error::VoteTwice));
        // A slot's votes count together wherever they stand.
        assert_eq!(
            block_end(v1(), &shares, 100, 11, 4, &[(10, 1u8, 2), (9, 1, 1), (10, 2, 3)]),
            Err(Error::WeightsAboveTotal)
        );
        // The epochs are the caller's: with 4 slots an epoch, slot 10 is in
        // epoch 2, its votes may come through epoch 3 (slot 15), and its
        // share closes at slot 16 (epoch 4), not 24.
        let four = VoteWindow { inclusion_epochs: 2, epoch: &|s| s / 4 };
        assert!(block_end(four, &shares, 100, 15, 4, &[(10, 1u8, 1)]).is_ok());
        assert_eq!(block_end(four, &shares, 100, 16, 4, &[(10, 1u8, 1)]), Err(Error::VoteOutsideWindow));
        assert!(!block_end::<u8>(four, &shares, 100, 16, 4, &[]).unwrap().shares.contains_key(&10));
        // One block's votes for a slot weigh at most its committees, even
        // when the floors would let the credits through: 1 unit, W 4,
        // weights 3 and 3 pay 0 and 0.
        let mut one = BTreeMap::new();
        one.insert(10, FeeShare::new(1, 4, 0).unwrap());
        assert_eq!(block_end(v1(), &one, 1, 11, 4, &[(10, 1u8, 3), (10, 2, 3)]), Err(Error::WeightsAboveTotal));
        assert!(block_end(v1(), &one, 1, 11, 4, &[(10, 1u8, 3), (10, 2, 1)]).is_ok());
    }

    #[test]
    fn no_vote_for_slot_0_and_the_slot_weight() {
        // Slot 0 is the anchor's: its window would still be open at slot 1
        // (epoch 0), but no committee holds it, so a block that includes a
        // vote for it is invalid, wherever the vote stands (0x0414).
        let none = BTreeMap::new();
        assert!(v1().includable(0, 1));
        assert_eq!(block_end(v1(), &none, 0, 1, 4, &[(0, 1u8, 1)]), Err(Error::VoteSlotZero));
        let mut shares = BTreeMap::new();
        shares.insert(1, FeeShare::new(0, 4, 0).unwrap());
        assert_eq!(block_end(v1(), &shares, 0, 2, 4, &[(1, 1u8, 1), (0, 2, 1)]), Err(Error::VoteSlotZero));
        assert!(block_end(v1(), &shares, 0, 2, 4, &[(1, 1u8, 1)]).is_ok());
        // W_s is at most the roster's W, a uint64, the weight the slot's
        // FeeShare opens with.
        let end = block_end::<u8>(v1(), &none, 0, 1, MAX_SLOT_WEIGHT, &[]).unwrap();
        assert_eq!(end.shares[&1].total_weight(), MAX_SLOT_WEIGHT);
        assert_eq!(block_end::<u8>(v1(), &none, 0, 1, MAX_SLOT_WEIGHT + 1, &[]), Err(Error::SlotWeight));
        // Slot processing adds W_s to T_v under the same bound: 86,400
        // slots at the bound fit, as 7.2 says.
        assert_eq!(add_slot_weight(5, MAX_SLOT_WEIGHT), Ok(MAX_SLOT_WEIGHT + 5));
        assert_eq!(add_slot_weight(0, MAX_SLOT_WEIGHT + 1), Err(Error::SlotWeight));
        let day = (0..86_400).try_fold(0u128, |t, _| add_slot_weight(t, MAX_SLOT_WEIGHT));
        assert_eq!(day, Ok(86_400 * MAX_SLOT_WEIGHT));
        assert_eq!(add_slot_weight(u128::MAX, 1), Err(Error::Overflow));
    }
}
