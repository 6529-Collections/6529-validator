//! The daily REWARD_AND_FEE_SETTLE in memory: every bucket's step and the
//! forfeit pool's, in the award vesting specification's order (§4, §6),
//! with the budget split in CHAIN-SPEC section 7.
//!
//! **Execution uses `daily`,** CHAIN-SPEC section 7 over its records: the
//! settle's start stores one cut per split in SettleCursor, and each
//! bucket's share is computed from the stored cut when its unit runs, so
//! execution is a pure function of the parent state. `SettleRun` holds the
//! shares in memory instead; it stays for the ledger vectors' format
//! (`settle` with `chunk`, SETTLE_CHUNK) and its replayers, here, in
//! `reference/ledger.py` and the Lean lane's, until that format moves to
//! section 7's records. Since the Lean lane's draft A both walk in the
//! same order. They give the same numbers under one vesting rule set, with
//! nothing credited between chunks, wherever no key bucket folds or a fold
//! is the one this format knows (`tests/settle_parity.rs`, which says where
//! they differ).
//!
//! The fold is CHAIN-SPEC 7.5's (the draft rules lines
//! 47426-47431 and 47464-47468; draft B's rule, which `daily::unit_kind` and
//! `daily::fold` run), as the ledger format gives it since the Lean lane's
//! draft C: a bucket that folds names the bucket it folds into,
//! `Bucket::fold_to`. A key bucket folds once its account's authorization no
//! longer names its key and its `lastDay` is below the day. An own bucket
//! folds when its payout reaches another account, into that account's own
//! bucket. A step 2 or 3 incident forfeits the folding bucket's `U` first
//! (7.4, lines 46812-46813), so the forfeit shows in
//! FORFEIT_POOL alone, not in the receiving bucket's record (7.6, lines
//! 48123-48126); its `U` and fees then move to the bucket it folds
//! into, which the walk reaches later and settles that day, and it writes no
//! record. Which account names a key, and where a payout reaches, are the
//! caller's to know (`daily::fold_into`): the settle takes the destination as
//! given and checks that the walk reaches it later, and that an own bucket
//! folds exactly when its payout reaches another account
//! (`Error::FoldTarget`).
//!
//! An account's income is kept in buckets (P61 §1.11): the account's own,
//! and one for each validator key with a payout route of its own (holder
//! `H("6529.KeyBucket.v1", account, keyId)`). Awards are earned by keys.
//!
//! 1. The forfeit pool returns `Q = release(P)`; `P` keeps `P - Q`.
//! 2. The day's issuance `D`, cut to what the supply cap leaves, and `Q`
//!    are each split into a proposers' half, `floor(x * proposerShareBps /
//!    10,000)`, and a voters' half, the rest. Each half is split by largest
//!    remainders (`awards::split_largest_remainder`) with every validator
//!    key a recipient:
//!    the proposers' half by the blocks each key produced against the day's
//!    slots, the voters' half by the weight of each key's votes first
//!    included against the weight of every slot's committees. Ties go by
//!    keyId ascending, and the absent weight is one more recipient, last.
//!    The absent recipient's share of `D` is not issued ("unproduced slots
//!    and missing votes issue nothing"); its share of `Q` goes back to `P`.
//!    Each key's award goes to its bucket.
//! 3. Each bucket in the settle's walk (the Lean ledger format's since the
//!    Lean lane's draft A, in CHAIN-SPEC 7.5's order): the accounts in
//!    their list's order, each account's key buckets in its list's order
//!    and then its own bucket, last. A bucket that folds (above) forfeits
//!    first under a step 2 or 3 incident, moves its `U` and accrued fees to
//!    the bucket it folds into, which settles them that day, and writes no
//!    record. Any other bucket: forfeiture (steps 2 and 3, to `P`),
//!    release, its accrued fees, its award (`vesting::settle_account`).
//!
//! **The settle in chunks** (P61 §5.1, "Settled for sections 5 to 7"). A
//! day's settle can run in chunks across blocks. `settle_due` is the moment
//! it becomes due: it runs every check below, takes `Q = release(P)` from
//! `P` as it is then, before any forfeit enters it, and fixes each bucket's
//! shares of the issuance and of `Q` (steps 1 and 2). It moves nothing.
//! `settle_chunk` then settles the next buckets in order, each with its `U`
//! and accrued fees as the chunk finds them and its two shares as its award
//! (step 3). A chunk issues its buckets' issuance shares and adds its
//! forfeits less its buckets' `Q` shares to `P`; the share of `Q` no key
//! earned never leaves `P`. A fee credited to a bucket before its chunk is
//! in its day, and one credited after waits for the next day's settle. The
//! chunk that settles the last bucket ends the settle. `settle_day` is one
//! chunk with nothing between, which the Lean model proves equal to the
//! one-step settle (`settle_in_one_chunk`); a property test here checks the
//! same against the one-step arithmetic.
//!
//! `proposerShareBps` is a schedule value, and each half is a weight
//! against a total, so the rule that fills the proposers' half can change
//! without touching this crate, the settle's body or the vectors. Under
//! rule version 1 a key's proposer weight is the blocks it produced and the
//! total is the day's slots. An alternative pays
//! the proposers' half per block in proportion to the vote weight
//! each block includes: the weight becomes the vote weight a key's blocks
//! included and the total the weight of every slot's committees. Only the
//! caller's sums change (`the_proposer_half_by_included_weight` runs it).
//!
//! An incident taking effect this cycle, at any step, excludes the whole
//! account (vesting spec §4 step 4): every bucket names its account, the
//! caller marks every bucket of the account with the step, every key of a
//! marked bucket counts as absent, and steps 2 and 3 forfeit every bucket.
//! Accrued fees are still credited. The settle checks the marking itself:
//! buckets of one account with different steps are refused
//! (`Error::IncidentMismatch`) before anything else, as the Lean model
//! refuses them.
//!
//! The settle is step 1's system work in a block (P61 §5.1), before the
//! block's transactions and its block end. The caller lists every bucket
//! with an unvested balance, accrued fees or a key with weight, and no
//! other, so releases go on after an account stops validating (D172). A
//! bucket's FEE_ACCRUAL is zero once its own chunk has run; what reaches it
//! after that, in the same block or a later one, is the next cycle's.
//! The caller then writes back, for each bucket: UNVESTED (kind 3) to the
//! record's `unvested`, FEE_ACCRUAL (kind 4) to zero, `released + fees`
//! routed (§1.11) or credited to the account, and the DailyRecord;
//! FORFEIT_POOL (kind 11) to `forfeit_pool`; and `issued` added to the
//! issued total.
//!
//! Where the credits go is the caller's: this crate never reads a binding.
//! chain-exec credits each recipient as P61 §1.10 credits a transfer, so a
//! bound address's releases and fees reach its principal, a proven
//! address's its own balance. The ledger vectors' replayers do the same
//! with the `rewardTo` each bucket names. When the settle becomes due, the
//! caller also proves each unbound address it pays (writes its
//! Receivable), as the Lean model's settle does. The settle proves
//! the reward addresses it pays. The proof
//! really comes from P61 section 8, whose validator authorization proves
//! every address it names, so a credit to a `rewardTo` never pends under
//! §1.10; proving at due, as Lean does, gives the same result.

use std::collections::{BTreeMap, BTreeSet};

use crate::arith::mul_div;
use crate::awards::split_largest_remainder;
use crate::vesting::{DayInput, DayRecord, IncidentStep, Vesting};
use crate::{Error, SUPPLY_CAP};

/// The system accounts the settle and the block's end move value through,
/// as `SystemAccount(name)` (P31 §2.8) with holder kind 11.
pub const FORFEIT_POOL: &str = "FORFEIT_POOL";
pub const FEE_POOL: &str = "FEE_POOL";

/// One bucket in the day's settle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bucket<B> {
    /// The bucket's holder: the account, or a key's bucket.
    pub id: B,
    /// The account it belongs to: `id` for the account's own bucket.
    pub account: B,
    /// The validator key whose bucket it is, `None` for the account's own.
    /// The own bucket's `id` is its account, a key's is not.
    pub key_id: Option<B>,
    /// A key bucket's `lastDay` (7.3): the last day its key earned weight,
    /// or the day of the credit that enrolled it. A key bucket folds only
    /// when it is below the settle's cycle. 0 for the own bucket.
    pub last_day: u32,
    /// Its UNVESTED balance `U`.
    pub unvested: u128,
    /// Its FEE_ACCRUAL balance, `Phi`: fee shares and tips.
    pub fees: u128,
    /// An incident of its account taking effect this cycle: the same on
    /// every bucket of the account.
    pub incident: Option<IncidentStep>,
    /// The bucket it folds into (7.5), `None` for one that does not fold:
    /// for a key bucket whose account no longer names its key, the key's
    /// bucket under the account that names it or its account's own bucket;
    /// for an own bucket whose payout reaches another account, that
    /// account's own bucket. A key bucket folds only when its `lastDay` is
    /// below the cycle, and a bucket never folds into itself
    /// (`Bucket::folds`).
    pub fold_to: Option<B>,
    /// For an own bucket, the account its payout reaches when that is
    /// another (5.7: a bound address's principal, a MERGING or MERGED
    /// principal's `mergedInto`), so it folds; `None` when it reaches its
    /// own account, and for a key bucket.
    pub reaches: Option<B>,
}

impl<B: PartialEq> Bucket<B> {
    /// Whether its unit folds on day `cycle` (7.5): it names a bucket other
    /// than itself to fold into, and it is an own bucket or a key bucket
    /// whose `lastDay` is below the day. A key bucket whose key earned
    /// weight on the day settles it, so it does not fold.
    pub fn folds(&self, cycle: u32) -> bool {
        self.fold_to.as_ref().is_some_and(|t| *t != self.id) && (self.key_id.is_none() || self.last_day < cycle)
    }
}

/// One validator key's weights for the day, and the bucket its award goes
/// to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key<K, B> {
    pub id: K,
    pub bucket: B,
    /// Under rule version 1, the blocks it produced in the day's slots.
    pub proposer_weight: u128,
    /// The weight of its votes for the day's slots that blocks first
    /// included, summed over the slots.
    pub voter_weight: u128,
}

/// The day's inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Day<'a, K, B> {
    /// The TDH cycle `N`.
    pub cycle: u32,
    /// The day's issuance by the award schedule, before the cap.
    pub issuance: u128,
    /// The currency's issued total before the day: $fake6529's before
    /// the switch, $6529's from day S (3.6, 7.1).
    pub issued_total: u128,
    /// The forfeit pool `P`.
    pub forfeit_pool: u128,
    /// `proposerShareBps` (P61 0x0903), at most 10,000.
    pub proposer_share_bps: u16,
    /// The proposers' half's total: under rule version 1, the day's slots.
    pub proposer_total: u128,
    /// The weight of every slot's committees, summed over the day's slots.
    pub voter_total: u128,
    /// The settle's walk: account by account, each account's key buckets
    /// and then its own bucket, last.
    pub buckets: &'a [Bucket<B>],
    /// Strictly ascending by keyId; each in its own key bucket, one that
    /// does not fold.
    pub keys: &'a [Key<K, B>],
    /// `vestDivisor` and `vestDust` (`Vesting::V1` in rule version 1).
    pub vesting: Vesting,
}

/// A bucket that folded (7.5): a step 2 or 3 incident forfeited its `U`
/// first, to `P`; then its `U` left and its accrued fees moved to the
/// bucket it folds into, which settles them, and it writes no record. The
/// caller moves the balances: the bucket's go to 0 and `into`'s gain
/// `unvested` and `fees`; the forfeit is in the chunk's `forfeit_pool`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fold<B> {
    pub bucket: B,
    /// The bucket it folds into, `Bucket::fold_to`.
    pub into: B,
    /// The `U` that moved, after the forfeit.
    pub unvested: u128,
    pub fees: u128,
    /// The forfeit taken first, to `P`.
    pub forfeited: u128,
}

/// The day's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settled<B> {
    /// One record per bucket settled, in the walk's order.
    pub records: Vec<(B, DayRecord)>,
    /// The buckets that folded, in the walk's order.
    pub folds: Vec<Fold<B>>,
    /// `P` after the day.
    pub forfeit_pool: u128,
    /// New tokens, to add to the issued total.
    pub issued: u128,
}

/// `x` cut into the proposers' half and the voters' half.
fn halves(x: u128, bps: u16) -> Result<(u128, u128), Error> {
    let p = mul_div(x, bps.into(), 10_000).ok_or(Error::Overflow)?;
    Ok((p, x - p))
}

/// The incident rule's own check: every bucket of one account carries the
/// same step, else `Error::IncidentMismatch`. `settle_day` runs it first; a
/// caller with checks of its own between the buckets' and the settle's,
/// as the ledger vectors' replayers have, runs it in their place.
pub fn check_incidents<B: Ord>(buckets: &[Bucket<B>]) -> Result<(), Error> {
    let mut step: BTreeMap<&B, Option<IncidentStep>> = BTreeMap::new();
    for b in buckets {
        if *step.entry(&b.account).or_insert(b.incident) != b.incident {
            return Err(Error::IncidentMismatch);
        }
    }
    Ok(())
}

/// That each fold of the day's walk is one 7.5 makes (the reference,
/// the draft rules lines 47426-47435, 47444-47446 and 47464-47467), else
/// `Error::FoldTarget`. A bucket that folds (`Bucket::folds`) folds into a
/// bucket the walk reaches after it, and only into one of these:
/// - a key bucket (a, K) into a's own bucket, in every rule set: what K
///   earned under a stays a's, whoever names K now (vector `foldTheft`);
///   or [L] into the bucket of K under the account a binding or merge
///   links a to, the account a's payouts reach, which a's own bucket
///   names (`Bucket::reaches`);
/// - an own bucket into the own bucket of the account its payout reaches,
///   and an own bucket names a bucket to fold into exactly when its
///   payout reaches another account.
///
/// Run after `check_walk`.
pub fn check_folds<B: Ord>(buckets: &[Bucket<B>], cycle: u32) -> Result<(), Error> {
    for (i, b) in buckets.iter().enumerate() {
        if b.key_id.is_none() && b.fold_to != b.reaches {
            return Err(Error::FoldTarget);
        }
        if !b.folds(cycle) {
            continue;
        }
        let dest = buckets[i + 1..].iter().find(|x| Some(&x.id) == b.fold_to.as_ref()).ok_or(Error::FoldTarget)?;
        let own_of = |a: &B| dest.key_id.is_none() && dest.account == *a;
        let ok = match &b.key_id {
            Some(k) => {
                let link = buckets
                    .iter()
                    .find(|x| x.key_id.is_none() && x.account == b.account)
                    .and_then(|o| o.reaches.as_ref());
                own_of(&b.account) || link.is_some_and(|l| dest.account == *l && dest.key_id.as_ref() == Some(k))
            }
            None => b.reaches.as_ref().is_some_and(own_of),
        };
        if !ok {
            return Err(Error::FoldTarget);
        }
    }
    Ok(())
}

/// That the buckets are a walk (7.5), else `Error::WalkOrder`: each
/// account's buckets together, its own bucket last, and no bucket twice.
pub fn check_walk<B: Ord>(buckets: &[Bucket<B>]) -> Result<(), Error> {
    let (mut ids, mut done) = (BTreeSet::new(), BTreeSet::new());
    let mut open: Option<&B> = None;
    for b in buckets {
        if !ids.insert(&b.id) || done.contains(&b.account) || open.is_some_and(|a| *a != b.account) {
            return Err(Error::WalkOrder);
        }
        open = Some(&b.account);
        if b.key_id.is_none() {
            done.insert(&b.account);
            open = None;
        }
    }
    match open {
        Some(_) => Err(Error::WalkOrder),
        None => Ok(()),
    }
}

/// One bucket of a settle under way, with its shares fixed when the settle
/// became due.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share<B> {
    pub bucket: B,
    /// Its account.
    pub account: B,
    /// The account's own bucket, which the walk reaches last.
    pub own: bool,
    /// Where its unit folds, `None` when it settles (`Bucket::folds`).
    pub fold_to: Option<B>,
    /// An incident of its account taking effect this cycle.
    pub incident: Option<IncidentStep>,
    /// Its keys' shares of the day's issuance, issued when its chunk runs.
    pub issuance: u128,
    /// Its keys' shares of `Q`, taken from `P` when its chunk runs.
    pub returned: u128,
}

/// A day's settle under way (P61 §5.1): its cycle, and the buckets not yet
/// settled, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettleRun<B> {
    pub cycle: u32,
    pub left: Vec<Share<B>>,
    /// The vesting values in force when the settle became due.
    pub vesting: Vesting,
}

impl<B> SettleRun<B> {
    /// The buckets a chunk of `k` settles: the next `k`, or every one left.
    pub fn next(&self, k: usize) -> &[Share<B>] {
        &self.left[..k.min(self.left.len())]
    }
}

/// One chunk's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk<B> {
    /// One record per bucket the chunk settled, in order, under the
    /// settle's cycle.
    pub records: Vec<(B, DayRecord)>,
    /// The buckets the chunk folded, in order.
    pub folds: Vec<Fold<B>>,
    /// `P` after the chunk.
    pub forfeit_pool: u128,
    /// New tokens, to add to the issued total.
    pub issued: u128,
    /// The settle still under way; `None` once the chunk settled the last
    /// bucket.
    pub rest: Option<SettleRun<B>>,
}

/// The day's settle becomes due (P61 §5.1). Refused, with nothing changed,
/// in this order: buckets of one account carry different incident steps;
/// the share is above 10,000; a bucket's key disagrees with its holder
/// (`InvalidRecord`: an own bucket held by another than its account, or a
/// key's held by the account); the buckets are not a walk (`WalkOrder`);
/// a fold is not one 7.5 makes (`FoldTarget`, `check_folds`); the keys are
/// not strictly ascending; key by key, a key's bucket is not
/// a listed bucket of that key with `lastDay` at least the cycle
/// (`UnknownBucket`), or a key has no weight (`NothingToSettle`); either
/// half's weights add up to more than its total; or a sum passes u128. A
/// settle with no bucket and no key is accepted.
///
/// `Q = release(P)` is taken from `day.forfeit_pool`, and the day's
/// issuance, cut to what the supply cap leaves, and `Q` are split as the
/// module's docs say. Each bucket's two shares are fixed here; nothing
/// moves until its chunk runs.
pub fn settle_due<K: Ord + Clone + PartialEq<B>, B: Ord + Clone>(day: &Day<'_, K, B>) -> Result<SettleRun<B>, Error> {
    let (buckets, keys) = (day.buckets, day.keys);
    check_incidents(buckets)?;
    if day.proposer_share_bps > 10_000 {
        return Err(Error::InvalidShare);
    }
    if buckets.iter().any(|b| b.key_id.is_none() != (b.id == b.account)) {
        return Err(Error::InvalidRecord);
    }
    check_walk(buckets)?;
    check_folds(buckets, day.cycle)?;
    if !keys.windows(2).all(|w| w[0].id < w[1].id) {
        return Err(Error::NotAscending);
    }
    let index: BTreeMap<&B, &Bucket<B>> = buckets.iter().map(|b| (&b.id, b)).collect();
    for k in keys {
        // Its own key bucket, dated to the day: never the own bucket, and
        // never one that folds.
        let ok = index
            .get(&k.bucket)
            .is_some_and(|b| b.key_id.as_ref().is_some_and(|key| k.id == *key) && b.last_day >= day.cycle);
        if !ok {
            return Err(Error::UnknownBucket);
        }
        if k.proposer_weight == 0 && k.voter_weight == 0 {
            return Err(Error::NothingToSettle);
        }
    }
    let proposer = |k: &Key<K, B>| k.proposer_weight;
    let voter = |k: &Key<K, B>| k.voter_weight;
    for (total, f) in [(day.proposer_total, &proposer as &dyn Fn(&Key<K, B>) -> u128), (day.voter_total, &voter)] {
        // A sum past u128 is past any total too: WeightsAboveTotal, as the
        // Lean model, which counts in naturals, gives it.
        match keys.iter().try_fold(0u128, |s, k| s.checked_add(f(k))) {
            Some(listed) if listed <= total => {}
            _ => return Err(Error::WeightsAboveTotal),
        }
    }
    // 1. Q, from P as it is now, before any forfeit enters it.
    let q = day.vesting.release(day.forfeit_pool);
    // 2. The budget's two halves, by the weights of the keys whose account
    //    has no incident, each key's shares to its bucket.
    let issuance = day.issuance.min(SUPPLY_CAP.saturating_sub(day.issued_total));
    let (d_p, d_v) = halves(issuance, day.proposer_share_bps)?;
    let (q_p, q_v) = halves(q, day.proposer_share_bps)?;
    let earning: Vec<&Key<K, B>> = keys.iter().filter(|k| index[&k.bucket].incident.is_none()).collect();
    let by =
        |f: &dyn Fn(&Key<K, B>) -> u128| -> Vec<(K, u128)> { earning.iter().map(|k| (k.id.clone(), f(k))).collect() };
    let bucket_of: BTreeMap<&K, &B> = keys.iter().map(|k| (&k.id, &k.bucket)).collect();
    let mut issue: BTreeMap<&B, u128> = BTreeMap::new();
    let mut returned: BTreeMap<&B, u128> = BTreeMap::new();
    for (d, q, weights, total) in
        [(d_p, q_p, by(&proposer), day.proposer_total), (d_v, q_v, by(&voter), day.voter_total)]
    {
        for (amount, to) in [(d, &mut issue), (q, &mut returned)] {
            for (key, v) in split_largest_remainder(amount, &weights, total)?.shares {
                let e = to.entry(bucket_of[&key]).or_insert(0);
                *e = e.checked_add(v).ok_or(Error::Overflow)?;
            }
        }
    }
    let share = |m: &BTreeMap<&B, u128>, b: &B| m.get(b).copied().unwrap_or(0);
    let left = buckets
        .iter()
        .map(|b| Share {
            bucket: b.id.clone(),
            account: b.account.clone(),
            own: b.key_id.is_none(),
            fold_to: if b.folds(day.cycle) { b.fold_to.clone() } else { None },
            incident: b.incident,
            issuance: share(&issue, &b.id),
            returned: share(&returned, &b.id),
        })
        .collect();
    Ok(SettleRun { cycle: day.cycle, left, vesting: day.vesting })
}

/// One chunk of the settle under way: the next `k` buckets, or every one
/// left (P61 §5.1). `found` is what the chunk finds of each of them, in
/// `run.next(k)`'s order: its `U` and its accrued fees. `forfeit_pool` and
/// `issued_total` are `P` and the issued total before the chunk.
///
/// Refused, with nothing changed: `k` is 0 (`EmptyChunk`); `P` does not
/// hold the chunk's shares of `Q`, or its issuance would pass the supply
/// cap (`ChunkUnbacked`); `found` does not match the chunk's buckets
/// (`ChunkMismatch`); or a sum passes u128. A run from `settle_due` is
/// never unbacked: its `Q` shares add up to at most `Q`, which leaves `P`
/// only through them, and its issuance was cut at the cap.
///
/// A bucket that folds forfeits first under a step 2 or 3 incident, its
/// forfeit to `P`, then moves its `U` and fees to the bucket it folds into
/// and writes no record (`Chunk::folds`); the caller moves the balances.
/// A bucket settles, or folds on, what it finds and what this chunk
/// folded into it; what an earlier chunk folded, the caller has moved, so
/// it finds that. Each other bucket's day runs with its two shares as its
/// award, and its forfeit enters `P`. Then the chunk's shares of `Q` leave
/// `P`.
pub fn settle_chunk<B: Ord + Clone>(
    run: &SettleRun<B>,
    k: usize,
    found: &[(u128, u128)],
    forfeit_pool: u128,
    issued_total: u128,
) -> Result<Chunk<B>, Error> {
    if k == 0 {
        return Err(Error::EmptyChunk);
    }
    let next = run.next(k);
    let sum = |f: fn(&Share<B>) -> u128| next.iter().try_fold(0u128, |t, x| t.checked_add(f(x))).ok_or(Error::Overflow);
    let (issued, returned) = (sum(|x| x.issuance)?, sum(|x| x.returned)?);
    if returned > forfeit_pool || issued_total.checked_add(issued).is_none_or(|t| t > SUPPLY_CAP) {
        return Err(Error::ChunkUnbacked);
    }
    if found.len() != next.len() {
        return Err(Error::ChunkMismatch);
    }
    let mut pool = forfeit_pool;
    let mut records = Vec::with_capacity(next.len());
    let mut folds = Vec::new();
    let mut folded: BTreeMap<&B, (u128, u128)> = BTreeMap::new();
    for (x, &(unvested, fees)) in next.iter().zip(found) {
        // What this chunk folded into it, which the walk reaches after the
        // bucket that folded.
        let (unvested, fees) = match folded.remove(&x.bucket) {
            Some((u, f)) => {
                (unvested.checked_add(u).ok_or(Error::Overflow)?, fees.checked_add(f).ok_or(Error::Overflow)?)
            }
            None => (unvested, fees),
        };
        if let Some(into) = &x.fold_to {
            // 7.5's fold: a step 2 or 3 incident forfeits `U` first, to `P`
            // alone; the rest moves.
            let forfeited = if x.incident.is_some_and(IncidentStep::forfeits) { unvested } else { 0 };
            pool = pool.checked_add(forfeited).ok_or(Error::Overflow)?;
            let moved = unvested - forfeited;
            let f = folded.entry(into).or_insert((0, 0));
            *f = (f.0.checked_add(moved).ok_or(Error::Overflow)?, f.1.checked_add(fees).ok_or(Error::Overflow)?);
            folds.push(Fold { bucket: x.bucket.clone(), into: into.clone(), unvested: moved, fees, forfeited });
            continue;
        }
        let award = x.issuance.checked_add(x.returned).ok_or(Error::Overflow)?;
        let r = run.vesting.settle_account(run.cycle, unvested, DayInput { award, fees, incident: x.incident })?;
        pool = pool.checked_add(r.forfeited).ok_or(Error::Overflow)?;
        records.push((x.bucket.clone(), r));
    }
    let rest = (next.len() < run.left.len()).then(|| SettleRun {
        cycle: run.cycle,
        left: run.left[next.len()..].to_vec(),
        vesting: run.vesting,
    });
    Ok(Chunk { records, folds, forfeit_pool: pool - returned, issued, rest })
}

/// Runs the day in one chunk: `settle_due`, then `settle_chunk` over every
/// bucket with nothing between. Refused for `settle_due`'s reasons, in its
/// order; the chunk itself is never refused.
pub fn settle_day<K: Ord + Clone + PartialEq<B>, B: Ord + Clone>(day: &Day<'_, K, B>) -> Result<Settled<B>, Error> {
    let run = settle_due(day)?;
    let found: Vec<(u128, u128)> = day.buckets.iter().map(|b| (b.unvested, b.fees)).collect();
    let all = settle_chunk(&run, found.len().max(1), &found, day.forfeit_pool, day.issued_total)?;
    debug_assert!(all.rest.is_none());
    Ok(Settled { records: all.records, folds: all.folds, forfeit_pool: all.forfeit_pool, issued: all.issued })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::awards::split_day;
    use crate::vesting::{settle_account, settle_pool, DUST};
    use proptest::prelude::*;

    /// The day these tests settle, and the `lastDay` of a key bucket that
    /// does not fold.
    const N: u32 = 7;

    /// The one-step settle as this crate ran it before the settle in
    /// chunks: `Q` leaves `P`, both halves split by `split_day`, the
    /// absent share of `Q` back to `P`, then the walk: each folding
    /// bucket's forfeit to `P` and its balances into the bucket it names,
    /// each other bucket's day. The property tests check `settle_day`, and
    /// any chunking with nothing between, against it.
    fn one_step<K: Ord + Clone + PartialEq<B>, B: Ord + Clone>(day: &Day<'_, K, B>) -> Result<Settled<B>, Error> {
        settle_due(day)?;
        let (buckets, keys) = (day.buckets, day.keys);
        let index: BTreeMap<&B, &Bucket<B>> = buckets.iter().map(|b| (&b.id, b)).collect();
        let (q, mut pool) = settle_pool(day.forfeit_pool);
        let issuance = day.issuance.min(SUPPLY_CAP.saturating_sub(day.issued_total));
        let (d_p, d_v) = halves(issuance, day.proposer_share_bps)?;
        let (q_p, q_v) = halves(q, day.proposer_share_bps)?;
        let earning: Vec<&Key<K, B>> = keys.iter().filter(|k| index[&k.bucket].incident.is_none()).collect();
        let by = |f: &dyn Fn(&Key<K, B>) -> u128| -> Vec<(K, u128)> {
            earning.iter().map(|k| (k.id.clone(), f(k))).collect()
        };
        let bucket_of: BTreeMap<&K, &B> = keys.iter().map(|k| (&k.id, &k.bucket)).collect();
        let mut awards: BTreeMap<B, u128> = BTreeMap::new();
        let mut issued = 0u128;
        for (d, q, weights, total) in [
            (d_p, q_p, by(&|k: &Key<K, B>| k.proposer_weight), day.proposer_total),
            (d_v, q_v, by(&|k: &Key<K, B>| k.voter_weight), day.voter_total),
        ] {
            let half = split_day(d, q, &weights, total)?;
            for (key, v) in half.awards {
                *awards.entry(bucket_of[&key].clone()).or_insert(0) += v;
            }
            issued += half.issued;
            pool += half.back_to_pool;
        }
        let (mut records, mut folds) = (Vec::new(), Vec::new());
        let mut moved: BTreeMap<B, (u128, u128)> = BTreeMap::new();
        for b in buckets {
            let (mu, mf) = moved.remove(&b.id).unwrap_or((0, 0));
            let (u, f) = (b.unvested + mu, b.fees + mf);
            if b.folds(day.cycle) {
                let into = b.fold_to.clone().unwrap();
                let forfeited = if b.incident.is_some_and(IncidentStep::forfeits) { u } else { 0 };
                pool += forfeited;
                let e = moved.entry(into.clone()).or_insert((0, 0));
                *e = (e.0 + u - forfeited, e.1 + f);
                folds.push(Fold { bucket: b.id.clone(), into, unvested: u - forfeited, fees: f, forfeited });
                continue;
            }
            let award = awards.get(&b.id).copied().unwrap_or(0);
            let r = settle_account(day.cycle, u, DayInput { award, fees: f, incident: b.incident })?;
            pool += r.forfeited;
            records.push((b.id.clone(), r));
        }
        Ok(Settled { records, folds, forfeit_pool: pool, issued })
    }

    /// A random walk: up to three accounts in a random order, each with up
    /// to three key buckets in a random order and its own bucket last. An
    /// own bucket may reach the next account, a binding or merge's link,
    /// and fold into its own bucket. A key bucket whose `lastDay` is below
    /// 9 folds into its account's own bucket, or, its account linked to
    /// the next, across into the next account's bucket of the same key,
    /// which comes first in that account's walk (7.5's two destinations).
    /// Up to six keys, each earning into a key bucket that does not fold;
    /// weights within the totals, any pool and issuance.
    #[allow(clippy::type_complexity)]
    fn days() -> impl Strategy<Value = (Vec<Bucket<u8>>, Vec<Key<u8, u8>>, u128, u128, u16, u128, u128)> {
        let account = (
            0u128..400 * DUST,
            0u128..1_000,
            0u8..4,
            proptest::collection::vec((0u128..400 * DUST, 0u128..1_000, 7u32..11, any::<bool>()), 0..4),
            any::<bool>(),
        );
        (
            proptest::collection::vec(account, 0..4),
            proptest::collection::vec((0u8..20, 0u128..5, 0u128..5), 0..6),
            0u128..1_000_000 * DUST,
            0u128..1_000 * DUST,
            0u16..=10_000,
            0u128..10,
            0u128..10,
        )
            .prop_map(|(accounts, ks, issuance, pool, bps, extra_p, extra_v)| {
                // Account a is 100 + a, its key buckets 10 a + j, each its
                // own key's; one incident step per account.
                let mut buckets = Vec::new();
                // Whether account a's payouts reach account a + 1.
                let link = |a: usize| a + 1 < accounts.len() && accounts[a].4;
                for (a, (u, f, step, keyed, _)) in accounts.iter().enumerate() {
                    let account = 100 + a as u8;
                    let incident = IncidentStep::from_u8(*step);
                    // Account a - 1's key buckets that fold across into
                    // this account's bucket of their key, 50 + the key:
                    // dated to the day, earning nothing.
                    if a > 0 && link(a - 1) {
                        for (j, x) in accounts[a - 1].3.iter().enumerate() {
                            if x.2 < 9 && x.3 {
                                let key = 10 * (a - 1) as u8 + j as u8;
                                buckets.push(Bucket {
                                    id: 50 + key,
                                    account,
                                    key_id: Some(key),
                                    last_day: 9,
                                    unvested: 0,
                                    fees: 0,
                                    incident,
                                    fold_to: None,
                                    reaches: None,
                                });
                            }
                        }
                    }
                    for (j, (u, f, last_day, across)) in keyed.iter().enumerate() {
                        let id = 10 * a as u8 + j as u8;
                        let fold_to = if *across && link(a) { 50 + id } else { account };
                        buckets.push(Bucket {
                            id,
                            account,
                            key_id: Some(id),
                            last_day: *last_day,
                            unvested: *u,
                            fees: *f,
                            incident,
                            fold_to: (*last_day < 9).then_some(fold_to),
                            reaches: None,
                        });
                    }
                    let reaches = link(a).then_some(account + 1);
                    buckets.push(Bucket {
                        id: account,
                        account,
                        key_id: None,
                        last_day: 0,
                        unvested: *u,
                        fees: *f,
                        incident,
                        fold_to: reaches,
                        reaches,
                    });
                }
                // A key earns in its own bucket of its own account, not in
                // the bucket a fold across receives into.
                let earning: Vec<u8> = buckets
                    .iter()
                    .filter(|b| b.key_id.is_some() && b.last_day >= 9 && b.id < 50)
                    .map(|b| b.id)
                    .collect();
                let mut keys: Vec<Key<u8, u8>> = Vec::new();
                if !earning.is_empty() {
                    let mut used = BTreeSet::new();
                    for (i, p, v) in ks {
                        let id = earning[usize::from(i) % earning.len()];
                        if (p > 0 || v > 0) && used.insert(id) {
                            keys.push(Key { id, bucket: id, proposer_weight: p, voter_weight: v });
                        }
                    }
                }
                keys.sort_by_key(|k| k.id);
                let (p_total, v_total) = (
                    keys.iter().map(|k| k.proposer_weight).sum::<u128>() + extra_p,
                    keys.iter().map(|k| k.voter_weight).sum::<u128>() + extra_v,
                );
                (buckets, keys, issuance, pool, bps, p_total, v_total)
            })
    }

    proptest! {
        /// `settle_day`, one chunk with nothing between, is the one-step
        /// settle; so is the same day in chunks of any sizes, with nothing
        /// between them but the folds the caller moves.
        #[test]
        fn chunks_with_nothing_between_are_the_one_step_settle(
            (buckets, keys, issuance, pool, bps, p_total, v_total) in days(),
            issued_total in prop_oneof![Just(0u128), Just(SUPPLY_CAP - 1_000 * DUST), Just(SUPPLY_CAP)],
            sizes in proptest::collection::vec(1usize..4, 6),
        ) {
            let day = Day {
                vesting: Vesting::V1,
                cycle: 9,
                issuance,
                issued_total,
                forfeit_pool: pool,
                proposer_share_bps: bps,
                proposer_total: p_total,
                voter_total: v_total,
                buckets: &buckets,
                keys: &keys,
            };
            let want = one_step(&day);
            prop_assert_eq!(settle_day(&day), want.clone());
            let Ok(want) = want else { return Ok(()) };
            let mut run = Some(settle_due(&day).unwrap());
            let mut balances: BTreeMap<u8, (u128, u128)> = buckets.iter().map(|b| (b.id, (b.unvested, b.fees))).collect();
            let (mut pool, mut issued, mut records, mut folds) = (pool, 0u128, Vec::new(), Vec::new());
            for k in sizes.iter().cycle() {
                let Some(r) = run.take() else { break };
                let found: Vec<(u128, u128)> = r.next(*k).iter().map(|x| balances[&x.bucket]).collect();
                let c = settle_chunk(&r, *k, &found, pool, issued_total + issued).unwrap();
                // The caller moves each fold into the own bucket; one the
                // chunk settled is set from its record after.
                for f in &c.folds {
                    balances.insert(f.bucket, (0, 0));
                    let own = balances.get_mut(&f.into).unwrap();
                    *own = (own.0 + f.unvested, own.1 + f.fees);
                }
                for (id, rec) in &c.records {
                    balances.insert(*id, (rec.unvested, 0));
                }
                pool = c.forfeit_pool;
                issued += c.issued;
                records.extend(c.records);
                folds.extend(c.folds);
                run = c.rest;
            }
            prop_assert_eq!(records, want.records);
            prop_assert_eq!(folds, want.folds);
            prop_assert_eq!((pool, issued), (want.forfeit_pool, want.issued));
        }
    }

    /// Account `a`'s own bucket, holding `unvested` and `fees`.
    fn own(a: u8, unvested: u128, fees: u128) -> Bucket<u8> {
        Bucket {
            id: a,
            account: a,
            key_id: None,
            last_day: 0,
            unvested,
            fees,
            incident: None,
            fold_to: None,
            reaches: None,
        }
    }

    /// Key `k`'s bucket of account `a`, holder `k`, dated to day N.
    fn kb(k: u8, a: u8, unvested: u128, fees: u128) -> Bucket<u8> {
        Bucket {
            id: k,
            account: a,
            key_id: Some(k),
            last_day: N,
            unvested,
            fees,
            incident: None,
            fold_to: None,
            reaches: None,
        }
    }

    /// Key `k`'s bucket of account `a` that folds into `into`: its key no
    /// longer named and its `lastDay` the day before N.
    fn folding(k: u8, a: u8, unvested: u128, fees: u128, into: u8) -> Bucket<u8> {
        Bucket { last_day: N - 1, fold_to: Some(into), ..kb(k, a, unvested, fees) }
    }

    /// A key with voter weight only, in bucket `bucket`.
    fn key(id: u8, bucket: u8, weight: u128) -> Key<u8, u8> {
        Key { id, bucket, proposer_weight: 0, voter_weight: weight }
    }

    /// A day N whose whole budget goes to voters.
    fn day(
        buckets: &[Bucket<u8>],
        keys: &[Key<u8, u8>],
        issuance: u128,
        pool: u128,
        total: u128,
    ) -> Result<Settled<u8>, Error> {
        settle_day(&Day {
            vesting: Vesting::V1,
            cycle: N,
            issuance,
            issued_total: 0,
            forfeit_pool: pool,
            proposer_share_bps: 0,
            proposer_total: 0,
            voter_total: total,
            buckets,
            keys,
        })
    }

    /// Account 1 with key 11's bucket, and account 2 with key 21's.
    fn two_accounts() -> [Bucket<u8>; 4] {
        [kb(11, 1, 0, 0), own(1, 0, 0), kb(21, 2, 0, 0), own(2, 0, 0)]
    }

    #[test]
    fn q_is_fixed_when_the_settle_becomes_due() {
        // P = 91 coins: Q = 1 coin, fixed at due. Account 1's step-2
        // forfeit of 182 coins enters P in the first chunk; the third chunk
        // still pays key 21's bucket half of Q (the other half is key 11's,
        // excluded, so it stays in P).
        let mut b = [kb(11, 1, 182 * DUST, 0), own(1, 0, 0), kb(21, 2, 91 * DUST, 0), own(2, 0, 0)];
        for x in &mut b[..2] {
            x.incident = Some(IncidentStep::Two);
        }
        let both = |id| Key { id, bucket: id, proposer_weight: 1, voter_weight: 1 };
        let keys = [both(11u8), both(21)];
        let day = Day {
            vesting: Vesting::V1,
            cycle: N,
            issuance: 0,
            issued_total: 0,
            forfeit_pool: 91 * DUST,
            proposer_share_bps: 5_000,
            proposer_total: 2,
            voter_total: 2,
            buckets: &b,
            keys: &keys,
        };
        let run = settle_due(&day).unwrap();
        let shares: Vec<(u128, u128)> = run.left.iter().map(|x| (x.issuance, x.returned)).collect();
        assert_eq!(shares, [(0, 0), (0, 0), (0, DUST / 2), (0, 0)]);
        let c1 = settle_chunk(&run, 1, &[(182 * DUST, 0)], 91 * DUST, 0).unwrap();
        assert_eq!((c1.records[0].1.forfeited, c1.forfeit_pool), (182 * DUST, 273 * DUST));
        let c2 = settle_chunk(&c1.rest.unwrap(), 1, &[(0, 0)], c1.forfeit_pool, 0).unwrap();
        let rest = c2.rest.unwrap();
        assert_eq!(rest.left.len(), 2);
        let c3 = settle_chunk(&rest, 5, &[(91 * DUST, 0), (0, 0)], c2.forfeit_pool, 0).unwrap();
        assert_eq!(
            c3.records[0].1,
            DayRecord {
                cycle: N,
                award: DUST / 2,
                released: DUST,
                fees: 0,
                forfeited: 0,
                unvested: 90 * DUST + DUST / 2
            }
        );
        assert_eq!((c3.forfeit_pool, c3.rest), (272 * DUST + DUST / 2, None));
    }

    #[test]
    fn a_chunk_finds_its_buckets_as_they_are() {
        // Account 2's own bucket's fees grow by 5 between the chunks: its
        // day has them.
        let b = [own(1, 0, 3), own(2, 0, 4)];
        let day = Day {
            vesting: Vesting::V1,
            cycle: N,
            issuance: 0,
            issued_total: 0,
            forfeit_pool: 0,
            proposer_share_bps: 0,
            proposer_total: 0,
            voter_total: 0,
            buckets: &b,
            keys: &[] as &[Key<u8, u8>],
        };
        let run = settle_due(&day).unwrap();
        let c1 = settle_chunk(&run, 1, &[(0, 3)], 0, 0).unwrap();
        let c2 = settle_chunk(&c1.rest.unwrap(), 1, &[(0, 9)], 0, 0).unwrap();
        assert_eq!((c1.records[0].1.fees, c2.records[0].1.fees), (3, 9));
    }

    #[test]
    fn a_key_bucket_folds_where_it_names() {
        // Key 12 is no longer named and earned nothing on day N: its bucket
        // folds into account 1's own bucket, which releases the sum once;
        // it writes no record.
        let late = folding(12, 1, 91 * DUST, 7, 1);
        let s = day(&[kb(11, 1, 0, 0), late.clone(), own(1, 0, 2)], &[key(11, 11, 1)], 1_000, 0, 1).unwrap();
        assert_eq!(s.folds, [Fold { bucket: 12, into: 1, unvested: 91 * DUST, fees: 7, forfeited: 0 }]);
        assert_eq!(s.records.iter().map(|r| r.0).collect::<Vec<_>>(), [11, 1]);
        let own_day = &s.records[1].1;
        assert_eq!((own_day.released, own_day.fees, own_day.unvested), (DUST, 9, 90 * DUST));
        // Still named, with no weight for the day: it does not fold, and
        // runs the day with no award (7.5, the Lean lane's
        // settle/named-no-weight).
        let named = Bucket { fold_to: None, ..late.clone() };
        let s = day(&[named, own(1, 0, 2)], &[], 0, 0, 0).unwrap();
        assert!(s.folds.is_empty());
        assert_eq!((s.records[0].0, s.records[0].1.released, s.records[0].1.fees), (12, DUST, 7));
        // A key that earned on the day dates its bucket to it, so a bucket
        // dated to N does not fold, whatever it names.
        let earned = Bucket { last_day: N, ..late.clone() };
        assert!(day(&[earned, own(1, 0, 0)], &[], 0, 0, 0).unwrap().folds.is_empty());
        // [L] Across a link: account 1's payouts reach account 2 (a binding
        // or a merge), which names key 12, so the bucket folds into
        // account 2's bucket of key 12, holder 22, which the walk reaches
        // later and settles with what moved; account 1's own bucket folds
        // into account 2's own.
        let linked = |to: u8| Bucket { fold_to: Some(to), reaches: Some(to), ..own(1, 0, 0) };
        let theirs = Bucket { id: 22, key_id: Some(12), ..kb(22, 2, 0, 1) };
        let across = [folding(12, 1, 91 * DUST, 7, 22), linked(2), theirs.clone(), own(2, 0, 0)];
        let s = day(&across, &[], 0, 0, 0).unwrap();
        assert_eq!(s.folds.iter().map(|f| (f.bucket, f.into)).collect::<Vec<_>>(), [(12, 22), (1, 2)]);
        assert_eq!(
            s.records.iter().map(|(id, r)| (*id, r.released, r.fees)).collect::<Vec<_>>(),
            [(22, DUST, 8), (2, 0, 0)]
        );
        // With no link, another account's bucket of the key is no fold of
        // 7.5's: what K earned under account 1 stays account 1's.
        let theft = [folding(12, 1, 91 * DUST, 7, 22), own(1, 0, 0), theirs.clone(), own(2, 0, 0)];
        assert_eq!(day(&theft, &[], 0, 0, 0), Err(Error::FoldTarget), "no link");
        // Linked, but into another key's bucket of the linked account.
        let other = [folding(12, 1, 91 * DUST, 7, 23), linked(2), kb(23, 2, 0, 0), own(2, 0, 0)];
        assert_eq!(day(&other, &[], 0, 0, 0), Err(Error::FoldTarget), "another key's bucket");
        // Linked, but into the linked account's own bucket.
        let their_own = [folding(12, 1, 91 * DUST, 7, 2), linked(2), own(2, 0, 0)];
        assert_eq!(day(&their_own, &[], 0, 0, 0), Err(Error::FoldTarget), "the linked account's own bucket");
        // In chunks: the fold in one, the own bucket in the next, which
        // finds what the caller moved.
        let b = [late.clone(), own(1, 0, 2)];
        let d = Day {
            vesting: Vesting::V1,
            cycle: N,
            issuance: 0,
            issued_total: 0,
            forfeit_pool: 0,
            proposer_share_bps: 0,
            proposer_total: 0,
            voter_total: 0,
            buckets: &b,
            keys: &[] as &[Key<u8, u8>],
        };
        let run = settle_due(&d).unwrap();
        let c1 = settle_chunk(&run, 1, &[(91 * DUST, 7)], 0, 0).unwrap();
        assert!(c1.records.is_empty() && c1.folds.len() == 1);
        let c2 = settle_chunk(&c1.rest.unwrap(), 1, &[(91 * DUST, 9)], 0, 0).unwrap();
        assert_eq!((c2.records[0].1.released, c2.records[0].1.fees), (DUST, 9));
        // A step-2 incident: the fold forfeits first, so its forfeit shows
        // in P alone and the own bucket's record counts only its own (7.4,
        // 7.6).
        let mut b = [late, own(1, DUST, 0)];
        for x in &mut b {
            x.incident = Some(IncidentStep::Two);
        }
        let s = day(&b, &[], 0, 0, 0).unwrap();
        assert_eq!((s.folds[0].forfeited, s.folds[0].unvested), (91 * DUST, 0));
        assert_eq!((s.records[0].1.forfeited, s.forfeit_pool), (DUST, 92 * DUST));
    }

    #[test]
    fn a_fold_goes_where_the_walk_reaches_later() {
        // An own bucket whose payout reaches account 2 folds into its own
        // bucket, after it in the walk, with what folded into it first.
        let reach = |a: u8, to: u8| Bucket { fold_to: Some(to), reaches: Some(to), ..own(a, 5 * DUST, 1) };
        let chain = [folding(12, 1, 91 * DUST, 7, 1), reach(1, 2), own(2, 0, 0)];
        let s = day(&chain, &[], 0, 0, 0).unwrap();
        assert_eq!(
            s.folds,
            [
                Fold { bucket: 12, into: 1, unvested: 91 * DUST, fees: 7, forfeited: 0 },
                Fold { bucket: 1, into: 2, unvested: 96 * DUST, fees: 8, forfeited: 0 },
            ]
        );
        // Account 2's own bucket releases the 96 coins that reached it once.
        assert_eq!(
            s.records.iter().map(|(id, r)| (*id, r.released)).collect::<Vec<_>>(),
            [(2, (96 * DUST).div_ceil(91))]
        );
        // FoldTarget: a fold to a bucket the walk has passed, to one it
        // does not list, or into itself while its payout reaches another;
        // an own bucket reaching another with no fold, or folding with its
        // payout its own, or folding elsewhere.
        for (bad, why) in [
            (vec![kb(22, 2, 0, 0), own(2, 0, 0), folding(12, 1, 1, 0, 22), own(1, 0, 0)], "a bucket the walk passed"),
            (vec![folding(12, 1, 1, 0, 9), own(1, 0, 0)], "a bucket the walk does not list"),
            (vec![Bucket { fold_to: None, ..reach(1, 2) }, own(2, 0, 0)], "an own fold missing"),
            (vec![Bucket { reaches: None, ..reach(1, 2) }, own(2, 0, 0)], "an own fold its payout does not make"),
            (vec![Bucket { fold_to: Some(3), ..reach(1, 2) }, own(2, 0, 0), own(3, 0, 0)], "the wrong account"),
            (vec![own(2, 0, 0), reach(1, 2)], "an own fold behind the walk"),
            (vec![Bucket { fold_to: Some(1), ..reach(1, 2) }, own(2, 0, 0)], "an own bucket into itself"),
        ] {
            assert_eq!(day(&bad, &[], 0, 0, 0), Err(Error::FoldTarget), "{why}");
        }
        // The order: the walk before the folds, the folds before the keys.
        let behind = [own(1, 0, 0), folding(12, 1, 1, 0, 1)];
        assert_eq!(day(&behind, &[], 0, 0, 0), Err(Error::WalkOrder));
        let passed = [kb(11, 1, 0, 0), own(1, 0, 0), folding(22, 2, 1, 0, 1), own(2, 0, 0)];
        assert_eq!(day(&passed, &[key(11, 11, 1), key(10, 11, 1)], 0, 0, 2), Err(Error::FoldTarget));
    }

    #[test]
    fn weights_past_u128_are_above_the_total() {
        // Two keys whose voter weights add past u128: WeightsAboveTotal, as
        // the Lean model, counting in naturals, refuses them; not Overflow.
        let keys = [key(11, 11, u128::MAX), key(21, 21, 1)];
        assert_eq!(day(&two_accounts(), &keys, 0, 0, u128::MAX), Err(Error::WeightsAboveTotal));
    }

    #[test]
    fn many_keys_and_buckets() {
        // 20,000 accounts each with one key's bucket settle in one pass.
        let n = 20_000u32;
        let buckets: Vec<Bucket<u32>> = (0..n)
            .flat_map(|a| {
                [
                    Bucket {
                        id: n + a,
                        account: a,
                        key_id: Some(n + a),
                        last_day: 1,
                        unvested: 0,
                        fees: 0,
                        incident: None,
                        fold_to: None,
                        reaches: None,
                    },
                    Bucket {
                        id: a,
                        account: a,
                        key_id: None,
                        last_day: 0,
                        unvested: 0,
                        fees: 0,
                        incident: None,
                        fold_to: None,
                        reaches: None,
                    },
                ]
            })
            .collect();
        let keys: Vec<Key<u32, u32>> =
            (0..n).map(|a| Key { id: n + a, bucket: n + a, proposer_weight: 0, voter_weight: 1 }).collect();
        let s = settle_day(&Day {
            vesting: Vesting::V1,
            cycle: 1,
            issuance: u128::from(n),
            issued_total: 0,
            forfeit_pool: 0,
            proposer_share_bps: 0,
            proposer_total: 0,
            voter_total: n.into(),
            buckets: &buckets,
            keys: &keys,
        })
        .unwrap();
        assert!(s.records.iter().all(|(id, r)| r.award == u128::from(*id >= n)));
        assert_eq!(s.issued, u128::from(n));
    }

    #[test]
    fn chunk_refusals() {
        let run = SettleRun {
            cycle: 1,
            left: vec![Share {
                bucket: 1u8,
                account: 1,
                own: true,
                fold_to: None,
                incident: None,
                issuance: 5,
                returned: 7,
            }],
            vesting: Vesting::V1,
        };
        assert_eq!(settle_chunk(&run, 0, &[], 7, 0), Err(Error::EmptyChunk));
        assert_eq!(settle_chunk(&run, 1, &[(0, 0)], 6, 0), Err(Error::ChunkUnbacked), "P below the Q shares");
        assert_eq!(settle_chunk(&run, 1, &[(0, 0)], 7, SUPPLY_CAP - 4), Err(Error::ChunkUnbacked), "past the cap");
        assert_eq!(settle_chunk(&run, 1, &[], 7, 0), Err(Error::ChunkMismatch));
        let c = settle_chunk(&run, 3, &[(0, 0)], 7, SUPPLY_CAP - 5).unwrap();
        assert_eq!((c.records[0].1.award, c.forfeit_pool, c.issued, c.rest), (12, 0, 5, None));
    }

    #[test]
    fn q_leaves_first_and_forfeits_enter_after() {
        // P = 91 coins: Q = 1 coin, all to key 11 (the only weight). Account
        // 2's own bucket forfeits 50 coins, which enter P after Q left.
        let mut two = own(2, 50 * DUST, 0);
        two.incident = Some(IncidentStep::Two);
        let s = day(&[kb(11, 1, 0, 0), own(1, 0, 0), two], &[key(11, 11, 1)], 0, 91 * DUST, 1).unwrap();
        assert_eq!(s.records[0].1.award, DUST);
        assert_eq!(s.records[2].1.forfeited, 50 * DUST);
        assert_eq!(s.forfeit_pool, 90 * DUST + 50 * DUST);
        assert_eq!(s.issued, 0);
    }

    #[test]
    fn an_incident_excludes_every_key_of_the_account() {
        // Two keys of weight 1 each, W = 2; the second's account has a
        // step-1 incident: no award, nothing forfeited, its issuance share
        // not issued and its share of Q back to P.
        let mut b = two_accounts();
        b[2] = kb(21, 2, 182 * DUST, 5);
        for x in &mut b[2..] {
            x.incident = Some(IncidentStep::One);
        }
        let s = day(&b, &[key(11, 11, 1), key(21, 21, 1)], 1000, 2, 2).unwrap();
        assert_eq!((s.records[0].1.award, s.records[2].1.award), (500 + 1, 0));
        assert_eq!((s.records[2].1.forfeited, s.records[2].1.released, s.records[2].1.fees), (0, 2 * DUST, 5));
        assert_eq!((s.issued, s.forfeit_pool), (500, 1));
    }

    #[test]
    fn keys_split_and_buckets_collect() {
        // Three keys of weight 1 over W = 3, 100 units: 34 to the smallest
        // keyId, 33 and 33, each to its own bucket.
        let b = [kb(11, 1, 0, 0), kb(12, 1, 0, 0), own(1, 0, 0), kb(21, 2, 0, 0), own(2, 0, 0)];
        let s = day(&b, &[key(11, 11, 1), key(12, 12, 1), key(21, 21, 1)], 100, 0, 3).unwrap();
        let awards: Vec<u128> = s.records.iter().map(|r| r.1.award).collect();
        assert_eq!((awards, s.issued), (vec![34, 33, 0, 33, 0], 100));
    }

    #[test]
    fn the_two_halves() {
        // 1,001 issued at 5,000 bps: 500 to proposers by blocks produced
        // (3 of 4 slots, key 11 two, key 21 one), 501 to voters by included
        // weight (8 of 10, key 11 six, key 21 two).
        let k = |id, p, v| Key { id, bucket: id, proposer_weight: p, voter_weight: v };
        let s = settle_day(&Day {
            vesting: Vesting::V1,
            cycle: N,
            issuance: 1001,
            issued_total: 0,
            forfeit_pool: 0,
            proposer_share_bps: 5_000,
            proposer_total: 4,
            voter_total: 10,
            buckets: &two_accounts(),
            keys: &[k(11u8, 2, 6), k(21, 1, 2)],
        })
        .unwrap();
        // Proposers: 250 and 125, the absent 125 not issued. Voters: 300.6
        // and 100.2, absent 100.2: the unit the floors leave goes to the
        // largest fraction, key 11's.
        assert_eq!((s.records[0].1.award, s.records[2].1.award), (250 + 301, 125 + 100));
        assert_eq!(s.issued, 250 + 125 + 301 + 100);
    }

    /// An alternative for the proposers' half, through the
    /// same fields: a day of 4 slots whose committees weigh 10 each (40 in
    /// all); key 11's blocks included votes of weight 12, key 21's 18. The
    /// proposers' 500 go 150 and 225, and the 125 no block included are not
    /// issued.
    #[test]
    fn the_proposer_half_by_included_weight() {
        let k = |id, p| Key { id, bucket: id, proposer_weight: p, voter_weight: 0 };
        let s = settle_day(&Day {
            vesting: Vesting::V1,
            cycle: N,
            issuance: 1000,
            issued_total: 0,
            forfeit_pool: 0,
            proposer_share_bps: 5_000,
            proposer_total: 40,
            voter_total: 40,
            buckets: &two_accounts(),
            keys: &[k(11u8, 12), k(21, 18)],
        })
        .unwrap();
        assert_eq!((s.records[0].1.award, s.records[2].1.award, s.issued), (150, 225, 375));
    }

    #[test]
    fn the_cap_cuts_issuance() {
        let buckets = [kb(11, 1, 0, 0), own(1, 0, 0)];
        let keys = [key(11, 11, 1)];
        let near = Day {
            vesting: Vesting::V1,
            cycle: N,
            issuance: 100,
            issued_total: SUPPLY_CAP - 5,
            forfeit_pool: 0,
            proposer_share_bps: 0,
            proposer_total: 0,
            voter_total: 1,
            buckets: &buckets,
            keys: &keys,
        };
        let s = settle_day(&near).unwrap();
        assert_eq!((s.issued, s.records[0].1.award), (5, 5));
        let s = settle_day(&Day { issued_total: SUPPLY_CAP, ..near.clone() }).unwrap();
        assert_eq!(s.issued, 0);
    }

    #[test]
    fn refusals() {
        let one = [kb(11, 1, 1, 0), own(1, 0, 0)];
        // The walk: account 2 before account 1, its key buckets in any
        // order, each account's own bucket last.
        let walk = [kb(21, 2, 1, 0), own(2, 0, 0), kb(13, 1, 1, 0), kb(11, 1, 1, 0), own(1, 0, 0)];
        assert!(day(&walk, &[], 0, 0, 0).is_ok());
        for (bad, why) in [
            (vec![own(1, 0, 0), kb(11, 1, 1, 0)], "the own bucket before a key bucket"),
            (vec![kb(11, 1, 1, 0)], "no own bucket"),
            (vec![kb(11, 1, 1, 0), kb(21, 2, 1, 0), own(1, 0, 0), own(2, 0, 0)], "an account's buckets apart"),
            (vec![kb(11, 1, 1, 0), own(1, 0, 0), kb(12, 1, 1, 0)], "a key bucket after its account's own"),
            (vec![kb(11, 1, 1, 0), kb(11, 1, 1, 0), own(1, 0, 0)], "a bucket twice"),
            (vec![own(1, 0, 0), own(1, 0, 0)], "an own bucket twice"),
        ] {
            assert_eq!(day(&bad, &[], 0, 0, 0), Err(Error::WalkOrder), "{why}");
        }
        // A bucket's key and holder agree: the own bucket's holder is its
        // account, a key's is not.
        let stray = Bucket { account: 2, ..own(1, 1, 0) };
        assert_eq!(day(&[stray], &[], 0, 0, 0), Err(Error::InvalidRecord));
        assert_eq!(day(&[kb(1, 1, 1, 0)], &[], 0, 0, 0), Err(Error::InvalidRecord));
        // Keys strictly ascending, then key by key: its own key bucket,
        // dated to the day, then weight.
        let both = [kb(11, 1, 0, 0), kb(12, 1, 0, 0), own(1, 0, 0)];
        assert_eq!(day(&both, &[key(12, 12, 1), key(11, 11, 1)], 0, 0, 2), Err(Error::NotAscending));
        assert_eq!(day(&both, &[key(11, 11, 1), key(11, 11, 1)], 0, 0, 2), Err(Error::NotAscending));
        assert_eq!(day(&one, &[key(11, 9, 1)], 0, 0, 1), Err(Error::UnknownBucket), "not listed");
        assert_eq!(day(&one, &[key(11, 1, 1)], 0, 0, 1), Err(Error::UnknownBucket), "the own bucket");
        assert_eq!(day(&both, &[key(11, 12, 1)], 0, 0, 1), Err(Error::UnknownBucket), "another key's");
        let mut late = one.clone();
        late[0].last_day = N - 1;
        assert_eq!(day(&late, &[key(11, 11, 1)], 0, 0, 1), Err(Error::UnknownBucket), "a bucket below the day");
        assert_eq!(day(&one, &[key(11, 11, 0)], 0, 0, 0), Err(Error::NothingToSettle), "a key without weight");
        assert_eq!(day(&both, &[key(11, 9, 1), key(12, 12, 0)], 0, 0, 1), Err(Error::UnknownBucket), "key by key");
        assert_eq!(day(&both, &[key(11, 11, 0), key(12, 9, 1)], 0, 0, 1), Err(Error::NothingToSettle), "key by key");
        assert_eq!(day(&one, &[key(11, 11, 3)], 0, 0, 2), Err(Error::WeightsAboveTotal));
        // A bucket with nothing to settle is settled, and a settle with no
        // bucket and no key is accepted.
        assert_eq!(day(&[own(1, 0, 0)], &[], 0, 0, 0).map(|s| s.records.len()), Ok(1));
        assert_eq!(day(&[], &[], 5, 0, 0), Ok(Settled { records: vec![], folds: vec![], forfeit_pool: 0, issued: 0 }));
        // An excluded key's weight still counts against the total.
        let mut x = one.clone();
        for b in &mut x {
            b.incident = Some(IncidentStep::One);
        }
        assert_eq!(day(&x, &[key(11, 11, 3)], 0, 0, 2), Err(Error::WeightsAboveTotal));
        let bad = Day {
            vesting: Vesting::V1,
            cycle: N,
            issuance: 0,
            issued_total: 0,
            forfeit_pool: 0,
            proposer_share_bps: 10_001,
            proposer_total: 0,
            voter_total: 0,
            buckets: &one,
            keys: &[] as &[Key<u8, u8>],
        };
        assert_eq!(settle_day(&bad), Err(Error::InvalidShare));
        // The order: the share before the walk, the walk before the keys.
        let apart = [own(1, 0, 0), kb(11, 1, 1, 0)];
        assert_eq!(settle_day(&Day { buckets: &apart, ..bad.clone() }), Err(Error::InvalidShare));
        assert_eq!(day(&apart, &[key(12, 11, 1), key(11, 11, 1)], 0, 0, 2), Err(Error::WalkOrder));
    }

    #[test]
    fn an_incident_is_its_accounts() {
        // Account 1's own bucket at step 2 and its key's bucket at none:
        // refused, whichever bucket carries the step.
        let step = |mut b: Bucket<u8>, s| {
            b.incident = s;
            b
        };
        let two = Some(IncidentStep::Two);
        assert_eq!(day(&[kb(11, 1, DUST, 0), step(own(1, DUST, 0), two)], &[], 0, 0, 0), Err(Error::IncidentMismatch));
        assert_eq!(
            day(&[step(kb(11, 1, DUST, 0), Some(IncidentStep::One)), own(1, DUST, 0)], &[], 0, 0, 0),
            Err(Error::IncidentMismatch)
        );
        // Two steps that differ are a mismatch as well.
        assert_eq!(
            day(&[step(kb(11, 1, DUST, 0), Some(IncidentStep::Three)), step(own(1, DUST, 0), two)], &[], 0, 0, 0),
            Err(Error::IncidentMismatch)
        );
        // Another account's bucket may differ: account 2 has no incident.
        let s = day(&[step(kb(11, 1, DUST, 0), two), step(own(1, DUST, 0), two), own(2, DUST, 0)], &[], 0, 0, 0);
        let s = s.unwrap();
        assert_eq!((s.records[0].1.forfeited, s.records[1].1.forfeited, s.records[2].1.forfeited), (DUST, DUST, 0));
        // The mismatch comes first: before the share, the walk and every
        // other check.
        let apart = [step(own(1, DUST, 0), two), kb(11, 1, DUST, 0)];
        assert_eq!(day(&apart, &[], 0, 0, 0), Err(Error::IncidentMismatch));
        let bad = Day {
            vesting: Vesting::V1,
            cycle: N,
            issuance: 0,
            issued_total: 0,
            forfeit_pool: 0,
            proposer_share_bps: 10_001,
            proposer_total: 0,
            voter_total: 0,
            buckets: &apart,
            keys: &[] as &[Key<u8, u8>],
        };
        assert_eq!(settle_day(&bad), Err(Error::IncidentMismatch));
        assert_eq!(check_incidents(&apart), Err(Error::IncidentMismatch));
        assert_eq!(check_incidents(&[own(1, 0, 0), own(2, 0, 0)]), Ok(()));
    }

    #[test]
    fn fees_and_releases_go_on_without_weight() {
        let s = day(&[own(1, 91 * DUST, 7)], &[], 1000, 0, 0).unwrap();
        assert_eq!((s.records[0].1.released, s.records[0].1.fees, s.records[0].1.unvested), (DUST, 7, 90 * DUST));
        assert_eq!(s.issued, 0);
    }
}
