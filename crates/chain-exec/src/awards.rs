//! Section 7.3's state: the settle's lists of accounts and buckets, a
//! day's award weights, and what a block's end accrues (CHAIN-SPEC 7.2,
//! 7.3). The arithmetic is chain-econ's (`daily`'s
//! list indexes, `awards::block_end`'s fee credits); the records and the
//! order they are written in are this module's, as the reference's
//! `settle.py` writes them. Every amount is in rule version 1's one
//! asset, $fake6529: 7.3's FEE_POOL in `currencyAsset` and 1.13's
//! CLAIMABLE balance come with 3.6's switch to $6529, on the switch's
//! branch.
//!
//! - **Buckets.** A validator account's income accrues per key, in bucket
//!   `(account, keyId)`, whose Balance holder is `money::key_bucket`, and
//!   in its own bucket, keyId zero, whose holder is the account (`holder`).
//! - **The lists.** `SettleAccountAt[i]` names the settle's i-th account
//!   and `SettleAccount[account]` its place and its list's length; its own
//!   bucket is index 0 and its key buckets, `BucketAt[(account, i)]`,
//!   follow from 1. A key bucket's first weight, tip or fee share enrolls
//!   it (`enroll`): it joins the end of its account's list, and an account
//!   with no SettleAccount record joins the end of the settle's.
//! - **At a block's end** (`block_end`), in order: the proposer's block,
//!   each vote's fee share and award weight in the block's order, the
//!   shares whose window closed, then the block's own FeeShare.

use chain_econ::awards::VoteWindow;
use chain_econ::daily;
use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::hash::{B32, ZERO32};

use crate::error::ExecError;
use crate::fees;
use crate::money;
use crate::typed::{
    self, AwardDay, Bucket, BucketAt, FeeShare, FeeShares, KeyDay, KeyDayAt, SettleAccount, SettleAccountAt,
    SettleCursorRecord,
};

/// A bucket's Balance holder: the account itself for its own bucket
/// (keyId zero), else `H("6529.KeyBucket.v1", account, keyId)`.
pub fn holder(account: &B32, key_id: &B32) -> B32 {
    if *key_id == ZERO32 {
        *account
    } else {
        money::key_bucket(account, key_id)
    }
}

/// The settle's cursor, zero before the first settle.
pub fn cursor<V: chain_state::state::StateView + ?Sized>(s: &V) -> Result<SettleCursorRecord, ExecError> {
    typed::get::<SettleCursorRecord, _>(s, &keys::settle_cursor())
}

/// The settle's cursor as chain-econ reads it (7.5): the record, and its
/// walk's last day, SettleRange's `lastDay` for a walk of more than one
/// day (absent for a walk of one day, read as the walk's first).
pub fn settle_cursor<V: chain_state::state::StateView + ?Sized>(s: &V) -> Result<daily::SettleCursor, ExecError> {
    let mut c = daily::SettleCursor::from(cursor(s)?);
    if c.under_way() {
        c.last_day = typed::get::<typed::SettleRange, _>(s, &keys::settle_range())?.last_day;
    }
    Ok(c)
}

/// The account's own bucket's cycle (7.2's u for an account with pending
/// days, `SettleCursor::unfinished_day`): `None` with no own Bucket record.
pub fn own_cycle<V: chain_state::state::StateView + ?Sized>(s: &V, account: &B32) -> Result<Option<u32>, ExecError> {
    let k = keys::bucket(account, &ZERO32);
    Ok(if records::exists(s, &k)? { Some(typed::get::<typed::Bucket, _>(s, &k)?.cycle) } else { None })
}

/// 7.4's next payout of `account` from state alone (CHAIN-SPEC 7.4 at
/// the reference's `settle.next_payout`), for the
/// node's display; no rule reads it. `rules` is the rule set in force at
/// the node's head, its schedule entry there: a schedule change between
/// the head and the payout is not modelled, as in the reference, which
/// also assumes the chain keeps up, a walk a day, and the lists keep their
/// lengths. It reads the settle's cursor with its walk's last day
/// (`settle_cursor`), the account's place on the settle's list
/// (SettleAccount) or the off-roster list (OffRosterAccount), its own
/// bucket's cycle (`own_cycle`), and the best-effort walk's (count, next,
/// left); the walk's pace a day is `daily::off_roster_pace` over the rule
/// set's offRosterSettleDays, offRosterWorkBps, systemWorkBps, TXS's RU
/// maximum and slot length. chain-econ's `daily::next_payout` does the
/// rest: on the settle's list the walk that pays the account, not an
/// estimate; off the roster the best-effort walk's expected day. `None` for
/// an account on neither list. Rule values that break 3.2's rules stop it,
/// as they stop the settle.
pub fn next_payout<V: chain_state::state::StateView + ?Sized>(
    s: &V,
    rules: &chain_tx::rules::Rules,
    account: &B32,
) -> Result<Option<daily::NextPayout>, ExecError> {
    let c = settle_cursor(s)?;
    let own = own_cycle(s, account)?;
    let sk = keys::settle_account(account);
    if records::exists(s, &sk)? {
        let index = typed::get::<typed::SettleAccount, _>(s, &sk)?.index;
        return Ok(Some(daily::next_payout(&c, daily::ListPlace::Settle { index }, own, (0, 0, 0), 1)));
    }
    let ok = keys::off_roster_account(account);
    if !records::exists(s, &ok)? {
        return Ok(None);
    }
    let place = typed::get::<typed::OffRosterAccount, _>(s, &ok)?.place;
    let index = place.checked_sub(1).ok_or(ExecError::Invariant("an OffRosterAccount place of 0"))?;
    let w = crate::off_roster::walk_state(s)?;
    let p = crate::params::Params::new(rules.clone());
    // The read side's estimate reads the rule set's values and prices, no
    // day A: under vestRule 2 the walk's unit prices VestEntries and the
    // linear range (D181).
    let sr = p.settle_tables().ok_or(ExecError::Invariant("section 7's rule values break 3.2's rules"))?;
    let share = daily::off_roster_share(sr.off_roster_work_bps, p.system_work_bps, p.txs_max_ru())
        .map_err(|_| ExecError::Invariant("an off-roster share past 2^64"))?;
    let slots = crate::params::DAY_MS / u64::from(rules.slot_ms.max(1));
    let unit = match p.is_linear() {
        true => daily::off_unit_estimate_linear(&sr.work()),
        false => daily::off_unit_estimate(&sr.work()),
    };
    let pace = daily::off_roster_pace(w.count, sr.off_roster_settle_days, slots, share, unit);
    let place = daily::ListPlace::OffRoster { index };
    Ok(Some(daily::next_payout(&c, place, own, (w.count, w.next, w.left), pace)))
}

fn list_error(_: chain_econ::Error) -> ExecError {
    ExecError::Invariant("a settle list past 2^32 entries")
}

/// Lists `account` if it is not: it joins the end of the settle's list,
/// with its own bucket at index 0 of its own list. Returns its
/// SettleAccount. The stored SettleCursor follows (`listed`).
pub fn list_account(s: &mut dyn StateWrite, account: &B32) -> Result<SettleAccount, ExecError> {
    let mut c = settle_cursor(&*s)?;
    let (sa, joined) = list_account_in(s, &mut c, account)?;
    if joined {
        typed::put(s, &keys::settle_cursor(), &SettleCursorRecord::from(c))?;
    }
    Ok(sa)
}

/// `list_account` against cursor `c`, which the caller holds and writes:
/// the settle's walk, whose fold lists the account it moves to (7.5).
/// Returns the account's SettleAccount and whether it joined. An account
/// that joins leaves the off-roster list first, unless it keeps its place
/// there (`off_roster::on_listing`, 7.5, 3.6).
pub fn list_account_in(
    s: &mut dyn StateWrite,
    c: &mut daily::SettleCursor,
    account: &B32,
) -> Result<(SettleAccount, bool), ExecError> {
    let k = keys::settle_account(account);
    let had = records::exists(&*s, &k)?.then(|| typed::get::<SettleAccount, _>(&*s, &k)).transpose()?;
    if had.is_none() {
        crate::off_roster::on_listing(s, account)?;
    }
    let l = daily::list_account(c.accounts, had.as_ref().map(|a| (a.index, a.buckets))).map_err(list_error)?;
    c.listed(&l).map_err(|_| ExecError::Invariant("a listing out of step with the settle's list"))?;
    if let Some(i) = l.joins_at {
        typed::put(s, &keys::settle_account_at(i), &SettleAccountAt { account: *account })?;
        let sa = SettleAccount { index: l.settle_account.0, buckets: l.settle_account.1 };
        typed::put(s, &k, &sa)?;
    }
    Ok((SettleAccount { index: l.settle_account.0, buckets: l.settle_account.1 }, l.joins_at.is_some()))
}

/// Key bucket `(account, key_id)` on cycle day `day`, in a block of day
/// `today` (`settle._enroll`, 7.3, 7.5): one with no Bucket record joins
/// the end of its account's list, the account listed first, with `lastDay`
/// `day` and its cycle the day before, so its first walk starts at `day`;
/// a listed one's `lastDay` rises to `day` when it is lower, and its start
/// moves back to `day` when that is earlier and no walk has reached it
/// (`daily::enrolled_cycle`). A day before `today` brings the account into
/// dayEnd's range (`earlier_day`). The stored SettleCursor follows.
pub fn enroll(s: &mut dyn StateWrite, account: &B32, key_id: &B32, day: u32, today: u32) -> Result<(), ExecError> {
    let mut c = settle_cursor(&*s)?;
    let before = c;
    enroll_in(s, &mut c, account, key_id, day, today)?;
    if c != before {
        typed::put(s, &keys::settle_cursor(), &SettleCursorRecord::from(c))?;
    }
    Ok(())
}

/// The settle list's places after `SettleCursor::into_range`'s swaps: each
/// `(i, j)` exchanges the accounts at `i` and `j`, their SettleAccounts'
/// indexes following.
fn swap_places(s: &mut dyn StateWrite, swaps: &[(u32, u32)]) -> Result<(), ExecError> {
    for &(i, j) in swaps {
        let at = |s: &dyn StateWrite, x: u32| -> Result<B32, ExecError> {
            Ok(typed::get_present::<SettleAccountAt, _>(s, &keys::settle_account_at(x), "a settle list with a gap")?
                .account)
        };
        let (ai, aj) = (at(&*s, i)?, at(&*s, j)?);
        place(s, i, &aj)?;
        place(s, j, &ai)?;
    }
    Ok(())
}

/// Account `a` at index `i` of the settle's list (`settle._settle_put`).
fn place(s: &mut dyn StateWrite, i: u32, a: &B32) -> Result<(), ExecError> {
    typed::put(s, &keys::settle_account_at(i), &SettleAccountAt { account: *a })?;
    let k = keys::settle_account(a);
    let sa = typed::get_present::<SettleAccount, _>(&*s, &k, "a listed account with no SettleAccount")?;
    typed::put(s, &k, &SettleAccount { index: i, ..sa })
}

/// Section 7.5 adds the listed `account` to `inner` and to every range
/// that must contain it, including ties. This agrees with the reference
/// function `settle._into_range`. The caller writes the resulting cursor
/// `c`. See `SettleCursor::into_range`.
pub(crate) fn into_range(
    s: &mut dyn StateWrite,
    c: &mut daily::SettleCursor,
    account: &B32,
    inner: daily::Range,
) -> Result<(), ExecError> {
    let sa = typed::get_present::<SettleAccount, _>(
        &*s,
        &keys::settle_account(account),
        "a listed account with no SettleAccount",
    )?;
    let swaps = c.into_range(sa.index, inner);
    swap_places(s, &swaps)
}

/// 7.5: a weight or credit for a day before the block's day, a late vote's
/// or a fold's, brings its account into dayEnd's range, so the walk of
/// that day takes it (`settle._earlier_day`).
fn earlier_day(
    s: &mut dyn StateWrite,
    c: &mut daily::SettleCursor,
    account: &B32,
    day: u32,
    today: u32,
) -> Result<(), ExecError> {
    if day < today {
        into_range(s, c, account, daily::Range::Day)?;
    }
    Ok(())
}

/// [L] A fold's destination, listed outside the walk's range while a walk
/// runs, joins it, so a fold that enrolls a bucket on a day of the walk has
/// it walked in the walk (`settle._into_walk`).
pub(crate) fn into_walk(s: &mut dyn StateWrite, c: &mut daily::SettleCursor, account: &B32) -> Result<(), ExecError> {
    if c.under_way() {
        into_range(s, c, account, daily::Range::Walk)?;
    }
    Ok(())
}

/// `into_walk` against the stored cursor, which it writes when it moves.
pub(crate) fn into_walk_stored(s: &mut dyn StateWrite, account: &B32) -> Result<(), ExecError> {
    let mut c = settle_cursor(&*s)?;
    let before = c;
    into_walk(s, &mut c, account)?;
    if c != before {
        typed::put(s, &keys::settle_cursor(), &SettleCursorRecord::from(c))?;
    }
    Ok(())
}

/// 7.5: `account` leaves the settle's list keeping its ranges
/// (`settle._unlist`, `SettleCursor::unlist`): each move puts the account
/// at one place at another, then the list's last place and the account's
/// SettleAccount go. Cursor `c` follows; the caller writes it.
pub(crate) fn unlist(s: &mut dyn StateWrite, c: &mut daily::SettleCursor, account: &B32) -> Result<(), ExecError> {
    let k = keys::settle_account(account);
    let sa = typed::get_present::<SettleAccount, _>(&*s, &k, "a listed account with no SettleAccount")?;
    let last = c.accounts.checked_sub(1).ok_or(ExecError::Invariant("an empty settle list unlisted"))?;
    let moves = c.unlist(sa.index).map_err(|_| ExecError::Invariant("a settle list move out of step"))?;
    for (from, to) in moves {
        let moved =
            typed::get_present::<SettleAccountAt, _>(&*s, &keys::settle_account_at(from), "a settle list with a gap")?
                .account;
        place(s, to, &moved)?;
    }
    records::remove(s, &keys::settle_account_at(last))?;
    records::remove(s, &k)?;
    Ok(())
}

/// `enroll` against cursor `c`, which the caller holds and writes: the
/// settle's walk, whose fold enrolls the bucket it moves to (7.5). Returns
/// whether the account joined the settle's list.
pub fn enroll_in(
    s: &mut dyn StateWrite,
    c: &mut daily::SettleCursor,
    account: &B32,
    key_id: &B32,
    day: u32,
    today: u32,
) -> Result<bool, ExecError> {
    if *key_id == ZERO32 {
        return Err(ExecError::Invariant("the own bucket enrolled as a key's"));
    }
    let open = c.open_day();
    let bk = keys::bucket(account, key_id);
    if records::exists(&*s, &bk)? {
        let b = typed::get::<Bucket, _>(&*s, &bk)?;
        let mut nb = Bucket { last_day: b.last_day.max(day), ..b.clone() };
        if let Some(cycle) = daily::enrolled_cycle(Some(b.cycle), day, open) {
            nb.cycle = cycle;
        }
        if nb != b {
            typed::put(s, &bk, &nb)?;
        }
        earlier_day(s, c, account, day, today)?;
        return Ok(false);
    }
    let (_, joined) = list_account_in(s, c, account)?;
    earlier_day(s, c, account, day, today)?;
    let k = keys::settle_account(account);
    let sa = typed::get_present::<SettleAccount, _>(&*s, &k, "a listed account with no SettleAccount")?;
    let j = sa.buckets;
    let buckets = j.checked_add(1).ok_or(ExecError::Invariant("an account past 2^32 buckets"))?;
    typed::put(s, &keys::bucket_at(account, j), &BucketAt { key_id: *key_id })?;
    typed::put(s, &k, &SettleAccount { buckets, ..sa })?;
    let cycle = daily::enrolled_cycle(None, day, open).unwrap_or(0);
    typed::put(s, &bk, &Bucket { index: j, last_day: day, cycle, ..Bucket::default() })?;
    Ok(joined)
}

/// A block's tip to its proposer key's bucket (6.4). `account` is the
/// block's one reading of the names, after its VOTES, AUTH and FAULTS
/// sections (5.1 step 3, 7.3): every tip of the block goes under it, a
/// binding in its TXS changing nothing until the next block. A key no
/// authorization names then, its account zero here, has no bucket: its
/// tip joins FEE_POOL and `unassigned`, as a base fee does. In the
/// currency `cur`.
pub fn credit_tip(
    s: &mut dyn StateWrite,
    account: &B32,
    key_id: &B32,
    cur: &B32,
    tip: u128,
    day: u32,
) -> Result<(), ExecError> {
    if *account == ZERO32 {
        return fees::pool_add(s, cur, tip);
    }
    credit_fees(s, account, key_id, cur, tip, day)
}

/// A fee share or tip of `amount` to bucket `(account, key_id)` on cycle
/// day `day` (6.4, 7.3): its FEE_ACCRUAL grows. Only a credit above 0
/// enrolls a bucket, with `lastDay` `day`; a credit to a listed bucket
/// leaves its `lastDay` as it is. In the currency `cur`.
pub fn credit_fees(
    s: &mut dyn StateWrite,
    account: &B32,
    key_id: &B32,
    cur: &B32,
    amount: u128,
    day: u32,
) -> Result<(), ExecError> {
    if amount == 0 {
        return Ok(());
    }
    money::credit(s, HolderKind::FeeAccrual, &holder(account, key_id), cur, amount)?;
    if !records::exists(&*s, &keys::bucket(account, key_id))? {
        enroll(s, account, key_id, day, day)?;
    }
    Ok(())
}

/// A key's award weight for cycle day `day` (7.2): a block it produced, or
/// the weight of a vote it first included for a slot of that day. Its
/// KeyDay names the account the day's weight goes to, the first it earned
/// for; that bucket is enrolled, or its `lastDay` rises to `day`. Returns
/// that account: `account` for the key's first weight of the day, else the
/// one its KeyDay already names, whichever account names the key now.
pub fn earn(
    s: &mut dyn StateWrite,
    day: u32,
    today: u32,
    account: &B32,
    key_id: &B32,
    blocks: u32,
    votes: u128,
) -> Result<B32, ExecError> {
    let kk = keys::key_day(day, key_id);
    let kd = if records::exists(&*s, &kk)? {
        typed::get::<KeyDay, _>(&*s, &kk)?
    } else {
        let ak = keys::award_day(day);
        let ad = typed::get::<AwardDay, _>(&*s, &ak)?;
        let i = ad.keys;
        typed::put(s, &keys::key_day_at(day, i), &KeyDayAt { key_id: *key_id })?;
        let keys_after = i.checked_add(1).ok_or(ExecError::Invariant("a day past 2^32 keys"))?;
        typed::put(s, &ak, &AwardDay { keys: keys_after, ..ad })?;
        KeyDay { account: *account, index: i, ..KeyDay::default() }
    };
    let overflow = || ExecError::Invariant("a key's day weight past its bound");
    let next = KeyDay {
        blocks: kd.blocks.checked_add(blocks).ok_or_else(overflow)?,
        votes: kd.votes.checked_add(votes).ok_or_else(overflow)?,
        ..kd
    };
    typed::put(s, &kk, &next)?;
    enroll(s, &kd.account, key_id, day, today)?;
    Ok(kd.account)
}

/// Rule version 5's award rule (OWNER-4, D185): key `key_id` attested a
/// root of TDH day `award_day`, any root and in any round, before day
/// `award_day + 1` applied. The attestation item's checks call it for each
/// key they record with a root, never for ABSTAIN. A key's block and vote
/// weights for award day N count at N's settle only with this mark
/// (`settle::AttestRule`).
///
/// The mark is `KeyAttest[(day, keyId)]`, and the key joins the day's
/// counted list (`AttestDay`, `KeyAttestAt`), so the settle's start deletes
/// every mark of the day, a key with no weight that day included; from
/// rule version 13 the marks' clean-up does, once the day has settled
/// (`settle::marks`). A second call for the same day and key changes
/// nothing. So does a call for a day whose settle has started (before
/// SettleCursor's open day, 7.2's o): its start has read the day's
/// marks, and before rule version 13 deleted them. The rule never reaches
/// such a day, whose TDH day N + 1 has applied, so no attestation of N is
/// taken any more; only a day before the rule, settled as before, can be.
///
/// Its work: one read for a key already marked; otherwise SettleCursor
/// (and SettleRange while a walk of several days runs), AttestDay, and
/// three writes, KeyAttestAt, AttestDay and KeyAttest.
pub fn mark_attested(s: &mut dyn StateWrite, award_day: u32, key_id: &B32) -> Result<(), ExecError> {
    let mark = keys::key_attest(award_day, key_id);
    if records::exists(&*s, &mark)? {
        return Ok(());
    }
    if award_day < settle_cursor(&*s)?.open_day() {
        return Ok(());
    }
    let dk = keys::attest_day(award_day);
    let i = typed::get::<typed::AttestDay, _>(&*s, &dk)?.keys;
    let keys_after = i.checked_add(1).ok_or(ExecError::Invariant("a day past 2^32 attesting keys"))?;
    typed::put(s, &keys::key_attest_at(award_day, i), &typed::KeyAttestAt { key_id: *key_id })?;
    typed::put(s, &dk, &typed::AttestDay { keys: keys_after })?;
    records::write(s, &mark, Vec::new())?;
    Ok(())
}

/// Whether key `key_id` holds rule version 5's mark for award day `day`
/// (`mark_attested`): until the day's settle starts, which deletes it,
/// or from rule version 13 until the marks' clean-up reaches the day.
pub fn attested<V: chain_state::state::StateView + ?Sized>(s: &V, day: u32, key_id: &B32) -> Result<bool, ExecError> {
    Ok(records::exists(s, &keys::key_attest(day, key_id))?)
}

/// 7.2's write of an awards period (`from`, `to`, `step`) into
/// `Incident[account]`, by 8.5 or by a wallet's move (5.7): with `o` the
/// first day whose settle has not started (`SettleCursor::open_day`), a
/// period that still covers a day from `o` on joins the new one, from the
/// earlier start to the later end at the higher step; otherwise the new
/// one replaces it (`daily::Incident::with_period`). The record's other
/// fields stay, and the write lists nothing. `from` below `o` would reach
/// a day whose settle has started: a broken invariant.
pub fn write_incident(s: &mut dyn StateWrite, account: &B32, from: u32, to: u32, step: u8) -> Result<(), ExecError> {
    let c = settle_cursor(&*s)?;
    let (open, unfinished) = (c.open_day(), c.unfinished_day(own_cycle(&*s, account)?));
    if from < open || to < from {
        return Err(ExecError::Invariant("an incident period before the open day, or ending before it starts"));
    }
    let k = keys::incident(account);
    let was: daily::Incident = typed::get::<typed::Incident, _>(&*s, &k)?.into();
    let now = was
        .with_period(open, unfinished, from, to, step)
        .map_err(|_| ExecError::Invariant("an incident step above 3"))?;
    typed::put(s, &k, &typed::Incident::from(now))
}

/// 5.7's incident move ("the exclusion follows the wallet", 8.5): a
/// wallet that moves from account `from` to account `to` carries `from`'s
/// incident state. `to` takes `from`'s period from the first day whose
/// settle has not started, the later `excludedUntilDay`, and the two
/// latest incident days of both (`daily::move_incident`); `from` keeps its
/// own, and nothing is written when `from` has no record or `to`'s would
/// not change. It reads both records: 1,000 RU
/// (`chain_tx::work::INCIDENT_MOVE`), which the caller counts.
pub fn move_incident(s: &mut dyn StateWrite, from: &B32, to: &B32) -> Result<(), ExecError> {
    if from == to {
        return Err(ExecError::Invariant("an incident move within one account"));
    }
    let c = settle_cursor(&*s)?;
    let g: daily::Incident = typed::get::<typed::Incident, _>(&*s, &keys::incident(from))?.into();
    let r: daily::Incident = typed::get::<typed::Incident, _>(&*s, &keys::incident(to))?.into();
    if let Some(now) = daily::move_incident(&g, &r, c.open_day(), c.unfinished_day(own_cycle(&*s, to)?))
        .map_err(|_| ExecError::Invariant("an incident step above 3"))?
    {
        typed::put(s, &keys::incident(to), &typed::Incident::from(now))?;
    }
    Ok(())
}

/// Why section 7 makes a block invalid at its end (7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// A vote for slot 0, the anchor's, which no committee holds: 0x0414
    /// VOTE_SLOT_ZERO, field 1. 8.3's check 1 refuses it first, before the
    /// window, so a block reaches this only from a caller that skips it.
    VoteSlotZero,
    /// A vote for a day whose settle has started: 0x0413
    /// VOTE_DAY_CLOSED.
    VoteDayClosed,
    /// The votes break the fee shares' rule: one outside its window, a key
    /// voting twice for one slot, or more weight for a slot than its
    /// committees'.
    Votes(chain_econ::Error),
}

/// Slot processing (7.2): slot weight `w`, its committees' weight `W_s`,
/// joins its day's `voteTotal`, `T_v` (`chain_econ::awards::
/// add_slot_weight`). `W_s` is at most the roster's `W`, a uint64 (draft A
/// 7.2, 8.1, 8.2), so `T_v` stays below 2^81. Section 8 never gives more,
/// so a `W_s` past that bound is a broken input that stops the block, not
/// an invalid block. The block's FeeShare opens with the same `W_s`
/// (`block_end`'s `End::weight`).
pub fn slot_weight(s: &mut dyn StateWrite, day: u32, w: u128) -> Result<(), ExecError> {
    if w == 0 {
        return Ok(());
    }
    let k = keys::award_day(day);
    let ad = typed::get::<AwardDay, _>(&*s, &k)?;
    let vote_total = chain_econ::awards::add_slot_weight(ad.vote_total, w).map_err(|e| match e {
        chain_econ::Error::SlotWeight => ExecError::Invariant("a slot's committee weight above 2^64 - 1"),
        _ => ExecError::Invariant("a day's vote total past 2^128"),
    })?;
    typed::put(s, &k, &AwardDay { vote_total, ..ad })
}

/// A vote a block first includes (7.3): for `slot`, by key `key_id`,
/// whose account is `account` when the block includes it, of weight `w`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vote {
    pub slot: u64,
    pub key_id: B32,
    pub account: B32,
    pub weight: u128,
}

/// A block's end, as section 8 gives it (7.3): its slot, its proposer
/// `(account, keyId)`, the weight of its own slot's committees, and the
/// votes it first includes, in its order.
pub struct End<'a> {
    pub slot: u64,
    pub proposer: (B32, B32),
    pub weight: u128,
    pub votes: &'a [Vote],
}

/// A slot's place in time: its epoch, for the votes' window, and its
/// cycle day, for the weights' and the credits' days; and the block's
/// `issuanceStartDay`, before which a day's votes never close and earn
/// nothing (3.6, 7.3).
pub struct Clock<'a> {
    pub window: VoteWindow<'a>,
    pub day_of: &'a dyn Fn(u64) -> u32,
    pub issuance_start_day: u32,
}

/// What 7.3 credited as award weight at a block's end (`block_end`), for
/// the node's awards archive: whether the proposer's block and each
/// first-included vote earned, and the account each one's weight went to,
/// the one its KeyDay names for the day (`earn`). API only: no record holds
/// it and no rule reads it.
///
/// A weight goes to KeyDay's account, the first account the key earned for
/// that day, not to the account that names the key at this block: 7.2 at
/// the reference (the draft rules) says "the day's
/// weight stays with the account its KeyDay names". Whether it earns at
/// all is this block's: no account names the key, a `w` of 0, or a vote
/// for a day before `issuanceStartDay` earns nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Earned {
    /// The proposer key's block: its KeyDay's account, `None` when no
    /// account names the key at the block's end.
    pub proposer: Option<B32>,
    /// One per vote of `End::votes`, in its order: the KeyDay account its
    /// `w` joined, `None` when it earned nothing.
    pub votes: Vec<Option<B32>>,
}

/// What 7.3 does at a block's end (`block_end`): the fee-share credits, and
/// what each award weight earned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Accrued {
    /// `(keyId, amount)` for each vote above 0 whose slot has a share with
    /// a committee weight, as the reference lists them.
    pub credits: Vec<(B32, u128)>,
    pub earned: Earned,
}

/// 7.3 at a block's end, after the VOTES checks, vote by vote in the
/// block's order (`SettleCursor::check_votes`): none for slot 0 (0x0414),
/// then none for a day whose settle has started (0x0413). A day before
/// `issuanceStartDay` never closes: after the switch to $6529 a block of
/// day S may carry votes for S - 1's last slots (3.6). Then, in order:
/// 1. the proposer key earns one block for the day of the block's slot;
/// 2. each vote, in the block's order, with `w` above 0 and for a day from
///    `issuanceStartDay` on: when its slot has a FeeShare, the key's
///    bucket under the vote's account takes `floor(amount x w /
///    totalWeight)` of it from FEE_POOL into its FEE_ACCRUAL, a credit
///    above 0 enrolling it as of the block's day; then the key earns `w`
///    for the day of the vote's slot. A vote for a day before
///    `issuanceStartDay` pays no fee and earns no weight, as settle.py's
///    `block_end` skips it: the switch step deleted its FeeShare, and one
///    it finds is a broken invariant;
/// 3. each share whose window has closed goes, its `amount - paid` into
///    `FeeShares.unassigned`;
/// 4. the block's own FeeShare opens with all of `unassigned` and
///    `totalWeight` its slot's committees', linked as the newest.
///
/// The shares' part (2's credits, 3 and 4) is `fees::shares_at_block_end`,
/// to each vote's bucket holder. Enrolling and earning write only the
/// settle's lists and the day's weights, so they follow it, in 1 and 2's
/// order, which is the lists' order.
///
/// Returns the credits, `(keyId, amount)` for each vote above 0 whose
/// slot has a share with a committee weight, as the reference lists them,
/// and what each weight earned (`Earned`); or why the block is invalid
/// (`Invalid`). Nothing is written then. FEE_POOL and the credits are in
/// the currency `cur`.
pub fn block_end(
    s: &mut dyn StateWrite,
    clock: &Clock<'_>,
    end: &End<'_>,
    cur: &B32,
) -> Result<Result<Accrued, Invalid>, ExecError> {
    // 7.3's VOTES checks, vote by vote in the block's order, as settle.py's
    // `check_votes` makes them: none for slot 0 (0x0414), each within its
    // window, then none for a day whose settle has started (0x0413). A
    // vote's day is read only once its slot is in the window, so
    // `day_of` sees only slots before the block's.
    let c = chain_econ::daily::SettleCursor::from(cursor(s)?);
    for v in end.votes {
        if v.slot != 0 && !clock.window.includable(v.slot, end.slot) {
            return Ok(Err(Invalid::Votes(chain_econ::Error::VoteOutsideWindow)));
        }
        let day = if v.slot == 0 { 0 } else { (clock.day_of)(v.slot) };
        match c.check_votes(&[(v.slot, day)], clock.issuance_start_day) {
            Ok(()) => {}
            Err(chain_econ::Error::VoteSlotZero) => return Ok(Err(Invalid::VoteSlotZero)),
            Err(chain_econ::Error::VoteDayClosed) => return Ok(Err(Invalid::VoteDayClosed)),
            Err(_) => return Err(ExecError::Invariant("the VOTES checks")),
        }
    }
    // The shares a vote can take, by slot, with their committees'
    // weight: the live chain before.
    let head = typed::get::<FeeShares, _>(&*s, &keys::fee_shares())?;
    let mut live = std::collections::BTreeMap::new();
    let mut at = head.oldest_slot;
    while at != 0 && !live.contains_key(&at) {
        let r = typed::get::<FeeShare, _>(&*s, &keys::fee_share(at))?;
        live.insert(at, r.total_weight);
        at = r.next_slot;
    }
    let before = |v: &Vote| (clock.day_of)(v.slot) < clock.issuance_start_day;
    if end.votes.iter().any(|v| before(v) && live.contains_key(&v.slot)) {
        return Err(ExecError::Invariant("a FeeShare for a slot of a day before issuanceStartDay"));
    }
    let as_fees = |v: &Vote| fees::Vote {
        slot: v.slot,
        key_id: v.key_id,
        bucket: holder(&v.account, &v.key_id),
        weight: v.weight,
    };
    // 7.2, 7.3: a key no authorization names in the block's reading,
    // after its VOTES, AUTH and FAULTS sections (5.1 step 3), account zero
    // here, earns no weight, and its fee share stays in the FeeShare,
    // unpaid, to return through `unassigned`. Every vote is checked
    // against the rule, on a copy; only the named ones are paid.
    let all: Vec<fees::Vote> = end.votes.iter().map(as_fees).collect();
    if end.votes.iter().any(|v| v.account == ZERO32) {
        let mut copy = chain_state::Overlay::new(&*s);
        if let Err(e) = fees::shares_at_block_end(&mut copy, clock.window, end.slot, end.weight, &all, cur)? {
            return Ok(Err(Invalid::Votes(e)));
        }
    }
    let votes: Vec<fees::Vote> = end.votes.iter().filter(|v| v.account != ZERO32).map(as_fees).collect();
    let credits = match fees::shares_at_block_end(s, clock.window, end.slot, end.weight, &votes, cur)? {
        Ok(c) => c,
        Err(e) => return Ok(Err(Invalid::Votes(e))),
    };
    let today = (clock.day_of)(end.slot);
    let (pa, pk) = end.proposer;
    let mut earned = Earned { proposer: None, votes: vec![None; end.votes.len()] };
    if pa != ZERO32 {
        earned.proposer = Some(earn(s, today, today, &pa, &pk, 1, 0)?);
    }
    // Each vote above 0 whose slot's share has a committee weight is
    // credited, its credit listed even when it rounds to 0.
    let mut paid = credits.iter();
    let mut listed = Vec::new();
    for (v, got) in end.votes.iter().zip(earned.votes.iter_mut()).filter(|(v, _)| v.account != ZERO32) {
        let credit = live.get(&v.slot).and_then(|_| paid.next()).map(|c| c.1);
        if v.weight == 0 || before(v) {
            continue;
        }
        if let (Some(c), Some(w)) = (credit, live.get(&v.slot)) {
            if *w != 0 {
                listed.push((v.key_id, c));
            }
            if c != 0 && !records::exists(&*s, &keys::bucket(&v.account, &v.key_id))? {
                enroll(s, &v.account, &v.key_id, today, today)?;
            }
        }
        *got = Some(earn(s, (clock.day_of)(v.slot), today, &v.account, &v.key_id, 0, v.weight)?);
    }
    Ok(Ok(Accrued { credits: listed, earned }))
}

#[cfg(test)]
mod list_vectors;

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;

    fn clock_v1<'a>(day_of: &'a dyn Fn(u64) -> u32) -> Clock<'a> {
        let window = VoteWindow {
            inclusion_epochs: chain_econ::awards::INCLUSION_EPOCHS_V1,
            epoch: &chain_econ::awards::epoch_v1,
        };
        Clock { window, day_of, issuance_start_day: 20_769 }
    }

    #[test]
    fn a_vote_for_slot_0_makes_the_block_invalid_and_writes_nothing() {
        // 7.3: slot 0 is the anchor's, which no committee holds: a
        // block that includes a vote for it is invalid (0x0414), checked
        // vote by vote before 0x0413, and the block changes nothing.
        let s = State::new();
        let day_of = |slot: u64| 20_769 + (slot / 4) as u32;
        let clock = clock_v1(&day_of);
        let v = |slot: u64| Vote { slot, key_id: [0x4b; 32], account: [0x51; 32], weight: 1 };
        let votes = [v(1), v(0)];
        let end = End { slot: 2, proposer: ([0x51; 32], [0x4b; 32]), weight: 4, votes: &votes };
        let mut o = chain_state::Overlay::new(&s);
        assert_eq!(block_end(&mut o, &clock, &end, &chain_tx::ids::asset_fake6529()), Ok(Err(Invalid::VoteSlotZero)));
        assert!(o.diff().is_empty());
        // A vote for a closed day first decides the code.
        let mut closed = State::new();
        let c = daily::SettleCursor { finished_day: 20_769, ..Default::default() };
        typed::put(&mut closed, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
        let mut o = chain_state::Overlay::new(&closed);
        assert_eq!(block_end(&mut o, &clock, &end, &chain_tx::ids::asset_fake6529()), Ok(Err(Invalid::VoteDayClosed)));
    }

    #[test]
    fn a_votes_day_is_read_only_once_its_slot_is_in_the_window() {
        // settle.py's check_votes: slot 0, then the window, then the day.
        // A vote for a slot at or after the block's is outside its window,
        // and its day is never asked for.
        let s = State::new();
        let day_of = |slot: u64| {
            assert!(slot < 2, "the day of slot {slot}, outside the window");
            20_769
        };
        let clock = clock_v1(&day_of);
        let votes = [Vote { slot: 9, key_id: [0x4b; 32], account: [0x51; 32], weight: 1 }];
        let end = End { slot: 2, proposer: ([0x51; 32], [0x4b; 32]), weight: 4, votes: &votes };
        let mut o = chain_state::Overlay::new(&s);
        let out = block_end(&mut o, &clock, &end, &chain_tx::ids::asset_fake6529());
        assert_eq!(out, Ok(Err(Invalid::Votes(chain_econ::Error::VoteOutsideWindow))));
        assert!(o.diff().is_empty());
    }

    #[test]
    fn a_vote_for_a_day_before_issuance_start_counts_and_earns_nothing() {
        // 3.6, 7.3: after the switch at the start of day S, the settle
        // counts S - 1 as finished. A block at S's first slot carrying a
        // vote for S - 1's last slot is valid; the vote pays no fee and
        // earns no weight, and the proposer's block earns as any. With
        // issuanceStartDay before S - 1, the same block is invalid
        // (0x0413).
        let (s_day, a, k) = (20_771, [0x51; 32], [0x4b; 32]);
        let mut s = State::new();
        let c = daily::SettleCursor { finished_day: s_day - 1, ..Default::default() };
        typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
        let day_of = |slot: u64| 20_769 + (slot / 4) as u32;
        let clock = Clock { issuance_start_day: s_day, ..clock_v1(&day_of) };
        let votes = [Vote { slot: 7, key_id: k, account: a, weight: 30 }];
        let end = End { slot: 8, proposer: (a, k), weight: 100, votes: &votes };
        let mut o = chain_state::Overlay::new(&s);
        // The proposer's block earns under its account; the vote, for a day
        // before issuanceStartDay, earns nothing (`Earned`).
        let earned = Earned { proposer: Some(a), votes: vec![None] };
        let want = Accrued { credits: vec![], earned };
        assert_eq!(block_end(&mut o, &clock, &end, &chain_tx::ids::asset_6529()), Ok(Ok(want)));
        assert!(!records::exists(&o, &keys::key_day(s_day - 1, &k)).unwrap(), "the vote earns nothing");
        assert!(!records::exists(&o, &keys::award_day(s_day - 1)).unwrap());
        assert_eq!(typed::get::<KeyDay, _>(&o, &keys::key_day(s_day, &k)).unwrap().blocks, 1);
        let mut o = chain_state::Overlay::new(&s);
        let out = block_end(&mut o, &clock_v1(&day_of), &end, &chain_tx::ids::asset_6529());
        assert_eq!(out, Ok(Err(Invalid::VoteDayClosed)));
        // A FeeShare the switch step would have deleted.
        let fs = FeeShare { amount: 0, total_weight: 100, paid: 0, next_slot: 0 };
        typed::put(&mut s, &keys::fee_share(7), &fs).unwrap();
        let head = FeeShares { oldest_slot: 7, newest_slot: 7, unassigned: 0 };
        typed::put(&mut s, &keys::fee_shares(), &head).unwrap();
        let mut o = chain_state::Overlay::new(&s);
        let why = ExecError::Invariant("a FeeShare for a slot of a day before issuanceStartDay");
        assert_eq!(block_end(&mut o, &clock, &end, &chain_tx::ids::asset_6529()), Err(why));
    }

    #[test]
    fn each_weight_earns_for_its_keydays_account_or_not_at_all() {
        // `Earned`, one per vote in the block's order (7.2, 7.3; 7.2 at
        // draft B, the draft rules). K1 already earned for
        // day N0 under A; B names it now, and its vote's w joins A's
        // KeyDay, so it earns for A. K2's w is 0, and no account names
        // K3: neither earns. K4's first weight of the day writes its KeyDay
        // under B. No account names the proposer key: its block earns
        // nothing.
        const N0: u32 = 20_769;
        let (a, b) = ([0xa0; 32], [0xb0; 32]);
        let (k1, k2, k3, k4, kp) = ([1; 32], [2; 32], [3; 32], [4; 32], [9; 32]);
        let mut s = State::new();
        assert_eq!(earn(&mut s, N0, N0, &a, &k1, 0, 5), Ok(a));
        let day_of = |slot: u64| N0 + (slot / 4) as u32;
        let clock = clock_v1(&day_of);
        let vote = |slot, key_id, account, weight| Vote { slot, key_id, account, weight };
        let votes = [vote(1, k1, b, 10), vote(1, k2, a, 0), vote(2, k3, ZERO32, 5), vote(2, k4, b, 7)];
        let end = End { slot: 3, proposer: (ZERO32, kp), weight: 100, votes: &votes };
        let mut o = chain_state::Overlay::new(&s);
        let out = block_end(&mut o, &clock, &end, &chain_tx::ids::asset_fake6529()).unwrap().unwrap();
        assert_eq!(out.earned, Earned { proposer: None, votes: vec![Some(a), None, None, Some(b)] });
        // Each earned weight is its KeyDay's change, under the account it
        // names; nothing else earned.
        let kd = |k: &B32| typed::get::<KeyDay, _>(&o, &keys::key_day(N0, k)).unwrap();
        assert_eq!((kd(&k1).account, kd(&k1).votes), (a, 15));
        assert_eq!((kd(&k4).account, kd(&k4).votes), (b, 7));
        for k in [k2, k3, kp] {
            assert!(!records::exists(&o, &keys::key_day(N0, &k)).unwrap(), "{k:?} earns nothing");
        }
    }

    #[test]
    fn a_slot_weight_above_its_bound_stops_the_block() {
        // draft A 7.2: W_s is at most the roster's W, a uint64; section
        // 8 never gives more.
        let mut s = State::new();
        let w = chain_econ::awards::MAX_SLOT_WEIGHT;
        slot_weight(&mut s, 20_769, w).unwrap();
        assert_eq!(typed::get::<AwardDay, _>(&s, &keys::award_day(20_769)).unwrap().vote_total, w);
        let why = ExecError::Invariant("a slot's committee weight above 2^64 - 1");
        assert_eq!(slot_weight(&mut s, 20_769, w + 1), Err(why));
    }

    /// Each place of the settle's list from 0 up to `n`, its account's
    /// SettleAccount index that place.
    fn places(s: &State, n: u32) -> Vec<B32> {
        (0..n)
            .map(|i| {
                let a = typed::get::<SettleAccountAt, _>(s, &keys::settle_account_at(i)).unwrap().account;
                let sa = typed::get::<SettleAccount, _>(s, &keys::settle_account(&a)).unwrap();
                assert_eq!(sa.index, i, "place {i}: its account's SettleAccount index");
                a
            })
            .collect()
    }

    #[test]
    fn a_late_vote_first_weight_moves_the_account_before_its_bucket_is_written() {
        // 7.3, 7.5 (`settle._enroll`, `_earlier_day`): a key's first weight
        // from a late vote, for a slot of the day before the block's, lists
        // its account and brings it into dayEnd's range, past an account
        // listed today. A is listed on day N0; day N0 + 1's boundary sets
        // dayEnd 1; B is listed today, at 1; C's key's late vote for N0 lists
        // C at 2, and `earlier_day` trades C's place with B's at dayEnd, which
        // rises to 2. C's SettleAccount is read again after the move, so its
        // index is its place. The reference wrote back
        // the record it read before the move, so two accounts claimed place 2
        // and the unlisting failed (the Lean lane's finding).
        const N0: u32 = 20_769;
        let id = |l: &str| chain_tx::hash::keccak256(format!("P61 late vote {l}").as_bytes());
        let (a, b, c, kc) = (id("A"), id("B"), id("C"), id("key C"));
        let mut s = State::new();
        list_account(&mut s, &a).unwrap();
        crate::settle::day_boundary(&mut s, Some(N0), N0 + 1).unwrap();
        assert_eq!(settle_cursor(&s).unwrap().day_end, 1);
        list_account(&mut s, &b).unwrap();
        assert_eq!(places(&s, 2), vec![a, b]);
        enroll(&mut s, &c, &kc, N0, N0 + 1).unwrap();
        let cur = settle_cursor(&s).unwrap();
        assert_eq!((cur.accounts, cur.day_end), (3, 2));
        assert_eq!(places(&s, 3), vec![a, c, b], "C and B traded places 2 and 1");
        let sa = typed::get::<SettleAccount, _>(&s, &keys::settle_account(&c)).unwrap();
        assert_eq!((sa.index, sa.buckets), (1, 2), "C at B's old place, its own bucket and the key's");
        let sb = typed::get::<SettleAccount, _>(&s, &keys::settle_account(&b)).unwrap();
        assert_eq!((sb.index, sb.buckets), (2, 1), "B at C's old place");
        assert_eq!(typed::get::<BucketAt, _>(&s, &keys::bucket_at(&c, 1)).unwrap().key_id, kc);
        let bk = typed::get::<Bucket, _>(&s, &keys::bucket(&c, &kc)).unwrap();
        assert_eq!((bk.index, bk.last_day), (1, N0));
        // Unlisting C then leaves A and B, each at its place, dayEnd's range
        // keeping B.
        let mut cur = settle_cursor(&s).unwrap();
        unlist(&mut s, &mut cur, &c).unwrap();
        assert_eq!((cur.accounts, cur.day_end), (2, 1));
        assert_eq!(places(&s, 2), vec![a, b]);
        assert!(!records::exists(&s, &keys::settle_account(&c)).unwrap());
        assert!(!records::exists(&s, &keys::settle_account_at(2)).unwrap());
    }

    #[test]
    fn a_removal_moves_the_records_and_keeps_the_ranges() {
        // draft C 7.5 (walkRange.unlist, `settle._unlist`): an account
        // leaving the list while a walk runs. Each case lists L0 up, sets
        // the cursor's day, next and three range ends, and removes one
        // account: each SettleAccountAt and SettleAccount index after it
        // is the vector's list, the ends its ends, and the removed
        // account's SettleAccount and the list's old last place are gone.
        let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let cases = v["7"]["walkRange"]["unlist"].as_array().unwrap();
        assert_eq!(cases.len(), 7);
        let n = |x: &serde_json::Value| x.as_u64().unwrap() as u32;
        let names = |x: &serde_json::Value| -> Vec<String> {
            x.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
        };
        for c in cases {
            let at = c["name"].as_str().unwrap();
            let before = names(&c["before"]);
            // The reference's `_id("unlist L<k>")`.
            let ids: Vec<B32> =
                before.iter().map(|l| chain_tx::hash::keccak256(format!("P61 settle unlist {l}").as_bytes())).collect();
            let mut s = State::new();
            for a in &ids {
                list_account(&mut s, a).unwrap();
            }
            let e = &c["endsBefore"];
            let mut cur = settle_cursor(&s).unwrap();
            assert_eq!(cur.accounts as usize, ids.len(), "{at}: listed");
            cur.day = n(&c["day"]);
            cur.next = n(&c["next"]);
            (cur.walk_end, cur.prev_day_end, cur.day_end) = (n(&e["walkEnd"]), n(&e["prevDayEnd"]), n(&e["dayEnd"]));
            let gone = before.iter().position(|x| x == c["removed"].as_str().unwrap()).unwrap();
            unlist(&mut s, &mut cur, &ids[gone]).unwrap();
            let got: Vec<String> = (0..cur.accounts)
                .map(|i| {
                    let a = typed::get::<SettleAccountAt, _>(&s, &keys::settle_account_at(i)).unwrap().account;
                    let sa = typed::get::<SettleAccount, _>(&s, &keys::settle_account(&a)).unwrap();
                    assert_eq!(sa.index, i, "{at}: SettleAccount's index");
                    before[ids.iter().position(|x| *x == a).unwrap()].clone()
                })
                .collect();
            assert_eq!(got, names(&c["after"]), "{at}: the list");
            let ea = &c["endsAfter"];
            assert_eq!(
                (cur.walk_end, cur.prev_day_end, cur.day_end),
                (n(&ea["walkEnd"]), n(&ea["prevDayEnd"]), n(&ea["dayEnd"])),
                "{at}: the ends"
            );
            assert!(!records::exists(&s, &keys::settle_account(&ids[gone])).unwrap(), "{at}: the account's record");
            assert!(!records::exists(&s, &keys::settle_account_at(cur.accounts)).unwrap(), "{at}: the old last place");
        }
    }
}
