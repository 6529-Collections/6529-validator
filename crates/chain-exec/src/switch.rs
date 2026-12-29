//! CHAIN-SPEC 3.6, the switch to $6529, over state:
//! the switch step, at the activation slot of the entry that changes
//! `currencyAsset`, and the deletion of every $fake6529 record, system
//! work's first step while CurrencySwitch exists. chain-econ's `switch`
//! holds the cursor, the units, their prices and the block's cut; this
//! module reads what they need and writes what they return.
//!
//! ```text
//! CurrencySwitch = (bytes32 retired, uint32 day, uint8 phase, uint64 next, uint64 sub,
//!                   uint64 subEnd, bytes32 subject, uint32 fromDay, uint32 accounts,
//!                   uint64 principals, uint64 addresses, uint64 queueFrom, uint64 queueTo)
//! ```
//!
//! Every amount either deletes is added to the retired asset's `burned`,
//! so each asset's balances stay equal to its `issued` less its `burned`
//! (7.4). After the switch slot no rule reads or writes a $fake6529 record
//! but the deletion and, while it runs, a pending credit's expiry
//! (`delete_retired`, 1.10).

use chain_econ::switch::{self as sw, Action, Cursor, StepIn, Unit};
use chain_state::keys::{self, HolderKind};
use chain_state::queue;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::delivery::{CLASS_CLAIM_END, CLASS_JOBS};
use chain_tx::hash::{address_word, word_u64, B32, ZERO32};
use chain_tx::rules::Rules;
use std::cell::RefCell;

use crate::error::ExecError;
use crate::numbers;
use crate::typed::{
    self, Asset, AwardDay, Balance, Bucket, BucketAt, CurrencySwitch, FeeMarket, FeeShare, FeeShares, KeyDayAt,
    Pending, PendingCount, SettleAccount, SettleAccountAt, SettleCursorRecord,
};

mod accounts;
pub mod preview;

fn econ(_: chain_econ::Error) -> ExecError {
    ExecError::Invariant("a switch with no position for day S - 1, which no rule makes")
}

/// Whether the entry whose rule set is `next` changes the currency of the
/// one before it, `prev`: the switch. 3.4 rule 6 admits only one change,
/// $fake6529 to $6529 at the next rule version; any other is a schedule
/// no valid chain holds, and stops the block rather than run a switch
/// step 3.6 does not define.
pub fn changes_currency(prev: &Rules, next: &Rules) -> Result<bool, ExecError> {
    if prev.currency_asset == next.currency_asset {
        return Ok(false);
    }
    let pair = (prev.currency_asset, next.currency_asset);
    if pair != (chain_tx::ids::asset_fake6529(), chain_tx::ids::asset_6529())
        || prev.version.checked_add(1) != Some(next.version)
    {
        return Err(ExecError::Invariant("a currency change other than 3.6's switch, which 3.4 rule 6 refuses"));
    }
    Ok(true)
}

/// The deletion's cursor, `None` when no deletion runs: CurrencySwitch's,
/// with SwitchJobs' `jobsTo` beside it from rule version 18 (P61 1.31), 0
/// when the switch wrote none.
pub fn cursor<V: StateView + ?Sized>(view: &V) -> Result<Option<Cursor>, ExecError> {
    let k = keys::currency_switch();
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    let c: Cursor = typed::get::<CurrencySwitch, _>(view, &k)?.into();
    Ok(Some(Cursor { jobs_to: crate::jobs::jobs_to(view)?.unwrap_or(0), ..c }))
}

/// Whether the deletion runs: no settle starts while it does (7.5).
pub fn under_way<V: StateView + ?Sized>(view: &V) -> Result<bool, ExecError> {
    Ok(records::exists(view, &keys::currency_switch())?)
}

/// `x` added to `Asset[asset].burned`.
pub fn burn(s: &mut dyn StateWrite, asset: &B32, x: u128) -> Result<(), ExecError> {
    if x == 0 {
        return Ok(());
    }
    let k = keys::asset(asset);
    let a = typed::get_present::<Asset, _>(&*s, &k, "a burn of an asset with no Asset record")?;
    let burned = a.burned.checked_add(x).ok_or(ExecError::Invariant("an asset's burned past 2^128"))?;
    typed::put(s, &k, &Asset { burned, ..a })
}

/// Deletes `Balance[kind, holder, asset]` and returns its amount, which
/// the caller burns.
fn take(s: &mut dyn StateWrite, kind: HolderKind, holder: &B32, asset: &B32) -> Result<u128, ExecError> {
    let k = keys::balance(kind, holder, asset);
    let x = typed::get::<Balance, _>(&*s, &k)?.amount;
    if x > 0 {
        records::remove(s, &k)?;
    }
    Ok(x)
}

/// While the deletion runs, a record that a rule deletes takes its
/// balance of the retired asset with it, burned (1.10, 3.6): a pending
/// credit's expiry, whose item phase 5 then finds without its Pending
/// record. Nothing when no deletion runs. Returns the amount deleted.
pub fn delete_retired(s: &mut dyn StateWrite, kind: HolderKind, holder: &B32) -> Result<u128, ExecError> {
    let Some(c) = cursor(&*s)? else { return Ok(0) };
    let x = take(s, kind, holder, &c.retired)?;
    burn(s, &c.retired, x)?;
    Ok(x)
}

/// What the switch step did (3.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Switched {
    /// Its work, outside the system budget (`chain_econ::switch::
    /// step_work_at`, at the new rule set's prices), and from rule version
    /// 18 the OutboxState read that writes SwitchJobs.
    pub work: u64,
    /// The open FeeShares it deleted, by slot, oldest first.
    pub shares_deleted: Vec<u64>,
    /// The two pools' retired balances, added to the retired asset's
    /// `burned`.
    pub burned: u128,
    /// 7.5's next day to settle as read before the step: phase 1's first.
    pub from_day: u32,
    /// The CurrencySwitch it wrote, with SwitchJobs' `jobsTo`.
    pub cursor: Cursor,
}

/// The switch step (3.6), once, at the activation slot of the entry whose
/// rule set `rules` changes the currency of the one before it, `prev`,
/// right after the entry is appended and before that slot's epoch
/// processing (5.1), on day `day`, S, in the block at `height`. Outside
/// the system budget. In order:
/// 1. every open FeeShare is deleted, by 7.3's walk from
///    `FeeShares.oldestSlot`, and FeeShares returns to rest;
/// 2. FEE_POOL's and FORFEIT_POOL's retired balances are deleted;
/// 3. each fee resource's FeeMarket takes its `minBaseFee` in `rules`;
/// 4. SettleCursor becomes (`finishedDay` S - 1, `day` 0, its `accounts`,
///    `prevDayEnd` and `dayEnd`, every other field at rest): a walk under
///    way stops between two units, its later days' DaySplits and its
///    SettleRange go, and the best-effort walk's `left` returns to 0
///    (`chain_econ::switch::settle_stop`, 7.5);
/// 5. `Asset[$6529]` is written with its ASSET number;
/// 6. CurrencySwitch is written at phase 1's first position, its
///    `offAccounts` the off-roster list's length; from rule version 18,
///    when the rule set before registers the outbox, SwitchJobs with
///    `jobsTo`, OutboxState's `count`, one read more (P61 1.31).
///    The action profile also snapshots the original currency's account
///    and pot counts. Each nonempty list gets its own retirement cursor.
///
/// Its price is the new rule set's (3.6 counts it in 5.4's read price).
/// A rule set whose section 7 values break 3.2's rules stops the block,
/// as the settle does.
pub fn step(s: &mut dyn StateWrite, prev: &Rules, rules: &Rules, day: u32, height: u64) -> Result<Switched, ExecError> {
    // 3.4 rule 6: the switch keeps vestRule, so this
    // step, reading the rule set before it, and the deletion's units,
    // reading the one in force, take 7.4's rule alike. `Schedule::check`
    // refuses an entry that changes it, so no valid schedule reaches this:
    // an internal check, never a verdict, as switch.py's switch_step
    // asserts it. A node that finds it false has a fault of its own, and
    // the block stops with nothing written.
    if prev.is_linear() != rules.is_linear() {
        return Err(ExecError::Invariant("a switch that changes vestRule"));
    }
    let (retired, cur) = (prev.currency_asset, rules.currency_asset);
    if chain_tx::ai_payments::preview(prev) || chain_tx::ai_payments::preview(rules) {
        preview::validate(prev, rules)?;
    }
    // 1. The live shares, 7.3's chain from the oldest. A share of amount 0
    // and totalWeight 0 has no record and reads as zero (4.1), its
    // `nextSlot` 0: FeeShares can name it the newest, after a block with no
    // fees at a slot whose W_s is 0 (vector zeroWeightLog). It is deleted,
    // listed and charged as any share, as switch.py's switch_step does.
    let fk = keys::fee_shares();
    let head = typed::get::<FeeShares, _>(&*s, &fk)?;
    let mut shares = Vec::new();
    let mut at = head.oldest_slot;
    while at != 0 {
        let k = keys::fee_share(at);
        let share = typed::get::<FeeShare, _>(&*s, &k)?;
        records::remove(s, &k)?;
        shares.push(at);
        if shares.len() > 1 << 20 {
            return Err(ExecError::Invariant("a FeeShares chain that loops"));
        }
        at = share.next_slot;
    }
    records::remove(s, &fk)?;
    // 2. The two pools.
    let mut burned = 0u128;
    for pool in [crate::fees::fee_pool(), crate::settle::forfeit_pool()] {
        let x = take(s, HolderKind::System, &pool, &retired)?;
        burned = burned.checked_add(x).ok_or(ExecError::Invariant("a burn past 2^128"))?;
    }
    // 7.4 under vestRule 2 in the rule set before (D181): FORFEIT_POOL's
    // return schedule goes with it.
    if prev.is_linear() {
        crate::settle::put_pool_entries(s, Vec::new())?;
    }
    // 3. The base fees at their floors: a base fee is a price in the
    // retired asset.
    for (id, r) in &rules.fee_resources {
        typed::put(s, &keys::fee_market(*id), &FeeMarket { base_fee: r.min_base_fee })?;
    }
    // 4. The settle and the best-effort walk stop, read first for the
    // cursor's bounds: SettleCursor with its walk's last day, and the
    // off-roster walk.
    let was = crate::awards::settle_cursor(&*s)?;
    let off = crate::off_roster::walk_state(&*s)?;
    let stop = sw::settle_stop(day, &was, &off);
    typed::put(s, &keys::settle_cursor(), &SettleCursorRecord::from(stop.cursor))?;
    if let Some((first, last)) = stop.day_splits {
        for d in first..=last {
            let k = keys::day_splits(d);
            if records::exists(&*s, &k)? {
                records::remove(s, &k)?;
            }
        }
    }
    if stop.settle_range {
        let k = keys::settle_range();
        if records::exists(&*s, &k)? {
            records::remove(s, &k)?;
        }
    }
    if let Some(w) = stop.off_walk {
        crate::off_roster::put_walk(s, &w)?;
    }
    // 5. $6529, with its ASSET number.
    let asset = Asset {
        kind: sw::ASSET_KIND_NATIVE,
        decimals: sw::ASSET_DECIMALS,
        cap: chain_econ::SUPPLY_CAP,
        issued: 0,
        burned: 0,
        controller: ZERO32,
        symbol: sw::ASSET_6529_SYMBOL.to_string(),
    };
    typed::put(s, &keys::asset(&cur), &asset)?;
    numbers::assign(s, numbers::kind::ASSET, &ZERO32, &cur, height)?;
    let bridge_reads = if chain_tx::ai_payments::preview(prev) {
        let (locked, reads) = preview::bridges(s, &retired)?;
        burned = burned.checked_add(locked).ok_or(ExecError::Invariant("bridge burn overflow"))?;
        reads
    } else {
        0
    };
    burn(s, &retired, burned)?;
    // 6. The deletion's cursor.
    let q = queue::head(&*s, queue::EXPIRY)?;
    let input = StepIn {
        retired,
        day,
        finished_day: was.finished_day,
        accounts: was.accounts,
        off_accounts: off.count,
        old_issuance_start_day: prev.issuance_start_day,
        principal_next: numbers::next(&*s, numbers::kind::PRINCIPAL, &ZERO32)?,
        address_next: numbers::next(&*s, numbers::kind::ADDRESS, &ZERO32)?,
        queue_head: (q.pending > 0).then_some(q.bucket),
    };
    let c = sw::switch_cursor(&input).map_err(econ)?;
    typed::put(s, &keys::currency_switch(), &CurrencySwitch::from(c))?;
    // Under vestRule 2 in the rule set before the switch, the step reads
    // ForfeitEntries too (D181, switch.py's switch_step).
    let prices = crate::Params::new(rules.clone())
        .switch_work(prev.is_linear())
        .ok_or(ExecError::Invariant("section 7's rule values break 3.2's rules"))?;
    let jobs_read = crate::jobs::switch_step(s, prev, &prices)?;
    let instrument_reads = if chain_tx::actions::active(prev) {
        accounts::begin(s, prev, rules)? + crate::handlers::nft_rights::pot::begin_retirement(s, prev, rules)?
    } else {
        0
    };
    let mut standing_read = 0;
    if chain_tx::standing::enabled(prev) {
        if !chain_tx::standing::enabled(rules)
            || rules.joint_version() != 20
            || prev.joint_version() != 19
            || retired != chain_tx::ids::asset_fake6529()
        {
            return Err(ExecError::Invariant("standing switch without continuation"));
        }
        let stop = numbers::next(s, 14, &ZERO32)?;
        if stop > 1 {
            records::write(
                s,
                &keys::st_retirement(),
                vec![chain_tx::schema::Value::Uint(1), chain_tx::schema::Value::Uint(stop.into())],
            )?;
        }
        standing_read = rules.prices().read();
    }
    let c = Cursor { jobs_to: crate::jobs::jobs_to(&*s)?.unwrap_or(0), ..c };
    Ok(Switched {
        work: sw::step_work_at(shares.len() as u64, &prices)
            + jobs_read
            + bridge_reads * prices.share()
            + instrument_reads
            + standing_read,
        shares_deleted: shares,
        burned,
        from_day: c.from_day,
        cursor: c,
    })
}

/// What the deletion did in a block (3.6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Deleted {
    /// Its work from the system budget: 1,000 and its units'.
    pub work: u64,
    /// Each unit, in the walk's order.
    pub units: Vec<Unit>,
    /// The amount its units deleted, added to the retired asset's
    /// `burned`.
    pub burned: u128,
    /// Whether it finished: CurrencySwitch deleted.
    pub finished: bool,
}

/// The state a block's units read, as it was at the block's start: no
/// unit reads what one before it in the block writes, but a job's
/// DeliveryJob, which chain-econ's `block_at` tracks as the units delete
/// jobs (chain-econ's `switch`). chain-econ's `View` gives no error, so
/// the first read that fails is kept and the block stops on it.
struct Reads<'a, V: StateView + ?Sized> {
    view: &'a V,
    retired: B32,
    failed: RefCell<Option<ExecError>>,
}

impl<V: StateView + ?Sized> Reads<'_, V> {
    fn or<T: Default>(&self, r: Result<T, ExecError>) -> T {
        r.unwrap_or_else(|e| {
            self.failed.borrow_mut().get_or_insert(e);
            T::default()
        })
    }
}

impl<V: StateView + ?Sized> sw::View for Reads<'_, V> {
    fn award_day_keys(&self, day: u32) -> u64 {
        self.or(typed::get::<AwardDay, _>(self.view, &keys::award_day(day)).map(|d| u64::from(d.keys)))
    }

    fn key_day_at(&self, day: u32, index: u64) -> Option<B32> {
        self.or((|| {
            let i = u32::try_from(index).map_err(|_| ExecError::Invariant("a day's key index past uint32"))?;
            let k = keys::key_day_at(day, i);
            match records::exists(self.view, &k)? {
                true => Ok(Some(typed::get::<KeyDayAt, _>(self.view, &k)?.key_id)),
                false => Ok(None),
            }
        })())
    }

    fn settle_account(&self, index: u64) -> (B32, u64) {
        self.or((|| {
            let i = u32::try_from(index).map_err(|_| ExecError::Invariant("an account index past uint32"))?;
            let a = typed::get_present::<SettleAccountAt, _>(
                self.view,
                &keys::settle_account_at(i),
                "a listed account with no SettleAccountAt",
            )?
            .account;
            let n = typed::get_present::<SettleAccount, _>(
                self.view,
                &keys::settle_account(&a),
                "a listed account with no SettleAccount",
            )?
            .buckets;
            Ok((a, u64::from(n)))
        })())
    }

    fn off_roster_at(&self, index: u64) -> B32 {
        self.or((|| {
            let i = u32::try_from(index).map_err(|_| ExecError::Invariant("an off-roster place past uint32"))?;
            let k = keys::off_roster_at(i);
            Ok(typed::get_present::<typed::OffRosterAt, _>(self.view, &k, "an off-roster place below offAccounts")?
                .account)
        })())
    }

    fn bucket_at(&self, account: &B32, index: u64) -> B32 {
        self.or((|| {
            let i = u32::try_from(index).map_err(|_| ExecError::Invariant("a bucket index past uint32"))?;
            let k = keys::bucket_at(account, i);
            Ok(typed::get_present::<BucketAt, _>(self.view, &k, "a listed key bucket with no BucketAt")?.key_id)
        })())
    }

    fn number_to_id(&self, kind: u8, number: u64) -> B32 {
        self.or(numbers::id_of(self.view, kind, &ZERO32, number))
    }

    fn queue_bucket_count(&self, bucket: u64) -> u64 {
        self.or(queue::bucket_count(self.view, queue::EXPIRY, bucket).map_err(ExecError::from))
    }

    fn pending_item(&self, bucket: u64, seq: u64) -> Option<(B32, bool)> {
        self.or((|| {
            // An item that has run is gone.
            if !records::exists(self.view, &keys::queue_item(queue::EXPIRY, bucket, seq))? {
                return Ok(None);
            }
            let it = queue::item(self.view, queue::EXPIRY, bucket, seq)?;
            if it.kind != crate::items::PENDING_EXPIRE {
                return Ok(None);
            }
            let id = it.object_ref;
            let holds = records::exists(self.view, &keys::pending(&id))?
                && records::exists(self.view, &keys::balance(HolderKind::Pending, &id, &self.retired))?;
            Ok(Some((id, holds)))
        })())
    }

    // From rule version 18 (P61 1.31): a DELIVERY_JOB_END item's class is
    // its data's first byte; a JOBS item's `objectRef` is its entry's
    // index, a CLAIM_END item's its job.
    fn job_item(&self, bucket: u64, seq: u64) -> Option<sw::JobItem> {
        self.or((|| {
            if !records::exists(self.view, &keys::queue_item(queue::EXPIRY, bucket, seq))? {
                return Ok(None);
            }
            let it = queue::item(self.view, queue::EXPIRY, bucket, seq)?;
            if it.kind != queue::DELIVERY_JOB_END {
                return Ok(None);
            }
            Ok(match it.data.first().copied() {
                // A JOBS item whose `objectRef` holds no uint64 names no
                // index, an item `crate::jobs::phase5_item` leaves as it is.
                Some(CLASS_JOBS) => word_u64(&it.object_ref).map(|index| sw::JobItem::Jobs { index }),
                Some(CLASS_CLAIM_END) => Some(sw::JobItem::ClaimEnd { job: it.object_ref }),
                _ => None,
            })
        })())
    }

    fn entry_jobs(&self, index: u64) -> Option<Vec<B32>> {
        self.or(crate::jobs::entry_jobs(self.view, index))
    }

    // A job's DeliveryJob, and whether it holds the retired asset, which
    // the unit that names it deletes (`crate::jobs::phase5_item`,
    // `crate::jobs::phase7_unit`).
    fn job(&self, job: &B32) -> sw::JobRead {
        match self.or(crate::jobs::job(self.view, job)) {
            None => sw::JobRead::Gone,
            Some(j) if j.asset == self.retired => sw::JobRead::Retired,
            Some(_) => sw::JobRead::Kept,
        }
    }

    // From rule version 19, phase 6 (P61 "Pools"): $6529's ASSET number,
    // which the switch step gave it, so one missing is broken state; and an
    // ASSET number's asset, with its pool when it is a pool's share.
    fn switch_asset_number(&self) -> u64 {
        let n = numbers::number_of(self.view, numbers::kind::ASSET, &ZERO32, &chain_tx::ids::asset_6529());
        self.or(n.and_then(|n| n.ok_or(ExecError::Invariant("phase 6 with no ASSET number for $6529"))))
    }

    fn asset_at(&self, number: u64) -> (B32, Option<B32>) {
        self.or((|| {
            let id = numbers::id_of(self.view, numbers::kind::ASSET, &ZERO32, number)?;
            let a = typed::get::<Asset, _>(self.view, &keys::asset(&id))?;
            Ok((id, (a.kind == sw::ASSET_KIND_LP).then_some(a.controller)))
        })())
    }
}

/// The deletion's units in a block, system work's switch step while
/// CurrencySwitch exists (3.6, 5.1): the first always runs, another only
/// while the block's deletion work is below `budget`, the system budget,
/// and fewer than `chunk_items`, `systemChunkItems`, units have run, at
/// the rule set's prices `prices` (`SettleRules::switch_work`). `linear`:
/// the rule set in force runs vestRule 2 (D181), so each bucket's unit
/// deletes its VestEntries too, and `prices` is then that rule set's table
/// with the entries' reads (`Params::switch_work(true)`), as switch.py's
/// bucket unit reads `SE.linear(rules)`. Each unit's
/// writes, the amounts deleted burned, and the cursor after the block, or
/// CurrencySwitch deleted once the walk passes its last position, and
/// SwitchJobs with it (P61 1.31). `None` when no deletion runs. A rule set
/// with no pools' walk: `deletion_with`'s without phase 6.
pub fn deletion(
    s: &mut dyn StateWrite,
    budget: u64,
    chunk_items: u64,
    prices: &sw::work::Prices,
    linear: bool,
) -> Result<Option<Deleted>, ExecError> {
    deletion_with(s, budget, chunk_items, prices, linear, false)
}

/// The deletion as system work runs it under the rule set in force `p`
/// (5.1): its prices, vestRule 2's entries where `p` vests linearly
/// (D181), `p`'s `systemChunkItems`, and phase 6 where `p` runs POOL_SWAP
/// (rule version 19, "Pools"). At the switch following the action profile,
/// standing holders come first, then accounts, pots, AI and the ordinary
/// phases. Each list gives up the block when it consumes its last item.
/// `system::deletion_then_settle` calls it.
pub fn deletion_in(s: &mut dyn StateWrite, budget: u64, p: &crate::Params) -> Result<Option<Deleted>, ExecError> {
    let linear = p.is_linear();
    let prices = p.switch_work(linear).ok_or(ExecError::Invariant("section 7's rule values break 3.2's rules"))?;
    let mut probe = 0u64;
    if chain_tx::standing::enabled(&p.rules) && p.rules.joint_version() == 20 {
        let k = keys::st_retirement();
        let raw = s.get(&k).map_err(records::AccessError::State)?;
        if let Some(raw) = raw {
            // Three fixed read allowances cover this cursor, CurrencySwitch and Asset.
            let fields = records::decode_value_at(&k, &raw).map_err(records::AccessError::Record)?;
            let switch = typed::get::<CurrencySwitch, _>(&*s, &keys::currency_switch())?;
            if switch.retired != chain_tx::ids::asset_fake6529() || p.currency_asset != chain_tx::ids::asset_6529() {
                return Err(ExecError::Invariant("invalid standing retirement assets"));
            }
            let u = |i: usize| {
                fields
                    .get(i)
                    .and_then(chain_tx::schema::Value::as_uint)
                    .and_then(|x| u64::try_from(x).ok())
                    .ok_or(ExecError::Invariant("standing retirement record"))
            };
            let mut next = u(0)?;
            let stop = u(1)?;
            if next == 0 || next >= stop || p.system_chunk_items == 0 {
                return Err(ExecError::Invariant("standing retirement interval"));
            }
            let mut burned = 0u128;
            let retired = chain_tx::ids::asset_fake6529();
            let read = p.rules.prices().read();
            let mut work = 3 * read;
            for i in 0..p.system_chunk_items {
                if next == stop || (i != 0 && work + 2 * read > budget) {
                    break;
                }
                let id = numbers::id_of(s, 14, &ZERO32, next)?;
                if id == ZERO32 {
                    return Err(ExecError::Invariant("missing standing number"));
                }
                burned = burned
                    .checked_add(take(s, crate::held_money::KIND, &id, &retired)?)
                    .ok_or(ExecError::Invariant("standing retirement overflow"))?;
                work += 2 * read;
                next += 1;
            }
            if next == stop {
                records::remove(s, &k)?;
            } else {
                records::write(
                    s,
                    &k,
                    vec![chain_tx::schema::Value::Uint(next.into()), chain_tx::schema::Value::Uint(stop.into())],
                )?;
            }
            burn(s, &retired, burned)?;
            return Ok(Some(Deleted { work, burned, units: vec![], finished: false }));
        }
        // Charge the missing StandingRetirement probe before later walks.
        probe = p.rules.prices().absent();
    }
    if accounts::eligible(&p.rules) {
        if let Some(mut d) = accounts::run(s, budget.saturating_sub(probe), p, &prices)? {
            d.work += probe;
            return Ok(Some(d));
        }
        probe += p.rules.prices().absent();
        if let Some(mut d) = crate::handlers::nft_rights::pot::delete_retired(s, budget.saturating_sub(probe), p)? {
            d.work += probe;
            return Ok(Some(d));
        }
        probe += p.rules.prices().absent();
    }
    let mut result = deletion_after_instruments(s, budget.saturating_sub(probe), p, linear, prices)?;
    if let Some(d) = &mut result {
        d.work += probe;
    }
    Ok(result)
}

fn deletion_after_instruments(
    s: &mut dyn StateWrite,
    budget: u64,
    p: &crate::Params,
    linear: bool,
    prices: sw::work::Prices,
) -> Result<Option<Deleted>, ExecError> {
    if chain_tx::ai_payments::accounting(&p.rules) && p.rules.joint_version() == preview::NEXT {
        if p.currency_asset != chain_tx::ids::asset_6529() {
            return Err(ExecError::Invariant("wrong currency for the preview switch"));
        }
        if let Some(c) = cursor(&*s)? {
            if c.retired != chain_tx::ids::asset_fake6529() {
                return Err(ExecError::Invariant("wrong retired asset"));
            }
            if let Some(done) = preview::run(s, budget, u64::from(p.system_chunk_items), &prices)? {
                return Ok(Some(done));
            }
            // The index head and blob count were empty. Charge the two
            // probes and the cursor check before the existing walk.
            let probes = prices.share() * 2 + prices.block();
            let mut result = deletion_with(
                s,
                budget.saturating_sub(probes),
                u64::from(p.system_chunk_items),
                &prices,
                linear,
                p.pools(),
            )?;
            if let Some(d) = &mut result {
                d.work += probes;
            }
            return Ok(result);
        }
        return Ok(None);
    }
    deletion_with(s, budget, u64::from(p.system_chunk_items), &prices, linear, p.pools())
}

/// `deletion` in a rule set that may run pools: with `pools`, the rule set
/// in force runs POOL_SWAP (rule version 19, "Pools"), the walk has phase
/// 6, POOLS, after phase 5: the assets numbered between $fake6529 and
/// $6529, each pool share's pool losing its reserve of the retired asset,
/// burned. Without, phase 6 has no position.
pub fn deletion_with(
    s: &mut dyn StateWrite,
    budget: u64,
    chunk_items: u64,
    prices: &sw::work::Prices,
    linear: bool,
    pools: bool,
) -> Result<Option<Deleted>, ExecError> {
    let Some(c) = cursor(&*s)? else { return Ok(None) };
    let c = Cursor { pools, ..c };
    let b = {
        let reads = Reads { view: &*s, retired: c.retired, failed: RefCell::new(None) };
        let b = sw::block_at(c, &reads, budget, chunk_items, prices);
        if let Some(e) = reads.failed.into_inner() {
            return Err(e);
        }
        // A stored cursor that `Cursor::check` refuses, a phase outside 1
        // to 7, a phase with no position (phase 6 without pools, phase 7
        // with no SwitchJobs), `next` outside its phase's range or `sub` at or
        // past `subEnd`, is a CurrencySwitch no step or block writes:
        // broken state, which stops the block.
        b.map_err(|_| ExecError::Invariant("a CurrencySwitch cursor no switch step or deletion writes"))?
    };
    let mut burned = 0u128;
    for u in &b.units {
        let x = apply(s, &c.retired, &u.action, linear)?;
        burned = burned.checked_add(x).ok_or(ExecError::Invariant("a burn past 2^128"))?;
    }
    burn(s, &c.retired, burned)?;
    match b.cursor {
        Some(next) => typed::put(s, &keys::currency_switch(), &CurrencySwitch::from(next))?,
        // Phase 7 is the last phase: SwitchJobs goes when it ends.
        None => {
            records::remove(s, &keys::currency_switch())?;
            crate::jobs::phase7_end(s)?;
        }
    }
    Ok(Some(Deleted { work: b.work, units: b.units, burned, finished: b.cursor.is_none() }))
}

/// One unit's writes, a bucket's VestEntries among them under vestRule 2
/// (`linear`) and a delivery job's; returns the amount it deleted.
fn apply(s: &mut dyn StateWrite, retired: &B32, a: &Action, linear: bool) -> Result<u128, ExecError> {
    let index = |i: u64| u32::try_from(i).map_err(|_| ExecError::Invariant("an index past uint32"));
    match *a {
        Action::EmptyDay { day } => {
            records::remove(s, &keys::award_day(day))?;
            Ok(0)
        }
        Action::KeyIndex { day, index: i, key, closes_day } => {
            if let Some(k) = key {
                records::remove(s, &keys::key_day_at(day, index(i)?))?;
                records::remove(s, &keys::key_day(day, &k))?;
            }
            if closes_day {
                records::remove(s, &keys::award_day(day))?;
            }
            Ok(0)
        }
        Action::Bucket { account, key, .. } => {
            let h = crate::awards::holder(&account, &key);
            let x = take(s, HolderKind::Unvested, &h, retired)?;
            let y = take(s, HolderKind::FeeAccrual, &h, retired)?;
            // 7.4 under vestRule 2 (D181): the deleted balance's VestEntries
            // go with it. Under vestRule 1 a bucket has none, and the unit
            // neither reads nor writes them.
            if linear {
                crate::settle::put_vest_entries(s, &account, &key, Vec::new())?;
            }
            // 7.6's daily record to 0, its place and lastDay kept; a record
            // left all zero is deleted (4.1).
            let bk = keys::bucket(&account, &key);
            if records::exists(&*s, &bk)? {
                let b = typed::get::<Bucket, _>(&*s, &bk)?;
                typed::put(s, &bk, &Bucket { index: b.index, last_day: b.last_day, ..Bucket::default() })?;
            }
            x.checked_add(y).ok_or(ExecError::Invariant("a burn past 2^128"))
        }
        Action::Number { kind, id, .. } => {
            let holder = match kind {
                sw::H_PRINCIPAL => HolderKind::Principal,
                sw::H_ADDRESS => HolderKind::Address,
                _ => return Err(ExecError::Invariant("a numbered holder of another kind")),
            };
            let x = take(s, holder, &id, retired)?;
            let y = take(s, HolderKind::Claimable, &id, retired)?;
            x.checked_add(y).ok_or(ExecError::Invariant("a burn past 2^128"))
        }
        Action::EmptyQueueBucket { .. } | Action::QueueItem { delete_pending: None, .. } => Ok(0),
        Action::QueueItem { delete_pending: Some(id), .. } => {
            // Its Pending and its retired balance go, and both counts fall;
            // the QueueItem stays and does nothing when it runs (4.4).
            let pk = keys::pending(&id);
            let pen = typed::get_present::<Pending, _>(&*s, &pk, "a pending credit to delete with no Pending")?;
            for k in [
                keys::pending_count(PendingCount::SENDER, &pen.sender),
                keys::pending_count(PendingCount::RECIPIENT, &address_word(&pen.recipient)),
            ] {
                let c = typed::get::<PendingCount, _>(&*s, &k)?;
                let open = c.open.checked_sub(1).ok_or(ExecError::Invariant("an open count below zero"))?;
                typed::put(s, &k, &PendingCount { open, ..c })?;
            }
            records::remove(s, &pk)?;
            take(s, HolderKind::Pending, &id, retired)
        }
        // From rule version 18 (P61 1.31): each job the item or the index
        // names that holds the retired asset loses its escrow and its
        // DeliveryJob; the item, EntryJobs, OutboxEntry and ResultExport
        // stay.
        Action::DeliveryJobEnd { bucket, seq, .. } => {
            let it = queue::item(&*s, queue::EXPIRY, bucket, seq)?;
            crate::jobs::phase5_item(s, &it, retired)
        }
        Action::Jobs { index } => crate::jobs::phase7_unit(s, index, retired),
        // From rule version 19, phase 6 (P61 "Pools"): a pool's share's
        // pool loses its reserve of the retired asset; another asset,
        // nothing.
        Action::NoAssetNumbers | Action::AssetNumber { pool: None, .. } => Ok(0),
        Action::AssetNumber { pool: Some(pool), .. } => take(s, HolderKind::PoolReserve, &pool, retired),
    }
}
