//! CHAIN-SPEC 7.5's off-roster list and its best-effort walk over state
//! (the reference, move 4). The arithmetic and the decisions are
//! chain-econ's `daily` (`OffRosterWalk`, `off_unit`, `off_roster_share`,
//! `off_credits`, `dust_closes`, `listing_leaves_off_roster`); the records
//! are this module's, in the reference `settle.py`'s order
//! (`_to_off_roster`, `_from_off_roster`, `_finish`'s top-up,
//! `off_roster_walk`).
//!
//! ```text
//! OffRosterAt[uint32 i] = (bytes32 account)       i below OffRosterWalk.count
//! OffRosterAccount[bytes32 account] = (uint32 place)   its index plus 1
//! OffRosterWalk = (uint32 count, uint32 next, uint32 left)
//! ```
//!
//! - **A leaver** (`push`): an account whose settle list holds only its own
//!   bucket, which still holds something, leaves the settle's list at the
//!   unit that closes it (the settle's driver: `daily::close_account`, then
//!   the cursor's `unlist`) and joins the end of the off-roster list here,
//!   unless it kept its place there through a switch's deletion (3.6).
//! - **A removal** (`remove`) keeps the pass's order (`OffRosterWalk::
//!   remove`): an account back on the settle's list (`on_listing`), one whose
//!   own bucket closed or went, leaves this way.
//! - **A walk's finish** (`top_up`) lets the best-effort walk take
//!   `ceil(count / offRosterSettleDays)` more accounts, a new pass from 0
//!   when the last one reached the list's end.
//! - **The best-effort walk** (`walk`), a system step after the work that
//!   must end within its day and before the roster scan, outside 3.2's 70%
//!   rule (5.1): its units run while its work is below the lesser of its
//!   share of the system budget (`offRosterWorkBps`) and the room the
//!   block's other steps left, at most `systemChunkItems`, and none while a
//!   switch's deletion runs. A unit settles an account's own bucket's
//!   pending days to `finishedDay` by the closed form and pays once, or
//!   [L] folds it exactly into its receiver's on its first pending day;
//!   then 7.4's vestDust close. Those are the settle's own work, which the
//!   settle's driver lends the walk (`OwnSide`): this module writes only
//!   OffRosterAt, OffRosterAccount and OffRosterWalk.

use chain_econ::daily::{self, Credits, OffRosterWalk, OffUnit, SettleRules};
use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::{B32, ZERO32};

use crate::consensus::Cx8;
use crate::error::ExecError;
use crate::money;
use crate::params::Env;
use crate::settle::{At, Credit, Unit};
use crate::typed;

fn econ(_: chain_econ::Error) -> ExecError {
    ExecError::Invariant("the off-roster list out of step")
}

/// `OffRosterWalk`, all zero when absent.
pub fn walk_state<V: StateView + ?Sized>(s: &V) -> Result<OffRosterWalk, ExecError> {
    let r = typed::get::<typed::OffRosterWalk, _>(s, &keys::off_roster_walk())?;
    Ok(OffRosterWalk { count: r.count, next: r.next, left: r.left })
}

/// Writes `OffRosterWalk`; with an empty list and nothing left to take, its
/// record goes (`OffRosterWalk::record`).
pub(crate) fn put_walk(s: &mut dyn StateWrite, w: &OffRosterWalk) -> Result<(), ExecError> {
    let r = w.record().map_or_else(typed::OffRosterWalk::default, |w| typed::OffRosterWalk {
        count: w.count,
        next: w.next,
        left: w.left,
    });
    typed::put(s, &keys::off_roster_walk(), &r)
}

/// The account at place `i`, which an invariant says is there.
fn at<V: StateView + ?Sized>(s: &V, i: u32) -> Result<B32, ExecError> {
    let r = typed::get_present::<typed::OffRosterAt, _>(s, &keys::off_roster_at(i), "an off-roster place below count")?;
    Ok(r.account)
}

/// Account `a` at place `i`: its OffRosterAt and its OffRosterAccount.
fn put_place(s: &mut dyn StateWrite, i: u32, a: &B32) -> Result<(), ExecError> {
    typed::put(s, &keys::off_roster_at(i), &typed::OffRosterAt { account: *a })?;
    let place = daily::place_of(i).map_err(econ)?;
    typed::put(s, &keys::off_roster_account(a), &typed::OffRosterAccount { place })
}

/// Whether account `a` is on the off-roster list.
pub fn on_list<V: StateView + ?Sized>(s: &V, a: &B32) -> Result<bool, ExecError> {
    Ok(records::exists(s, &keys::off_roster_account(a))?)
}

/// A leaver joins the end of the off-roster list (settle._to_off_roster's
/// second half; the settle's driver has taken it off the settle's list).
/// An account that kept its place through a switch's deletion (3.6) takes
/// that place again: nothing is written. The settle's driver calls it at
/// the unit that closes the account, when `daily::close_account` gives
/// OffRoster, after its cursor's `unlist` and `account_done(true)`.
pub fn push(s: &mut dyn StateWrite, a: &B32) -> Result<(), ExecError> {
    if on_list(&*s, a)? {
        return Ok(());
    }
    let mut w = walk_state(&*s)?;
    let i = w.push().map_err(econ)?;
    put_place(s, i, a)?;
    put_walk(s, &w)
}

/// Account `a` leaves the off-roster list, keeping the pass's order
/// (settle._from_off_roster, `OffRosterWalk::remove`): the moves in
/// order, then the old last place and `a`'s OffRosterAccount go.
pub fn remove(s: &mut dyn StateWrite, a: &B32) -> Result<(), ExecError> {
    let place = typed::get_present::<typed::OffRosterAccount, _>(
        &*s,
        &keys::off_roster_account(a),
        "an account removed from an off-roster list it is not on",
    )?
    .place;
    let i = daily::index_of(place).map_err(econ)?;
    if at(&*s, i)? != *a {
        return Err(ExecError::Invariant("an off-roster place that names another account"));
    }
    let mut w = walk_state(&*s)?;
    let moves = w.remove(i).map_err(econ)?;
    for m in moves.moves.iter().flatten() {
        let moved = at(&*s, m.from)?;
        put_place(s, m.to, &moved)?;
    }
    records::remove(s, &keys::off_roster_at(moves.deleted))?;
    records::remove(s, &keys::off_roster_account(a))?;
    put_walk(s, &w)
}

/// When the settle lists account `a` again (its list_account, for an
/// account with no SettleAccount, before listing it), it leaves the
/// off-roster list at once, unless a switch's deletion runs (3.6),
/// through which it keeps its place for the deletion's walk by position;
/// the best-effort walk removes it when it next takes that place.
pub fn on_listing(s: &mut dyn StateWrite, a: &B32) -> Result<(), ExecError> {
    let switch = switch_under_way(&*s)?;
    on_listing_at(s, a, switch)
}

/// `on_listing` with the switch's state given.
fn on_listing_at(s: &mut dyn StateWrite, a: &B32, switch_under_way: bool) -> Result<(), ExecError> {
    if daily::listing_leaves_off_roster(on_list(&*s, a)?, switch_under_way) {
        remove(s, a)?;
    }
    Ok(())
}

/// Whether a switch's deletion runs (3.6): CurrencySwitch exists. It keeps
/// every off-roster place and the best-effort walk takes no account.
pub fn switch_under_way<V: StateView + ?Sized>(s: &V) -> Result<bool, ExecError> {
    crate::switch::under_way(s)
}

/// A walk's finish (settle._finish): the best-effort walk may take
/// `ceil(count / offRosterSettleDays)` more accounts, up to the list's
/// length, and a pass that reached the list's end starts again from 0. The
/// settle's driver calls it right after its cursor's `finish()`.
pub fn top_up(s: &mut dyn StateWrite, rules: &SettleRules) -> Result<(), ExecError> {
    let mut w = walk_state(&*s)?;
    w.top_up(rules.off_roster_settle_days).map_err(econ)?;
    put_walk(s, &w)
}

/// What the settle's driver lends the best-effort walk: the parts of its
/// unit that are the settle's own, so this module neither copies them nor
/// writes the driver's records. `Walk` lends settle.rs's own functions
/// (the frozen seam with the settle's driver); the tests lend a stand-in.
pub(crate) trait OwnSide {
    /// What an own bucket's settle or fold reports, for the block's log.
    type Detail;
    /// The account `a`'s payouts reach (1.13, 5.7): itself, a bound
    /// address's principal, or a MERGING or MERGED principal's receiver.
    fn receiver(&self, s: &dyn StateWrite, a: &B32) -> Result<B32, ExecError>;
    /// 7.4 over own bucket (a, 0)'s days `first` to `last`, each day's step
    /// its Incident's (no held step), by chain-econ's `settle_days`, and
    /// its payout once with `credits`: its balances, FORFEIT_POOL, its
    /// record (its `cycle` `last`, or gone when idle) and its credits
    /// (settle.settle_bucket with `held` False). Returns the unit's work
    /// past `settled`: the days' extras and the payout's.
    fn settle_own(
        &mut self,
        s: &mut dyn StateWrite,
        a: &B32,
        first: u32,
        last: u32,
        credits: &mut Credits,
    ) -> Result<(u64, Self::Detail), ExecError>;
    /// [L] 7.5's exact fold of a's own bucket on `day` into `to`'s own,
    /// forfeiting by `step` first (settle.fold_own_exact with `credits`):
    /// the receiving bucket's earlier days first, or the moved part's later
    /// days at once (`daily::own_fold`), `to` listed when it is not and
    /// joining the walk under way. Returns its work past `fold_linked`.
    fn fold_own(
        &mut self,
        s: &mut dyn StateWrite,
        a: &B32,
        to: &B32,
        day: u32,
        step: u8,
        credits: &mut Credits,
    ) -> Result<(u64, Self::Detail), ExecError>;
    /// 7.4's vestDust close of an off-roster account's own bucket: its
    /// Bucket record goes (settle.rs keeps every Bucket write).
    fn delete_own_bucket(&mut self, s: &mut dyn StateWrite, a: &B32) -> Result<(), ExecError>;
}

/// One unit of the best-effort walk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OffRan<D> {
    pub account: B32,
    /// What it did (`daily::off_unit`).
    pub kind: OffUnit,
    /// Its work: `OffUnit::work` and what the settle's driver reported.
    pub work: u64,
    /// 7.4's vestDust close: its own bucket, holding nothing, lost its
    /// record.
    pub closed: bool,
    /// It left the list: a `Leave`, or its own bucket gone.
    pub removed: bool,
    /// The settle's or the fold's report.
    pub detail: Option<D>,
}

/// The best-effort walk in a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OffRun<D> {
    pub work: u64,
    pub units: Vec<OffRan<D>>,
}

impl<D> Default for OffRun<D> {
    fn default() -> Self {
        OffRun { work: 0, units: Vec::new() }
    }
}

/// What the walk reads of the rule set and the block: the settle's rule
/// values (`offRosterWorkBps`, `offRosterSettleDays`, `maxPayoutCredits`
/// and the prices), `systemWorkBps` and TXS's `maxRu` for its share,
/// `systemChunkItems`, and whether a switch's deletion runs.
pub struct OffRules<'a> {
    pub settle: &'a SettleRules,
    pub system_work_bps: u16,
    pub txs_max_ru: u64,
    pub chunk_items: u64,
    pub switch_under_way: bool,
    /// The currency, `currencyAsset` (3.6): the balances the vestDust
    /// close reads.
    pub cur: B32,
}

/// 7.5's best-effort walk of the off-roster list in a block, with `room`
/// the system budget the block's other steps left
/// (settle.off_roster_walk). Its units run while its work is below the
/// lesser of its share, `offRosterWorkBps` of the system budget
/// (`daily::off_roster_share`), and `room`, at most `systemChunkItems`,
/// and none while a switch's deletion runs; unlike the settle's walk, its
/// first unit waits for the room too. A unit takes the account at `next`
/// (`daily::off_unit`):
/// - one back on the settle's list, or whose own bucket is gone, leaves
///   the list, uncounted;
/// - one settled through `finishedDay` already is passed over, uncounted;
/// - any other settles its own bucket's pending days, or [L] folds it, with
///   the walk's own credits (`daily::off_credits`), outside
///   `maxSettleCredits`; then 7.4's vestDust close, and the account leaves
///   the list when its own bucket is gone, else the walk moves past it.
///
/// `left` falls by one for each counted unit, within the list's length.
pub(crate) fn walk_with<O: OwnSide>(
    s: &mut dyn StateWrite,
    own: &mut O,
    rules: &OffRules<'_>,
    room: u64,
) -> Result<OffRun<O::Detail>, ExecError> {
    let mut run = OffRun::default();
    let share = daily::off_roster_share(rules.settle.off_roster_work_bps, rules.system_work_bps, rules.txs_max_ru)
        .map_err(econ)?;
    let cap = share.min(room);
    let fin = crate::awards::cursor(&*s)?.finished_day;
    let prices = rules.settle.work();
    loop {
        let w = walk_state(&*s)?;
        let units = run.units.len() as u64;
        if !daily::off_unit_may_start(&w, units, run.work, cap, rules.chunk_items, rules.switch_under_way) {
            break;
        }
        let a = at(&*s, w.next)?;
        let bucket = keys::bucket(&a, &ZERO32);
        let own_cycle = match records::exists(&*s, &bucket)? {
            true => Some(typed::get::<typed::Bucket, _>(&*s, &bucket)?.cycle),
            false => None,
        };
        let on_settle = records::exists(&*s, &keys::settle_account(&a))?;
        let to = own.receiver(&*s, &a)?;
        let kind = daily::off_unit(&a, on_settle, own_cycle, fin, &to).map_err(econ)?;
        let mut ran = OffRan {
            account: a,
            kind,
            work: kind.work(&prices, run.units.is_empty()),
            closed: false,
            removed: false,
            detail: None,
        };
        let left_before = w.left;
        match kind {
            OffUnit::Leave => {
                remove(s, &a)?;
                ran.removed = true;
            }
            OffUnit::Pass => {
                let mut w = w;
                w.advance().map_err(econ)?;
                put_walk(s, &w)?;
            }
            OffUnit::Settle { .. } | OffUnit::FoldOwn { .. } => {
                let mut credits = daily::off_credits(rules.settle.max_payout_credits);
                let (more, detail) = match kind {
                    OffUnit::Settle { first, last } => own.settle_own(s, &a, first, last, &mut credits)?,
                    OffUnit::FoldOwn { day, into } => {
                        let step = crate::settle::incident_step(&*s, &a, day)?;
                        own.fold_own(s, &a, &into, day, step, &mut credits)?
                    }
                    OffUnit::Leave | OffUnit::Pass => unreachable!("matched above"),
                };
                ran.work = ran.work.saturating_add(more);
                ran.detail = Some(detail);
                // 7.4's vestDust close: an own bucket its unit left holding
                // nothing, no claimable and no fees, its last dust released.
                if records::exists(&*s, &bucket)? {
                    let u = money::balance(&*s, HolderKind::Unvested, &a, &rules.cur)?;
                    let phi = money::balance(&*s, HolderKind::FeeAccrual, &a, &rules.cur)?;
                    let claimable = crate::delivery::get(&*s, &a, &rules.cur)?.claimable();
                    if daily::dust_closes(u, phi, claimable) {
                        own.delete_own_bucket(s, &a)?;
                        ran.closed = true;
                    }
                }
                if records::exists(&*s, &bucket)? {
                    let mut w = walk_state(&*s)?;
                    w.advance().map_err(econ)?;
                    put_walk(s, &w)?;
                } else {
                    remove(s, &a)?;
                    ran.removed = true;
                }
            }
        }
        // A removal shortens the list, never what is left beyond it.
        let mut w = walk_state(&*s)?;
        w.unit_done(left_before, kind.counted()).map_err(econ)?;
        put_walk(s, &w)?;
        run.work = run.work.saturating_add(ran.work);
        run.units.push(ran);
    }
    Ok(run)
}

/// 7.5's best-effort walk as system work's step after the rating scan and
/// before the roster scan (5.1, system.rs's `OffRosterWalk`). It reads the
/// rule set in force from `env`, the settle's own operations are
/// settle.rs's (`SettleSide`), and it keeps the units it ran for the
/// caller to read after the call. `budget` is unused: the walk's share is
/// the rule set's `offRosterWorkBps` (`daily::off_roster_share`), and its
/// cap the lesser of that and `left`.
#[derive(Default)]
pub struct Walk {
    /// The units of the last call, each with settle.rs's report and the
    /// credits its payout made.
    pub units: Vec<OffRan<(Unit, Vec<Credit>)>>,
}

impl Walk {
    pub fn new() -> Walk {
        Walk::default()
    }
}

impl crate::system::OffRosterWalk for Walk {
    fn walk(
        &mut self,
        s: &mut dyn StateWrite,
        env: &Env<'_>,
        cx: &Cx8<'_>,
        _: u64,
        left: u64,
    ) -> Result<u64, ExecError> {
        self.units.clear();
        // With no account to take, the walk reads nothing more: the rule
        // set's section 7 values are read only when it runs, as the
        // settle's are.
        if !walk_state(&*s)?.may_take() {
            return Ok(0);
        }
        let p = env.params;
        // 7.4 under vestRule 2 (D181): the linear rule's day A from the
        // block's schedule.
        let rules =
            p.settle_rules_in(cx.sched).ok_or(ExecError::Invariant("section 7's rule values break 3.2's rules"))?;
        let at = At { block: env.block, params: p, rules: &rules };
        let cursor = crate::awards::cursor(&*s)?.into();
        let mut side = SettleSide { at: &at, cursor };
        let off = OffRules {
            settle: &rules,
            system_work_bps: p.system_work_bps,
            txs_max_ru: p.txs_max_ru(),
            chunk_items: p.system_chunk_items.into(),
            switch_under_way: switch_under_way(&*s)?,
            cur: p.currency_asset,
        };
        let run = walk_with(s, &mut side, &off, left)?;
        self.units = run.units;
        Ok(run.work)
    }
}

/// The settle's own operations, settle.rs's functions over the block's
/// `At` and the cursor as it stands in state, with no held step (the seam
/// frozen with the settle's driver).
struct SettleSide<'a> {
    at: &'a At<'a>,
    cursor: daily::SettleCursor,
}

impl OwnSide for SettleSide<'_> {
    type Detail = (Unit, Vec<Credit>);

    fn receiver(&self, s: &dyn StateWrite, a: &B32) -> Result<B32, ExecError> {
        crate::settle::receiver(s, a, self.at.params.reads_through_bindings())
    }

    fn settle_own(
        &mut self,
        s: &mut dyn StateWrite,
        a: &B32,
        first: u32,
        last: u32,
        credits: &mut Credits,
    ) -> Result<(u64, Self::Detail), ExecError> {
        let (mut work, mut out) = (0, Vec::new());
        let u = crate::settle::settle_bucket(
            s,
            self.at,
            &self.cursor,
            a,
            &ZERO32,
            first,
            last,
            false,
            credits,
            &mut work,
            &mut out,
            // An own bucket reads no KeyDay, so no mark (7.5).
            None,
        )?;
        Ok((work, (u, out)))
    }

    fn fold_own(
        &mut self,
        s: &mut dyn StateWrite,
        a: &B32,
        to: &B32,
        day: u32,
        step: u8,
        credits: &mut Credits,
    ) -> Result<(u64, Self::Detail), ExecError> {
        let (mut work, mut out) = (0, Vec::new());
        let u =
            crate::settle::fold_own_exact(s, self.at, &self.cursor, a, to, day, step, credits, &mut work, &mut out)?;
        Ok((work, (u, out)))
    }

    fn delete_own_bucket(&mut self, s: &mut dyn StateWrite, a: &B32) -> Result<(), ExecError> {
        crate::settle::delete_own_bucket(s, a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use chain_econ::daily::{SettlePrices, SettleValues};
    use chain_state::State;

    fn acct(i: u8) -> B32 {
        let mut a = [0u8; 32];
        a[12..].copy_from_slice(&[i; 20]);
        a
    }

    fn list(s: &State) -> Vec<B32> {
        let w = walk_state(s).unwrap();
        (0..w.count).map(|i| at(s, i).unwrap()).collect()
    }

    /// Every place names its account, and every account its place.
    fn consistent(s: &State) {
        for (i, a) in list(s).iter().enumerate() {
            let p = typed::get::<typed::OffRosterAccount, _>(s, &keys::off_roster_account(a)).unwrap().place;
            assert_eq!(p as usize, i + 1);
        }
    }

    /// Leavers join the end; a removal keeps the pass's order, place and
    /// account agreeing; the list empty, its OffRosterWalk record goes.
    /// Mutants: a removal that leaves the moved account's OffRosterAccount
    /// at its old place, a second push of an account on the list.
    #[test]
    fn join_and_remove() {
        let mut s = State::new();
        let a: Vec<B32> = (1..=5).map(acct).collect();
        for x in &a {
            push(&mut s, x).unwrap();
        }
        push(&mut s, &a[0]).unwrap();
        assert_eq!(list(&s), a, "a place kept: no second push");
        // The pass has taken three: W0 leaves, W2 takes its place, W4 W2's.
        let w = walk_state(&s).unwrap();
        put_walk(&mut s, &OffRosterWalk { next: 3, left: 2, ..w }).unwrap();
        remove(&mut s, &a[0]).unwrap();
        assert_eq!(list(&s), vec![a[2], a[1], a[4], a[3]]);
        assert_eq!(walk_state(&s).unwrap(), OffRosterWalk { count: 4, next: 2, left: 2 });
        consistent(&s);
        assert!(!on_list(&s, &a[0]).unwrap());
        assert!(remove(&mut s, &a[0]).is_err(), "not on the list");
        for x in [a[3], a[2], a[1], a[4]] {
            remove(&mut s, &x).unwrap();
            consistent(&s);
        }
        assert_eq!(walk_state(&s).unwrap(), OffRosterWalk::default());
        assert!(!records::exists(&s, &keys::off_roster_walk()).unwrap(), "no record for an empty list");
    }

    /// An account the settle lists again leaves the list at once, unless a
    /// switch's deletion runs. A walk's finish tops up `left`. Mutant: the
    /// listing's switch ignored.
    #[test]
    fn a_listing_and_the_top_up() {
        let mut s = State::new();
        let rules = SettleRules::new(SettleValues::V1, SettlePrices::L).unwrap();
        for i in 1..=3 {
            push(&mut s, &acct(i)).unwrap();
        }
        on_listing_at(&mut s, &acct(2), true).unwrap();
        assert_eq!(list(&s).len(), 3, "kept through a switch");
        on_listing(&mut s, &acct(2)).unwrap();
        on_listing(&mut s, &acct(2)).unwrap();
        assert_eq!(list(&s), vec![acct(1), acct(3)], "left once; not on the list after");
        top_up(&mut s, &rules).unwrap();
        assert_eq!(walk_state(&s).unwrap(), OffRosterWalk { count: 2, next: 0, left: 1 }, "ceil(2 / 7)");
    }

    /// A stand-in for the settle's driver: a settle releases
    /// `release` of the own bucket's U, a fold moves it all; each reports
    /// its days.
    struct Stub {
        release: fn(u128) -> u128,
        to: Option<(B32, B32)>,
        extra: u64,
    }

    impl OwnSide for Stub {
        type Detail = (u32, u32);
        fn receiver(&self, _: &dyn StateWrite, a: &B32) -> Result<B32, ExecError> {
            Ok(match self.to {
                Some((x, to)) if x == *a => to,
                _ => *a,
            })
        }
        fn settle_own(
            &mut self,
            s: &mut dyn StateWrite,
            a: &B32,
            first: u32,
            last: u32,
            credits: &mut Credits,
        ) -> Result<(u64, (u32, u32)), ExecError> {
            assert_eq!(*credits, daily::off_credits(1_024), "the walk's own credits");
            let u = money::balance(&*s, HolderKind::Unvested, a, &chain_tx::ids::asset_fake6529())?;
            money::debit(s, HolderKind::Unvested, a, &chain_tx::ids::asset_fake6529(), (self.release)(u))?;
            let bk = keys::bucket(a, &ZERO32);
            let b = typed::get::<typed::Bucket, _>(&*s, &bk)?;
            typed::put(s, &bk, &typed::Bucket { cycle: last, ..b })?;
            Ok((self.extra, (first, last)))
        }
        fn fold_own(
            &mut self,
            s: &mut dyn StateWrite,
            a: &B32,
            to: &B32,
            day: u32,
            _: u8,
            _: &mut Credits,
        ) -> Result<(u64, (u32, u32)), ExecError> {
            let u = money::balance(&*s, HolderKind::Unvested, a, &chain_tx::ids::asset_fake6529())?;
            money::debit(s, HolderKind::Unvested, a, &chain_tx::ids::asset_fake6529(), u)?;
            money::credit(s, HolderKind::Unvested, to, &chain_tx::ids::asset_fake6529(), u)?;
            records::remove(s, &keys::bucket(a, &ZERO32))?;
            Ok((0, (day, day)))
        }
        fn delete_own_bucket(&mut self, s: &mut dyn StateWrite, a: &B32) -> Result<(), ExecError> {
            Ok(records::remove(s, &keys::bucket(a, &ZERO32))?)
        }
    }

    /// An off-roster account with own bucket `cycle` and unvested `u`.
    fn off(s: &mut State, a: &B32, cycle: u32, u: u128) {
        typed::put(s, &keys::bucket(a, &ZERO32), &typed::Bucket { cycle, ..typed::Bucket::default() }).unwrap();
        if u > 0 {
            money::credit(s, HolderKind::Unvested, a, &chain_tx::ids::asset_fake6529(), u).unwrap();
        }
        push(s, a).unwrap();
    }

    fn finished(s: &mut State, day: u32) {
        let c = crate::awards::cursor(&*s).unwrap();
        typed::put(s, &keys::settle_cursor(), &typed::SettleCursorRecord { finished_day: day, ..c }).unwrap();
    }

    fn off_rules(rules: &SettleRules, switch_under_way: bool) -> OffRules<'_> {
        OffRules {
            settle: rules,
            system_work_bps: 1_000,
            txs_max_ru: 20_000_000,
            chunk_items: 64,
            switch_under_way,
            cur: chain_tx::ids::asset_fake6529(),
        }
    }

    /// offRosterOrder's pass, over state: A at or below vestDust closes and
    /// leaves; D, settled through finishedDay already, takes A's place and
    /// is passed over uncounted; B and C settle. The pass ends at the
    /// list's end with one left. Each unit's work is its `OffUnit::work`
    /// and the driver's. Mutants: a pass-over counted, a close that keeps
    /// the record.
    #[test]
    fn a_pass_over_state() {
        let mut s = State::new();
        let rules =
            SettleRules::new(SettleValues { off_roster_settle_days: 1, ..SettleValues::V1 }, SettlePrices::L).unwrap();
        let (n0, e) = (20_769, 1_000_000_000_000_000_000u128);
        let (a, b, c, d) = (acct(1), acct(2), acct(3), acct(4));
        off(&mut s, &a, n0 - 1, e / 2);
        off(&mut s, &b, n0 - 1, 50 * e);
        off(&mut s, &c, n0 - 1, 50 * e);
        off(&mut s, &d, n0, 50 * e);
        finished(&mut s, n0);
        top_up(&mut s, &rules).unwrap();
        let mut stub =
            Stub { release: |u| if u <= 1_000_000_000_000_000_000 { u } else { u / 91 }, to: None, extra: 2_000 };
        let run = walk_with(&mut s, &mut stub, &off_rules(&rules, false), u64::MAX).unwrap();
        let order: Vec<(B32, OffUnit, bool, bool)> =
            run.units.iter().map(|u| (u.account, u.kind, u.closed, u.removed)).collect();
        let settle = OffUnit::Settle { first: n0, last: n0 };
        assert_eq!(
            order,
            vec![
                (a, settle, true, true),
                (d, OffUnit::Pass, false, false),
                (b, settle, false, false),
                (c, settle, false, false)
            ]
        );
        assert_eq!(walk_state(&s).unwrap(), OffRosterWalk { count: 3, next: 3, left: 1 });
        let p = rules.work();
        let works: Vec<u64> = run.units.iter().map(|u| u.work).collect();
        let settled = p.account() + p.settled() + 2_000;
        assert_eq!(works, vec![p.off_block() + settled, p.account(), settled, settled]);
        assert_eq!(run.work, works.iter().sum::<u64>());
        assert!(!records::exists(&s, &keys::bucket(&a, &ZERO32)).unwrap() && !on_list(&s, &a).unwrap());
        consistent(&s);
        // The pass waits for the next finish.
        assert!(walk_with(&mut s, &mut stub, &off_rules(&rules, false), u64::MAX).unwrap().units.is_empty());
    }

    /// The walk's limits: no unit while a switch's deletion runs, or with
    /// no room, the first unit too; the share caps it below the room; an
    /// account back on the settle's list leaves uncounted; [L] an own
    /// bucket whose payout reaches another account folds on its first
    /// pending day and, its bucket gone, leaves. Mutants: the room ignored,
    /// the switch ignored, a Leave passed over instead of removed.
    #[test]
    fn the_walks_limits_and_its_other_units() {
        let mut s = State::new();
        let rules =
            SettleRules::new(SettleValues { off_roster_settle_days: 1, ..SettleValues::V1 }, SettlePrices::L).unwrap();
        let n0 = 20_769;
        for i in 1..=3 {
            off(&mut s, &acct(i), n0 - 3, 900);
        }
        finished(&mut s, n0);
        top_up(&mut s, &rules).unwrap();
        let mut stub = Stub { release: |u| u / 2, to: Some((acct(2), acct(9))), extra: 0 };
        assert!(walk_with(&mut s, &mut stub, &off_rules(&rules, true), u64::MAX).unwrap().units.is_empty(), "a switch");
        assert!(walk_with(&mut s, &mut stub, &off_rules(&rules, false), 0).unwrap().units.is_empty(), "no room");
        // Room for one unit: the next waits.
        let one = walk_with(&mut s, &mut stub, &off_rules(&rules, false), 1).unwrap();
        assert_eq!(one.units.len(), 1);
        assert_eq!(one.units[0].kind, OffUnit::Settle { first: n0 - 2, last: n0 });
        assert_eq!(one.units[0].detail, Some((n0 - 2, n0)));
        // Account 3 is back on the settle's list (through a switch).
        typed::put(&mut s, &keys::settle_account(&acct(3)), &typed::SettleAccount { index: 0, buckets: 1 }).unwrap();
        let rest = walk_with(&mut s, &mut stub, &off_rules(&rules, false), u64::MAX).unwrap();
        let kinds: Vec<(B32, OffUnit, bool)> = rest.units.iter().map(|u| (u.account, u.kind, u.removed)).collect();
        assert_eq!(
            kinds,
            vec![(acct(2), OffUnit::FoldOwn { day: n0 - 2, into: acct(9) }, true), (acct(3), OffUnit::Leave, true),]
        );
        assert_eq!(money::balance(&s, HolderKind::Unvested, &acct(9), &chain_tx::ids::asset_fake6529()).unwrap(), 900);
        assert_eq!(list(&s), vec![acct(1)]);
        assert_eq!(walk_state(&s).unwrap(), OffRosterWalk { count: 1, next: 1, left: 1 });
        // The share: 13.5% of 2,000,000 RU, below a larger room.
        let share = daily::off_roster_share(1_350, 1_000, 20_000_000).unwrap();
        assert_eq!(share, 270_000);
    }

    /// The walk's share is computed twice: by chain-econ's
    /// `daily::off_roster_share`, which the walk runs under, and by
    /// chain-tx's `Rules::off_roster_share`, which 3.2's commit rule reads
    /// (chain-tx cannot call chain-econ). Both are the reference's
    /// `offRosterWorkBps x systemWorkBps x maxRu / 10,000 / 10,000`; they
    /// agree over 3.2's ranges, at launch in both rule sets, at the edges,
    /// where rounding the budget first would give 1 instead of 2, and on a
    /// fixed sample. Mutant: either rounding the budget first.
    #[test]
    fn the_two_shares_agree() {
        let check = |rules: &chain_tx::rules::Rules| {
            let econ = daily::off_roster_share(rules.off_roster_work_bps, rules.system_work_bps, rules.txs_max_ru());
            assert_eq!(econ.ok(), rules.off_roster_share(), "{} {}", rules.off_roster_work_bps, rules.system_work_bps);
        };
        let v1 = chain_tx::rules::Rules::v1([0; 32]);
        assert_eq!(v1.off_roster_share(), Some(270_000));
        check(&v1);
        check(&chain_tx::rules::Rules::with_later_ops([0; 32]));
        let with = |o: u16, sys: u16, ru: u64| {
            let mut r = v1.clone();
            r.off_roster_work_bps = o;
            r.system_work_bps = sys;
            r.section_caps[usize::from(chain_tx::rules::SECTION_TXS) - 1].max_ru = ru;
            r
        };
        let rounded_first = with(8_000, 2_500, 10);
        assert_eq!(rounded_first.off_roster_share(), Some(2));
        check(&rounded_first);
        for (o, sys, ru) in [(1, 1, 1), (10_000, 10_000, u64::MAX), (1, 10_000, u64::MAX), (9_999, 9_999, 10_001)] {
            check(&with(o, sys, ru));
        }
        // A fixed sample across the ranges: a linear congruential stream.
        let mut x: u64 = 0x6529;
        let mut next = |m: u64| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (x >> 33) % m
        };
        for _ in 0..2_000 {
            let (o, sys) = (1 + next(10_000) as u16, 1 + next(10_000) as u16);
            let ru = next(1 << 31) * if next(2) == 0 { 1 } else { 1 << 30 };
            check(&with(o, sys, ru));
        }
    }
}
