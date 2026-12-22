//! The grant settle (P65 section 8): a cursor, `PtdhScan.settleCursor`,
//! over SETTLE days. While it is at or below `VoteScan.finishedDay` it
//! walks that day's list down from `settleNext`:
//! - an entry whose grant is gone, or names another `settleDay`, is
//!   skipped;
//! - a PENDING grant becomes ACTIVE and adds its `in` (`book::activate`);
//! - a grant with `held` releases it, and leaves state if ENDED
//!   (`book::release`).
//!
//! A day's list is final once the vote scan of that day has finished,
//! since every change from then on takes a later D (P65 section 3). So the
//! walk of a day begins only then, with `settleNext` set from its count;
//! the unit that visits entry 0 deletes the count, and the free step that
//! finds no count moves the cursor to the next day.
//!
//! It runs as the grant scan does (P61 5.6's mechanism): the first unit
//! of a block always runs, then units while the budget has room for their
//! price, free steps before the first unit or while 3,000 RU remain. It is
//! lag work outside 3.2's 70% rule, after the roster scan and the queue, so
//! a backlog of settles never delays the roster's weights.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;

use super::book;
use super::list::SETTLE;
use super::scan::{Work, FREE_ROOM};
use super::status::{ACTIVE, PENDING};
use crate::error::ExecError;
use crate::params::Env;
use crate::typed::{self, PtdhList, PtdhListCount, PtdhScan, VoteScan};

/// One unit of the settle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// A PENDING grant made ACTIVE.
    Activated,
    /// A live grant's `held` released.
    Released,
    /// An ENDED grant's `held` released, and the grant deleted.
    ReleasedDeleted,
    /// An entry whose grant is gone or names another day.
    Skipped,
}

impl Unit {
    /// The reference's name of the unit (P65's vectors).
    pub fn name(self) -> &'static str {
        match self {
            Unit::Activated => "activate",
            Unit::Released => "release",
            Unit::ReleasedDeleted => "release+delete",
            Unit::Skipped => "settleSkip",
        }
    }
}

/// What a block's share of the settle did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settled {
    pub used: u64,
    pub units: Vec<Unit>,
}

/// The block's share of the settle, `budget` RU of its system budget, at
/// the rule set's prices.
pub fn run(s: &mut dyn StateWrite, env: &Env<'_>, budget: u64) -> Result<Settled, ExecError> {
    step(s, &Work::of(env.params.prices()), budget)
}

/// What the next entry asks for.
enum Entry {
    Skip,
    Activate(B32),
    Release(B32),
}

/// The settle's share of one block's system budget, `budget` RU.
pub fn step(s: &mut dyn StateWrite, work: &Work, budget: u64) -> Result<Settled, ExecError> {
    step_capped(s, work, budget, usize::MAX)
}

/// `step`, stopping before a unit once `max_units` units have run; the free
/// steps before that unit still run. The vectors' `maxUnits` (their
/// `format.systemWork`) is this cap; a block's share has none.
pub fn step_capped(s: &mut dyn StateWrite, work: &Work, budget: u64, max_units: usize) -> Result<Settled, ExecError> {
    let sk = keys::ptdh_scan();
    let mut out = Settled::default();
    // Whether the block's first unit has run: after it, every step needs
    // room, a free one 3,000 RU.
    let mut ran = false;
    loop {
        let sc = typed::get::<PtdhScan, _>(&*s, &sk)?;
        let day = sc.settle_cursor;
        if sc.settle_next == 0 {
            if day > typed::get::<VoteScan, _>(&*s, &keys::vote_scan())?.finished_day {
                return Ok(out);
            }
            if ran && out.used.saturating_add(FREE_ROOM) > budget {
                return Ok(out);
            }
            let count = typed::get::<PtdhListCount, _>(&*s, &keys::ptdh_list_count(SETTLE, day))?.count;
            let sc = match count {
                0 => {
                    let next = day.checked_add(1).ok_or(ExecError::Invariant("a settle day past 2^32"))?;
                    PtdhScan { settle_cursor: next, ..sc }
                }
                c => PtdhScan { settle_next: c, ..sc },
            };
            typed::put(s, &sk, &sc)?;
            continue;
        }
        let i = sc.settle_next - 1;
        let (entry, price) = plan(&*s, work, day, i)?;
        if out.units.len() >= max_units || (ran && out.used.saturating_add(price) > budget) {
            return Ok(out);
        }
        // The block's first unit reads PtdhScan, Meta and VoteScan for the rest.
        let cursor = if ran { 0 } else { work.cursor() };
        ran = true;
        records::remove(s, &keys::ptdh_list(SETTLE, day, i))?;
        if i == 0 {
            records::remove(s, &keys::ptdh_list_count(SETTLE, day))?;
        }
        typed::put(s, &sk, &PtdhScan { settle_next: i, ..sc })?;
        out.used = out.used.saturating_add(price).saturating_add(cursor);
        let unit = match entry {
            Entry::Skip => Unit::Skipped,
            Entry::Activate(id) => {
                book::activate(s, &id)?;
                Unit::Activated
            }
            Entry::Release(id) => match book::release(s, &id)? {
                true => Unit::ReleasedDeleted,
                false => Unit::Released,
            },
        };
        out.units.push(unit);
    }
}

/// Entry `i` of day `day`'s list, worked out before it runs, with its price.
fn plan(s: &dyn StateView, work: &Work, day: u32, i: u32) -> Result<(Entry, u64), ExecError> {
    let skip = work.skip();
    let k = keys::ptdh_list(SETTLE, day, i);
    let id = typed::get_present::<PtdhList, _>(s, &k, "a SETTLE entry below its cursor")?.grant_id;
    // The grant alone decides a skip; its scope is read only to settle it.
    let Some(g) = book::grant(s, &id)?.filter(|g| g.settle_day == day) else {
        return Ok((Entry::Skip, skip));
    };
    match (g.status == PENDING, g.held > 0) {
        (true, false) => Ok((Entry::Activate(id), work.activation(&book::load(s, &id)?))),
        (false, true) => Ok((Entry::Release(id), work.release(&book::load(s, &id)?))),
        // Every change that names a day moves the grant's decision side, and
        // an ACTIVE grant with nothing held names none it has not settled.
        (false, false) if g.status == ACTIVE => Ok((Entry::Skip, skip)),
        (false, false) => Err(ExecError::Invariant("an ENDED grant with nothing to settle")),
        (true, true) => Err(ExecError::Invariant("a PENDING grant with an amount held")),
    }
}
