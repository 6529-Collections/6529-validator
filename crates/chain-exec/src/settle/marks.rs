//! Rule version 13's award marks in the settle (P61 7.5, "The start from
//! rule version 13",, over draft A and draft B). From
//! rule version 13 the settle's start writes only its walk's own records: it
//! reads the marks and ranks every key as before, but rewrites no KeyDay
//! and deletes no mark (`settle::start_with`). Then:
//!
//! - **The key bucket's unit**, in a walk that started under rule version
//!   13 (MarkClean present, `block_read`), reads `KeyAttest[(d, key)]`
//!   beside each KeyDay it deletes on a day the award rule covers, and
//!   counts the key's weights as absent when there is no mark, as the
//!   start's rewrite to 0 did before rule version 13 (`MarkRead`): its
//!   share of D is never issued and its share of Q stays in FORFEIT_POOL
//!   (7.4). The read is one read price of the unit's work and adds no
//!   record. An uncovered day's unit reads no mark.
//! - **The marks' clean-up** (`clean`), a step of system work after 8.10's
//!   clean-up and the Ethereum input's (5.1), on what the steps before it
//!   left, deletes a settled day's marks a mark a unit and keeps its place
//!   in one record:
//!
//!   ```text
//!   MarkClean = (uint32 day, uint32 i)     the next award day to clean, and its marks deleted
//!   ```
//!
//!   The first walk that starts under rule version 13 writes it, at its
//!   first day and 0, when it is absent (`open`): every earlier day's marks
//!   went at its start.
//!
//! A rule set without `Rules::settle_start_bounded` reads and writes none
//! of this: its start deletes the marks as rule version 5's does.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;
use chain_tx::rules::Rules;

use crate::error::ExecError;
use crate::typed::{self, AttestDay, KeyAttestAt, KeyDay, MarkClean};

/// Whether a block under `rules` runs rule version 13's bounded start, the
/// unit's mark read and the marks' clean-up: the rule set's definition
/// holds the flag (`Rules::settle_start_bounded`), which rule version 13's
/// row sets and no row before it does.
pub fn runs(rules: &Rules) -> bool {
    rules.settle_start_bounded()
}

/// Whether the walk under way kept its days' marks: MarkClean exists. The
/// first start under rule version 13 writes it and nothing deletes it, so
/// it is absent exactly while no walk has started under rule version 13.
/// A walk that started before, its units running in blocks of rule version
/// 13, had its marks deleted and its unmarked keys' KeyDays rewritten at its
/// start: its units read no mark, as before. MarkClean stays for good (7.5,
/// 8.10's "Open: the switch"): no step deletes it, the switch's deletion
/// included, and the clean-up only ever moves it to a later day. A walk
/// that found it absent would pay unmarked keys in full.
pub fn kept<V: StateView + ?Sized>(s: &V) -> Result<bool, ExecError> {
    Ok(records::exists(s, &keys::mark_clean())?)
}

/// The settle's read of MarkClean in a block, by its first unit, under a
/// rule set that `runs` (7.5's work table, "the settle in a block" from rule
/// version 13): its price, 5.4's present read when MarkClean exists and its
/// absent read when it doesn't (so a walk that started before rule version
/// 13 pays the absent read); and, only when it exists, the mark read the
/// block's key bucket units make (`MarkRead`).
pub(crate) fn block_read<'a, V: StateView + ?Sized>(
    s: &V,
    rules: &Rules,
    covers: &'a dyn Fn(u32) -> bool,
) -> Result<(u64, Option<MarkRead<'a>>), ExecError> {
    let p = rules.prices();
    Ok(match kept(s)? {
        true => (p.read(), Some(MarkRead::of(rules, covers))),
        false => (p.absent(), None),
    })
}

/// The start's write (7.5): MarkClean at the walk's first day `n` and 0
/// when it is absent. Returns whether it wrote it.
pub(crate) fn open(s: &mut dyn StateWrite, n: u32) -> Result<bool, ExecError> {
    let k = keys::mark_clean();
    if records::exists(&*s, &k)? {
        return Ok(false);
    }
    // (0, 0) is the zero value, which no record holds (4.1): a walk from
    // day 0 is one no rule set starts.
    if n == 0 {
        return Err(ExecError::Invariant("a walk from award day 0"));
    }
    typed::put(s, &k, &MarkClean { day: n, i: 0 })?;
    Ok(true)
}

/// The key bucket's unit's read of a key's mark (7.5): on each day the award
/// rule covers (`covers`, `settle::covers_day` on a chain), the key's
/// KeyAttest beside the KeyDay the unit deletes, at `price`, the rule set's
/// read price.
pub struct MarkRead<'a> {
    pub covers: &'a dyn Fn(u32) -> bool,
    pub price: u64,
}

impl<'a> MarkRead<'a> {
    /// The read under `rules`, at its read price.
    pub fn of(rules: &Rules, covers: &'a dyn Fn(u32) -> bool) -> MarkRead<'a> {
        MarkRead { covers, price: rules.prices().read() }
    }

    /// The weights key `key`'s KeyDay `kd` of `day` counts with: as they
    /// are on a day the rule doesn't cover, with no read; on one it covers,
    /// as they are when the key holds the day's mark and none, (0, 0), when
    /// it doesn't, as the start before rule version 13 rewrote them. `work`
    /// gains the read's price on a covered day.
    pub(crate) fn weights<V: StateView + ?Sized>(
        &self,
        s: &V,
        day: u32,
        key: &B32,
        kd: KeyDay,
        work: &mut u64,
    ) -> Result<KeyDay, ExecError> {
        if !(self.covers)(day) {
            return Ok(kd);
        }
        *work = work.checked_add(self.price).ok_or(ExecError::Invariant("a settle unit's work past 2^64"))?;
        if crate::awards::attested(s, day, key)? {
            return Ok(kd);
        }
        Ok(KeyDay { blocks: 0, votes: 0, ..kd })
    }
}

/// The marks' clean-up's prices (7.5's work table, the rows from rule
/// version 13), at the rule set's read, absent read and write prices, as
/// 8.10's clean-up prices its units (`attest::AttestPrices`): 3,700, 2,400
/// and 6,900 at rule version 13's table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarkPrices {
    pub read: u64,
    pub absent: u64,
    pub write: u64,
}

impl MarkPrices {
    pub fn of(rules: &Rules) -> MarkPrices {
        let p = rules.prices();
        MarkPrices { read: p.read(), absent: p.absent(), write: p.commit() }
    }

    /// A mark cleaned: its KeyAttestAt and KeyAttest read and deleted,
    /// 21,200 at rule version 13's table (`settle.WORK_MARK_CLEAN`).
    pub fn mark(&self) -> u64 {
        self.read.saturating_add(self.write).saturating_mul(2)
    }

    /// The step in a block, by its first unit: MarkClean and SettleCursor
    /// read, 7,400 (`settle.WORK_MARK_BLOCK`).
    pub fn block(&self) -> u64 {
        self.read.saturating_mul(2)
    }

    /// A unit on a day of `keys` marks with `i` deleted
    /// (`settle.mark_clean_unit`): its RU and the records it writes. A mark
    /// and its two deletes; a block's first unit on the day reads AttestDay
    /// too (`reads_day`: the day's first unit, or one that resumes the day
    /// in a later block), and the day's last unit deletes it. A day with no
    /// AttestDay (`keys` 0) reads it and writes nothing.
    pub fn unit(&self, keys: u32, i: u32, reads_day: bool) -> (u64, u32) {
        if keys == 0 {
            return (self.absent, 0);
        }
        let last = i.checked_add(1) == Some(keys);
        let mut ru = self.mark();
        if reads_day {
            ru = ru.saturating_add(self.read);
        }
        if last {
            ru = ru.saturating_add(self.write);
        }
        (ru, if last { 3 } else { 2 })
    }
}

/// What the marks' clean-up did in a block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cleaned {
    /// Its work, drawn on the system budget.
    pub work: u64,
    /// The units it ran.
    pub units: u32,
    /// The records it wrote, each delete one and MarkClean's write one
    /// (3.2's count of the step).
    pub records: u32,
    /// The marks it deleted.
    pub marks: u32,
    /// The days whose marks it finished, in order.
    pub days: Vec<u32>,
    /// MarkClean after the step, when it ran.
    pub cursor: Option<(u32, u32)>,
}

/// The marks' clean-up (system work, rule version 13 on, 7.5): while
/// `MarkClean.day` is at most SettleCursor's `finishedDay`, a unit deletes
/// that day's mark at index `AttestDay[day].keys - 1 - i`, its KeyAttestAt
/// and the KeyAttest it names, and adds 1 to `i`; the unit that deletes a
/// day's last mark deletes its AttestDay too and moves MarkClean to (day +
/// 1, 0), and a day with no AttestDay takes a unit that reads it and moves
/// on. The first unit always runs; each later unit runs while fewer than
/// `max_units` (`systemChunkItems`, as 8.10's clean-up stops) have run and
/// the work so far and the next unit, at its own price (`MarkPrices::unit`,
/// not a fixed dearest unit as 8.10's test takes), fit `room`, what the
/// steps before it left. MarkClean is written once, at the step's end. With no MarkClean, or none
/// of its days settled, it runs no unit, spends nothing and writes nothing.
/// `system::run` calls it only under a rule set that `runs`. A switch to
/// $6529 doesn't stop it: the deletion leaves the marks and MarkClean, and
/// the clean-up reaches the days before the switch's in its own time.
///
/// A record the step expects and doesn't find stops the block: MarkClean
/// with no SettleCursor, MarkClean part-way through a day with no AttestDay
/// or past its count, a gap in the day's KeyAttestAt list, or a listed key
/// with no KeyAttest.
pub fn clean(s: &mut dyn StateWrite, rules: &Rules, room: u64, max_units: u32) -> Result<Cleaned, ExecError> {
    let mut out = Cleaned::default();
    let mk = keys::mark_clean();
    if !records::exists(&*s, &mk)? {
        return Ok(out);
    }
    let mut mc = typed::get::<MarkClean, _>(&*s, &mk)?;
    if !records::exists(&*s, &keys::settle_cursor())? {
        return Err(ExecError::Invariant("MarkClean with no SettleCursor"));
    }
    let finished = crate::awards::cursor(&*s)?.finished_day;
    if mc.day > finished {
        return Ok(out);
    }
    let p = MarkPrices::of(rules);
    let past = || ExecError::Invariant("the marks' clean-up's work past 2^64");
    out.work = p.block();
    out.records = 1;
    // The day's count of marks, read by its first unit in the block.
    let mut day_keys: Option<u32> = None;
    while mc.day <= finished {
        let keys_n = match day_keys {
            Some(n) => n,
            None => {
                let dk = keys::attest_day(mc.day);
                let n = if records::exists(&*s, &dk)? { typed::get::<AttestDay, _>(&*s, &dk)?.keys } else { 0 };
                day_keys = Some(n);
                n
            }
        };
        // The next unit at its own price (settle.py's mark_clean_plan).
        let (ru, written) = p.unit(keys_n, mc.i, mc.i == 0 || out.units == 0);
        if out.units > 0 {
            let fits = out.work.checked_add(ru).is_some_and(|w| w <= room);
            if !fits || out.units >= max_units {
                break;
            }
        }
        if keys_n == 0 {
            if mc.i != 0 {
                return Err(ExecError::Invariant("MarkClean part-way through a day with no AttestDay"));
            }
            out.days.push(mc.day);
            mc = MarkClean { day: next_day(mc.day)?, i: 0 };
            day_keys = None;
        } else {
            if mc.i >= keys_n {
                return Err(ExecError::Invariant("MarkClean past its day's marks"));
            }
            let index = keys_n - 1 - mc.i;
            let at = keys::key_attest_at(mc.day, index);
            let key = typed::get_present::<KeyAttestAt, _>(&*s, &at, "a mark list with a gap")?.key_id;
            let ka = keys::key_attest(mc.day, &key);
            if !records::exists(&*s, &ka)? {
                return Err(ExecError::Invariant("a listed mark with no KeyAttest"));
            }
            records::remove(s, &at)?;
            records::remove(s, &ka)?;
            out.marks = out.marks.saturating_add(1);
            if index == 0 {
                records::remove(s, &keys::attest_day(mc.day))?;
                out.days.push(mc.day);
                mc = MarkClean { day: next_day(mc.day)?, i: 0 };
                day_keys = None;
            } else {
                mc.i = mc.i.checked_add(1).ok_or(ExecError::Invariant("MarkClean past its day's marks"))?;
            }
        }
        out.work = out.work.checked_add(ru).ok_or_else(past)?;
        out.units = out.units.saturating_add(1);
        out.records = out.records.saturating_add(written);
    }
    typed::put(s, &mk, &mc)?;
    out.cursor = Some((mc.day, mc.i));
    Ok(out)
}

/// The award day after `day`.
fn next_day(day: u32) -> Result<u32, ExecError> {
    day.checked_add(1).ok_or(ExecError::Invariant("MarkClean past day 2^32"))
}

#[cfg(test)]
mod tests;
