//! Rule version 18's listed contracts (P61 1.24, "Listed contracts on the
//! Ethereum input"): a line's life, the reads other parts use, the
//! opening of `EthDeliver`, the lines' keys at slot processing, 0x0D02's
//! check 7 and its effects, and the drain rule.
//!
//! **A line's life.** 1 LISTED when the entry that sets `ethLine.<i>`
//! activates; 2 LIVE when 0x0D02 proves the pinned code at a recent
//! committed head, from `fromBlock` = T + 1; 3 ENDED by an entry's
//! `lastBlock`, by proof of changed code, or a register's end by time; 4
//! DRAINED once every event below `endBlock` is delivered, or at once when
//! an end reaches a line still LISTED. T is the next head
//! (`eth_lines::next_head`): every change to a line's range of blocks takes
//! effect above it, so a key that signed the next head before the change and
//! one that signed it after compute the same root.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::eth_input::no_events;
use chain_tx::eth_lines::{self as el, state, EthLineParam, EthLineRole};
use chain_tx::r19_bridge::registered_mirrors;
use chain_tx::rules::Rules;
use chain_tx::schedule::Schedule;

use crate::error::{ExecError, Fail};
use crate::typed::{self, EthDeliver, EthHeader, EthInput, EthLine, EthLineOf, SOURCE_HEAD};

/// 0x0424's detail from rule version 18: a head while the head before has
/// events not delivered.
pub const RULE_EVENTS_WAIT: u32 = chain_tx::eth_lines::HEAD_RULE_EVENTS_WAIT;

fn invariant(what: &'static str) -> ExecError {
    ExecError::Invariant(what)
}

// ------------------------------------------------------------ reads

/// `EthLine[line]`, or `None`.
pub fn line<V: StateView + ?Sized>(v: &V, line: u16) -> Result<Option<EthLine>, ExecError> {
    let k = keys::eth_line(line);
    if !records::exists(v, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<EthLine, _>(v, &k)?))
}

/// `eth_line_of(account) -> (line, EthLine)` or none: EthLineOf, then
/// EthLine; two reads.
pub fn eth_line_of<V: StateView + ?Sized>(v: &V, account: &[u8; 20]) -> Result<Option<(u16, EthLine)>, ExecError> {
    let k = keys::eth_line_of(account);
    if !records::exists(v, &k)? {
        return Ok(None);
    }
    let i = typed::get::<EthLineOf, _>(v, &k)?.line;
    let l = line(v, i)?.ok_or(invariant("an EthLineOf whose line has no record"))?;
    Ok(Some((i, l)))
}

/// `EthDeliver`, which the opening writes; `None` before it.
pub fn deliver<V: StateView + ?Sized>(v: &V) -> Result<Option<EthDeliver>, ExecError> {
    let k = keys::eth_deliver();
    if !records::exists(v, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<EthDeliver, _>(v, &k)?))
}

/// `eth_delivered() -> (doneNumber, doneTimestamp)`: the delivered point;
/// one read. `None` before the opening.
pub fn eth_delivered<V: StateView + ?Sized>(v: &V) -> Result<Option<(u64, u64)>, ExecError> {
    Ok(deliver(v)?.map(|d| (d.done_number, d.done_timestamp)))
}

/// A line's delivered value (`eth_delivered_line`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivered {
    pub number: u64,
    pub timestamp: u64,
    /// 1 when the line is DRAINED: its value is final.
    pub complete: bool,
}

/// `eth_delivered_line(line)`: none for an absent or LISTED line; the
/// delivered point for a LIVE or ENDED one, `complete` 0; a DRAINED
/// line's own `(doneNumber, doneTimestamp)`, `complete` 1. Two reads.
pub fn eth_delivered_line<V: StateView + ?Sized>(v: &V, i: u16) -> Result<Option<Delivered>, ExecError> {
    let Some(l) = line(v, i)? else {
        return Ok(None);
    };
    Ok(match l.state {
        state::LISTED => None,
        state::DRAINED => Some(Delivered { number: l.done_number, timestamp: l.done_timestamp, complete: true }),
        _ => eth_delivered(v)?.map(|(number, timestamp)| Delivered { number, timestamp, complete: false }),
    })
}

/// `registerLive(R)`: R is not 0, and `EthLine[R]` exists with role 6 and
/// state LIVE.
pub fn register_live<V: StateView + ?Sized>(v: &V, r: u16) -> Result<bool, ExecError> {
    if r == 0 {
        return Ok(false);
    }
    Ok(line(v, r)?.is_some_and(|l| l.role == EthLineRole::CONSUMPTION_REGISTER && l.state == state::LIVE))
}

/// Every line with a record, as a key reads them on its head before it
/// signs a head's events (`chain_tx::eth_lines::events_of`).
pub fn listed<V: StateView + ?Sized>(v: &V) -> Result<Vec<el::ListedLine>, ExecError> {
    let mut out = Vec::new();
    for i in 1..=chain_tx::params::ETH_LINES {
        if let Some(l) = line(v, i)? {
            out.push(el::ListedLine {
                line: i,
                account: l.account,
                role: l.role,
                from_block: l.from_block,
                end_block: l.end_block,
            });
        }
    }
    Ok(out)
}

/// The input's record; the opening of rule version 13 writes it before
/// rule version 18's.
fn input<V: StateView + ?Sized>(v: &V) -> Result<EthInput, ExecError> {
    typed::get_present::<EthInput, _>(v, &keys::eth_input(), "a listed line before the Ethereum input's opening")
}

/// T, the next head, from `EthInput.head.number` and the rule values.
pub fn top<V: StateView + ?Sized>(v: &V, rules: &Rules) -> Result<u64, ExecError> {
    Ok(el::next_head(input(v)?.head.number, rules.eth_grid_blocks, rules.eth_attest_window))
}

// ------------------------------------------------------------ the opening

/// The opening (the section's "The opening"): `EthDeliver = (NO_EVENTS, 0,
/// EthInput.head.number, EthInput.head.timestamp, 0)`, one write outside
/// the budget. Its work.
pub fn open(s: &mut dyn StateWrite, rules: &Rules) -> Result<u64, ExecError> {
    let h = input(&*s)?.head;
    let d = EthDeliver {
        expect: no_events(),
        delivered: 0,
        done_number: h.number,
        done_timestamp: h.timestamp,
        ending: 0,
        root: no_events(),
    };
    typed::put(s, &keys::eth_deliver(), &d)?;
    Ok(chain_tx::work::bridge::OPENING_WRITES * rules.prices().commit())
}

/// Whether slot `x` of `sched` is the first whose rule set has the listed
/// contracts (`Rules::eth_lines`), where the opening runs, after rule
/// version 13's at the same slot.
pub fn opens_at(sched: &Schedule, x: u64) -> Result<bool, ExecError> {
    let on = |x: u64| sched.rules_at(x).map(Rules::eth_lines).ok_or(invariant("a slot before the schedule"));
    Ok(x > 0 && on(x)? && !on(x - 1)?)
}

// ------------------------------------------------------------ the keys

/// What slot processing did with the lines' keys at one slot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    /// Each line an entry set, with what became of it.
    pub lines: Vec<(u16, &'static str)>,
    /// The work outside the budget, including outstanding register and mirror ends.
    pub work: u64,
}

/// Slot processing at slot `x` (5.1 step 1): for each entry activating at
/// `x` (from the second), each `ethLine.<i>` it carries, in ascending i,
/// under that entry's rule set: a line not yet listed is listed when the
/// key is set (LISTED, `listedMs` the block's time `now_ms`, and its
/// EthLineOf); a listed line takes the key's rank and share, and its
/// `lastBlock` when not zero ends it by entry. 3.2's rule (6) keeps one
/// address to one line, so a listing never meets another line's account.
pub fn activate_at(s: &mut dyn StateWrite, sched: &Schedule, x: u64, now_ms: u64) -> Result<Listed, ExecError> {
    let mut out = Listed::default();
    let actual = sched.slot_start_ms(x) == Some(now_ms);
    for (i, e) in sched.entries().iter().enumerate().skip(1) {
        if e.activation_slot != x {
            continue;
        }
        let rules = sched.rules(i).ok_or(invariant("an entry with no rule set"))?;
        if !rules.eth_lines() {
            continue;
        }
        for (k, _) in &e.params {
            let Some(n) = chain_tx::params::eth_line_of_key(*k) else {
                continue;
            };
            let p = rules.eth_line_params[usize::from(n - 1)];
            let what = set_line_with_work(s, rules, n, &p, now_ms, actual, &mut out.work)?;
            if what != "unset" {
                out.work = out.work.saturating_add(chain_tx::work::bridge::LISTING_READS * rules.prices().read());
                out.lines.push((n, what));
            }
        }
    }
    if actual {
        if let Some(r) = sched.rules_at(x) {
            finish_registers(s, r, now_ms, &mut out)?;
            finish_mirrors(s, r, &mut out)?;
        }
    }
    Ok(out)
}

pub(crate) fn finish_registers(
    s: &mut dyn StateWrite,
    r: &Rules,
    now_ms: u64,
    out: &mut Listed,
) -> Result<(), ExecError> {
    use crate::handlers::r19_bridge::RegisterBook;
    if !matches!(r.joint_version(), 19 | 20) || !r.runs(0x010c, 2) {
        return Ok(());
    }
    let now = now_ms / 1000;
    let read = r.prices().read();
    out.work = out.work.saturating_add(read);
    let book = RegisterBook::new(r);
    let held = book.held(s)?;
    for i in ending_lines(held) {
        out.work = out.work.saturating_add(read);
        if book.indexed(s, i, held)?.is_none_or(|due| now < due) {
            continue;
        }
        let mut l = line(s, i)?.ok_or(invariant("held register is absent"))?;
        if l.state != state::LIVE || l.role != EthLineRole::CONSUMPTION_REGISTER {
            return Err(invariant("held register not live"));
        }
        let last = crate::outbox::last_deadline(s, i)?;
        l.state = state::ENDED;
        l.end_time = now.max(last).saturating_add(el::REGISTER_END_LAG_SEC);
        typed::put(s, &keys::eth_line(i), &l)?;
        set_ending(s, i, true)?;
        let current = book.held(s)?;
        book.update(s, i, current, None)?;
        out.work = out.work.saturating_add(4 * read);
        out.lines.push((i, "register ended"));
    }
    Ok(())
}

/// One `ethLine.<i>` an activating entry carries.
pub fn set_line(
    s: &mut dyn StateWrite,
    rules: &Rules,
    i: u16,
    p: &EthLineParam,
    now_ms: u64,
) -> Result<&'static str, ExecError> {
    set_line_with_work(s, rules, i, p, now_ms, true, &mut 0)
}

fn set_line_with_work(
    s: &mut dyn StateWrite,
    rules: &Rules,
    i: u16,
    p: &EthLineParam,
    now_ms: u64,
    actual: bool,
    work: &mut u64,
) -> Result<&'static str, ExecError> {
    let k = keys::eth_line(i);
    if !records::exists(&*s, &k)? {
        if !p.is_set() {
            return Ok("unset");
        }
        let of = keys::eth_line_of(&p.account);
        if records::exists(&*s, &of)? {
            return Err(invariant("a listing of an address another line names (3.2 rule (6))"));
        }
        let l = EthLine {
            account: p.account,
            code_hash: p.code_hash,
            role: p.role,
            rank: p.rank,
            share: p.share,
            state: state::LISTED,
            listed_ms: now_ms,
            ..EthLine::default()
        };
        typed::put(s, &k, &l)?;
        typed::put(s, &of, &EthLineOf { line: i })?;
        if p.last_block != 0 {
            return end_line(s, rules, i, p.last_block, l, work);
        }
        return Ok("listed");
    }
    let mut l = typed::get::<EthLine, _>(&*s, &k)?;
    l.rank = p.rank;
    l.share = p.share;
    typed::put(s, &k, &l)?;
    if p.last_block != 0 {
        // A skipped entry and the block that crosses it share one
        // custody check. The block still sees the immutable lastBlock.
        if !actual && l.state == state::LIVE && l.role == EthLineRole::NFT_MIRROR && registered_mirrors(rules) {
            return Ok("mirror end at the next block");
        }
        return end_line(s, rules, i, p.last_block, l, work);
    }
    Ok("rank and share")
}

/// An end by entry at `lastBlock` E (the section's "Ends by entry"): a
/// LISTED line drains at once (`doneNumber` and `doneTimestamp` 0); a LIVE
/// register, or a LIVE line of role 4 or 5 whose account a bridge line not
/// RETIRED relies on, stays. A LIVE mirror also stays while copies on
/// that mirror need it. Any other LIVE line ends at
/// `min(max(E, T), T + 2,628,000) + 1`, its `ending` bit set; an ENDED or
/// DRAINED line keeps its end.
pub fn end_by_entry(s: &mut dyn StateWrite, rules: &Rules, i: u16, e: u64) -> Result<&'static str, ExecError> {
    let l = typed::get_present::<EthLine, _>(&*s, &keys::eth_line(i), "an end of a line with no record")?;
    end_line(s, rules, i, e, l, &mut 0)
}

fn end_line(
    s: &mut dyn StateWrite,
    rules: &Rules,
    i: u16,
    e: u64,
    mut l: EthLine,
    work: &mut u64,
) -> Result<&'static str, ExecError> {
    let k = keys::eth_line(i);
    match l.state {
        state::LISTED => {
            l.state = state::DRAINED;
            typed::put(s, &k, &l)?;
            return Ok("drained");
        }
        state::LIVE => {}
        _ => return Ok("nothing: an end is set once"),
    }
    if l.role == EthLineRole::CONSUMPTION_REGISTER {
        return Ok("nothing: a live register");
    }
    if l.role == EthLineRole::NFT_MIRROR && registered_mirrors(rules) {
        *work = work.saturating_add(2 * rules.prices().read());
        if crate::handlers::r19_bridge::nft::in_force(s, &l.account)? {
            return Ok("held: copies on this mirror");
        }
        // Ending reads the current top and the delivery's ending mask.
        *work = work.saturating_add(2 * rules.prices().read());
    } else if crate::bridge::bridge_in_use(&*s, &l.account)? {
        return Ok("nothing: a bridge line's contract");
    }
    let t = top(&*s, rules)?;
    l.state = state::ENDED;
    l.end_block = e.max(t).min(t.saturating_add(el::END_AHEAD_BLOCKS)).saturating_add(1);
    typed::put(s, &k, &l)?;
    set_ending(s, i, true)?;
    Ok("ended")
}

/// A line keeps its address, role, code hash and first nonzero lastBlock
/// through every later entry. A LIVE mirror with that setting therefore
/// has an outstanding end. Re-read just those lines on actual blocks.
fn finish_mirrors(s: &mut dyn StateWrite, r: &Rules, out: &mut Listed) -> Result<(), ExecError> {
    if !registered_mirrors(r) {
        return Ok(());
    }
    let read = r.prices().read();
    for (offset, p) in r.eth_line_params.iter().enumerate() {
        if p.role != EthLineRole::NFT_MIRROR || p.last_block == 0 {
            continue;
        }
        let i = (offset + 1) as u16;
        if out.lines.iter().any(|&(n, _)| n == i) {
            continue;
        }
        out.work = out.work.saturating_add(read);
        let l = line(s, i)?.ok_or(invariant("missing mirror line"))?;
        if (l.role, l.account, l.code_hash) != (p.role, p.account, p.code_hash) {
            return Err(invariant("mirror line disagrees with its entry"));
        }
        if l.state == state::LIVE {
            let what = end_line(s, r, i, p.last_block, l, &mut out.work)?;
            out.lines.push((i, what));
        }
    }
    Ok(())
}

/// Sets or clears line `i`'s `ending` bit.
fn set_ending(s: &mut dyn StateWrite, i: u16, on: bool) -> Result<(), ExecError> {
    let k = keys::eth_deliver();
    let mut d = typed::get_present::<EthDeliver, _>(&*s, &k, "a line's end before the delivery's opening")?;
    let bit = 1u32 << (i - 1);
    d.ending = if on { d.ending | bit } else { d.ending & !bit };
    typed::put(s, &k, &d)
}

/// The lines in `ending`, ascending.
pub fn ending_lines(ending: u32) -> impl Iterator<Item = u16> {
    (1..=32u16).filter(move |i| ending >> (i - 1) & 1 == 1)
}

// ------------------------------------------------------------ 0x0D02's line

/// 0x0D02's check 7 with `line` above 0, after check 5, `code` the code
/// hash of the account value the walk reached (`None` absent), and
/// `number` the step's header. Reads are priced as they are made
/// (`charge`), 3,700 each at rule version 18's prices.
#[allow(clippy::too_many_arguments)]
pub fn prove_check<V: StateView + ?Sized>(
    s: &V,
    rules: &Rules,
    i: u16,
    account: &[u8; 20],
    number: u64,
    code: Option<&chain_tx::hash::B32>,
    now_ms: u64,
    charge: &mut dyn FnMut() -> Result<(), Fail>,
) -> Result<EthLine, Fail> {
    let state_bad = || Fail::Rule(Reject::field(codes::ETH_LINE_STATE, 8, 0));
    let stale = || Fail::Rule(Reject::field(codes::STALE_REFERENCE, 2, 0));
    // 1. The line exists, is the body's account's, and is not DRAINED.
    charge()?;
    let l = line(s, i)?.ok_or_else(state_bad)?;
    if l.account != *account || l.state == state::DRAINED {
        return Err(state_bad());
    }
    // 2. A committed head, at or after the listing, at most ethLineProofMs
    // old; above provenAt for a LIVE or ENDED line.
    let h = typed::get::<EthHeader, _>(s, &keys::eth_header(number))?;
    let held = records::exists(s, &keys::eth_header(number))?;
    if !held
        || h.source != SOURCE_HEAD
        || h.added_ms < l.listed_ms
        || h.added_ms.saturating_add(rules.eth_line_proof_ms) < now_ms
    {
        return Err(stale());
    }
    if l.state != state::LISTED && number <= l.proven_at {
        return Err(stale());
    }
    // 3. LISTED: the account exists with the pinned code.
    if l.state == state::LISTED && code != Some(&l.code_hash) {
        return Err(state_bad());
    }
    Ok(l)
}

/// What 0x0D02's line did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proved {
    Live,
    Unchanged,
    Changed,
}

/// 0x0D02's effects with a line, after the step's own: a LISTED line goes
/// LIVE from T + 1; a LIVE or ENDED line shown other code, or an absent
/// account, is marked `codeChanged`, and a LIVE one ends by proof of
/// changed code (role 4 or 5 at T + 1, a register by time a day past its
/// last deadline), its `ending` bit set; for role 4 or 5 the bridge's
/// `bridge_code_changed` runs. An already marked line changes nothing.
#[allow(clippy::too_many_arguments)]
pub fn prove_effects(
    s: &mut dyn StateWrite,
    rules: &Rules,
    i: u16,
    mut l: EthLine,
    number: u64,
    code: Option<&chain_tx::hash::B32>,
    now_ms: u64,
    charge: &mut dyn FnMut() -> Result<(), Fail>,
) -> Result<Proved, Fail> {
    let k = keys::eth_line(i);
    // A live register ends by time. The registered notice needs its
    // index as well as its deadline. Omit the unused top in this case so
    // prove_check and prove_effects stay within the five admitted reads.
    let next = if l.state == state::LIVE
        && l.role == EthLineRole::CONSUMPTION_REGISTER
        && l.code_changed == 0
        && code != Some(&l.code_hash)
        && chain_tx::r19_bridge::registered_ends(rules)
    {
        None
    } else {
        charge()?;
        Some(top(&*s, rules)?.saturating_add(1))
    };
    if l.state == state::LISTED {
        l.state = state::LIVE;
        l.proven_at = number;
        l.from_block = next.ok_or(invariant("missing first block"))?;
        typed::put(s, &k, &l)?;
        return Ok(Proved::Live);
    }
    if code == Some(&l.code_hash) || l.code_changed == 1 {
        return Ok(Proved::Unchanged);
    }
    l.code_changed = 1;
    if l.state == state::LIVE {
        l.state = state::ENDED;
        if l.role == EthLineRole::CONSUMPTION_REGISTER {
            charge()?;
            if matches!(rules.joint_version(), 19 | 20) && rules.runs(0x010c, 2) {
                crate::handlers::r19_bridge::RegisterBook::new(rules).code_changed(s, i, charge)?;
            }
            let last = crate::outbox::last_deadline(&*s, i)?;
            l.end_time = (now_ms / 1_000).max(last).saturating_add(el::REGISTER_END_LAG_SEC);
        } else {
            l.end_block = next.ok_or(invariant("missing end block"))?;
        }
        typed::put(s, &k, &l)?;
        charge()?;
        set_ending(s, i, true)?;
    } else {
        typed::put(s, &k, &l)?;
    }
    if matches!(l.role, EthLineRole::ASSET_ESCROW | EthLineRole::W6529_GATEWAY) {
        // BridgeContract, then its BridgeLine.
        charge()?;
        charge()?;
        crate::bridge::bridge_code_changed(s, &l.account)?;
    }
    Ok(Proved::Changed)
}

// ------------------------------------------------------------ commit and drain

/// At a head's commit (from rule version 18, after rule version 13's steps
/// 1 to 4): `EthDeliver.expect` becomes the head's `eventsRoot` and
/// `delivered` 0, and each line in `ending` whose `endTime` is set, whose
/// `endBlock` is 0 and whose `endTime` is at or below the head's timestamp
/// takes `endBlock = number + 1`. Whether the head completes at once (its
/// root NO_EVENTS), and the commit's work (1.24's Work table,
/// `work::bridge::commit`): EthDeliver's read and write, each ending line's
/// read and the writes of those it sets.
pub fn on_commit(
    s: &mut dyn StateWrite,
    rules: &Rules,
    number: u64,
    timestamp: u64,
    events_root: &chain_tx::hash::B32,
) -> Result<(bool, u64), ExecError> {
    let dk = keys::eth_deliver();
    let mut d = typed::get_present::<EthDeliver, _>(&*s, &dk, "a head commit before the delivery's opening")?;
    d.expect = *events_root;
    d.root = *events_root;
    d.delivered = 0;
    typed::put(s, &dk, &d)?;
    let (mut ending, mut set) = (0u64, 0u64);
    for i in ending_lines(d.ending) {
        ending += 1;
        let k = keys::eth_line(i);
        let mut l = typed::get_present::<EthLine, _>(&*s, &k, "an ending bit with no line")?;
        if l.end_time != 0 && l.end_block == 0 && l.end_time <= timestamp {
            l.end_block = number.saturating_add(1);
            typed::put(s, &k, &l)?;
            set += 1;
        }
    }
    let p = rules.prices();
    Ok((*events_root == no_events(), chain_tx::work::bridge::commit(p.read(), p.commit(), ending, set)))
}

/// The completion of head `(number, timestamp)`'s delivery, after its leaf
/// joined `ethItemAcc` (the caller's): the drain rule, then the delivered
/// point becomes the head's and `delivered` 0. The lines in `ending` it
/// read and those it drained, for the completion's price
/// (`work::bridge::completion`).
pub fn complete(s: &mut dyn StateWrite, number: u64, timestamp: u64) -> Result<(u32, u32), ExecError> {
    let dk = keys::eth_deliver();
    let mut d = typed::get_present::<EthDeliver, _>(&*s, &dk, "a completion before the delivery's opening")?;
    let before = d.done_timestamp;
    let (mut read, mut drained) = (0u32, 0u32);
    for i in ending_lines(d.ending) {
        read += 1;
        let k = keys::eth_line(i);
        let mut l = typed::get_present::<EthLine, _>(&*s, &k, "an ending bit with no line")?;
        if l.end_block != 0 && l.end_block - 1 <= number {
            l.state = state::DRAINED;
            l.done_number = l.end_block - 1;
            l.done_timestamp = if number == l.end_block - 1 { timestamp } else { before };
            typed::put(s, &k, &l)?;
            d.ending &= !(1u32 << (i - 1));
            drained += 1;
        }
    }
    d.done_number = number;
    d.done_timestamp = timestamp;
    d.delivered = 0;
    typed::put(s, &dk, &d)?;
    Ok((read, drained))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;
    use chain_tx::eth_input::EthHead;

    fn rules() -> Rules {
        let start = chain_tx::rules::EthStart { number: 64, hash: [5; 32], timestamp: 1_000 };
        Rules::eth_lines_preview([1; 32], start)
    }

    fn opened() -> State {
        let mut s = State::default();
        let inp = EthInput {
            seq: 0,
            head: EthHead { number: 64, timestamp: 1_000, ..EthHead::default() },
            ..EthInput::default()
        };
        typed::put(&mut s, &keys::eth_input(), &inp).unwrap();
        open(&mut s, &rules()).unwrap();
        s
    }

    fn param(account: u8, role: u8) -> EthLineParam {
        EthLineParam { account: [account; 20], code_hash: [9; 32], role, rank: 1, share: 1, last_block: 0 }
    }

    #[test]
    fn the_opening() {
        let s = opened();
        let d = deliver(&s).unwrap().unwrap();
        assert_eq!((d.expect, d.delivered, d.done_number, d.done_timestamp, d.ending), (no_events(), 0, 64, 1_000, 0));
        assert_eq!(top(&s, &rules()).unwrap(), 96);
    }

    #[test]
    fn changed_mirror_ends_even_without_a_custody_witness() {
        use chain_tx::hash::address_word;
        let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
        for v in 1..=20 {
            r.version = v;
            r.define(chain_tx::versions::definition(v).unwrap());
            if let Some(params) = chain_tx::versions::entry_params(v) {
                r.apply_params(&params).unwrap();
            }
        }
        assert!(r.nft_bridge_settings());
        let mut s = opened();
        let mirror = param(7, EthLineRole::NFT_MIRROR);
        set_line(&mut s, &r, 1, &mirror, 5_000).unwrap();
        let listed = line(&s, 1).unwrap().unwrap();
        prove_effects(&mut s, &r, 1, listed, 64, Some(&mirror.code_hash), 6_000, &mut || Ok(())).unwrap();
        let live = line(&s, 1).unwrap().unwrap();
        assert_eq!(live.state, state::LIVE);
        r.eth_line_params[0] = EthLineParam { last_block: 2_000, ..mirror };
        let top = top(&s, &r).unwrap();
        let required = [keys::eth_input(), keys::eth_line(1), keys::eth_deliver()].into_iter().collect();
        // Commit a positive contract lookup first. An empty tree can
        // prove absence even when no contract key was requested.
        let mut held = s.fork();
        let contract = [&[0x17, 0x61][..], &address_word(&live.account)].concat();
        held.set(&contract, vec![0x17, 0x61, 0, 1, 1, 1]).unwrap();
        let two = 2u32.to_be_bytes();
        let one = 1u64.to_be_bytes();
        let bridge = [
            &[0x17, 0x60, 0, 1][..],
            &r.currency_asset,
            &3u16.to_be_bytes(),
            &two,
            &[0, 1, 0, 2],
            &two,
            &address_word(&live.account),
            &address_word(&[8; 20]),
            &two,
            &one,
            &[0; 8],
            &two,
            &one,
            &[0; 8],
            &one,
            &one,
            &one,
            &[0; 28],
        ]
        .concat();
        held.set(&[0x17, 0x60, 1], bridge).unwrap();
        let mut out = Listed::default();
        finish_mirrors(&mut held, &r, &mut out).unwrap();
        assert_eq!(out.lines, [(1, "held: copies on this mirror")]);
        assert_eq!(out.work, 3 * r.prices().read());
        let mut next = r.clone();
        next.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        next.define(chain_tx::versions::definition(next.version).unwrap());
        next.currency_asset = chain_tx::ids::asset_6529();
        next.min_tx_rule_version = next.version;
        next.issuance_start_day = 20_810;
        assert!(next.joint_19());
        assert!(!next.nft_bridge_settings());
        assert!(!next.accepts_op(chain_tx::r19_bridge::OPEN, 1));
        assert!(!next.accepts_op(chain_tx::r19_bridge::EXPORT, 1));
        assert!(registered_mirrors(&next));
        let mut pending = Listed::default();
        finish_mirrors(&mut held.fork(), &next, &mut pending).unwrap();
        assert_eq!(pending, out);
        let mut released = Listed::default();
        finish_mirrors(&mut s.fork(), &next, &mut released).unwrap();
        assert_eq!(released.lines, [(1, "ended")]);
        let mut partial = held.witness(&required);
        assert!(partial.get(&contract).is_err());
        let mut work = 0;
        let entry = set_line_with_work(&mut partial, &r, 1, &r.eth_line_params[0], 6_999, false, &mut work);
        assert_eq!(entry.unwrap(), "mirror end at the next block");
        assert_eq!(work, 0);
        assert_eq!(line(&partial, 1).unwrap().as_ref(), Some(&live));
        // An ordinary end still requires the contract read.
        assert!(finish_mirrors(&mut partial, &r, &mut Listed::default()).is_err());
        let mut reads = 0;
        let change = prove_effects(&mut partial, &r, 1, live, 65, None, 7_000, &mut || {
            reads += 1;
            Ok(())
        });
        assert_eq!(change.unwrap(), Proved::Changed);
        assert_eq!(reads, 2);
        let stopped = line(&partial, 1).unwrap().unwrap();
        assert_eq!((stopped.state, stopped.code_changed, stopped.end_block), (state::ENDED, 1, top + 1));
        let mut out = Listed::default();
        finish_mirrors(&mut partial, &r, &mut out).unwrap();
        assert!(out.lines.is_empty());
        assert_eq!(out.work, r.prices().read());
        assert_eq!(line(&partial, 1).unwrap(), Some(stopped));
        // The complete state with no outstanding copies uses the release end.
        let mut out = Listed::default();
        finish_mirrors(&mut s, &r, &mut out).unwrap();
        assert_eq!(out.work, 5 * r.prices().read());
        assert_eq!(out.lines, [(1, "ended")]);
        assert_eq!(line(&s, 1).unwrap().unwrap().end_block, 2_001);
        assert_eq!(deliver(&s).unwrap().unwrap().ending, 1);
    }

    #[test]
    fn listing_and_ends_by_entry() {
        let r = rules();
        let mut s = opened();
        assert_eq!(set_line(&mut s, &r, 1, &param(1, 4), 5_000).unwrap(), "listed");
        let l = line(&s, 1).unwrap().unwrap();
        assert_eq!((l.state, l.listed_ms, l.role), (state::LISTED, 5_000, 4));
        assert_eq!(eth_line_of(&s, &[1; 20]).unwrap().map(|x| x.0), Some(1));
        assert_eq!(eth_delivered_line(&s, 1).unwrap(), None, "LISTED: none");
        // An end reaches a LISTED line: drained at once.
        assert_eq!(
            set_line(&mut s, &r, 1, &EthLineParam { last_block: 500, ..param(1, 4) }, 6_000).unwrap(),
            "drained"
        );
        assert_eq!(line(&s, 1).unwrap().unwrap().state, state::DRAINED);
        let d = eth_delivered_line(&s, 1).unwrap().unwrap();
        assert_eq!((d.number, d.timestamp, d.complete), (0, 0, true));
        // A LIVE line of role 4 with no bridge line ends at max(E, T) + 1.
        set_line(&mut s, &r, 2, &param(2, 4), 5_000).unwrap();
        let mut l = line(&s, 2).unwrap().unwrap();
        l.state = state::LIVE;
        typed::put(&mut s, &keys::eth_line(2), &l).unwrap();
        assert_eq!(end_by_entry(&mut s, &r, 2, 10).unwrap(), "ended");
        assert_eq!(line(&s, 2).unwrap().unwrap().end_block, 97);
        assert_eq!(deliver(&s).unwrap().unwrap().ending, 0b10);
        assert_eq!(end_by_entry(&mut s, &r, 2, 500).unwrap(), "nothing: an end is set once");
        // A LIVE register does not end by entry.
        set_line(&mut s, &r, 3, &param(3, 6), 5_000).unwrap();
        let mut l = line(&s, 3).unwrap().unwrap();
        l.state = state::LIVE;
        typed::put(&mut s, &keys::eth_line(3), &l).unwrap();
        assert!(register_live(&s, 3).unwrap() && !register_live(&s, 2).unwrap() && !register_live(&s, 0).unwrap());
        assert_eq!(end_by_entry(&mut s, &r, 3, 10).unwrap(), "nothing: a live register");
        // An end never more than about a year ahead.
        set_line(&mut s, &r, 4, &param(4, 5), 5_000).unwrap();
        let mut l = line(&s, 4).unwrap().unwrap();
        l.state = state::LIVE;
        typed::put(&mut s, &keys::eth_line(4), &l).unwrap();
        end_by_entry(&mut s, &r, 4, u64::MAX).unwrap();
        assert_eq!(line(&s, 4).unwrap().unwrap().end_block, 96 + 2_628_000 + 1);
    }

    #[test]
    fn the_drain_rule() {
        let r = rules();
        let mut s = opened();
        set_line(&mut s, &r, 2, &param(2, 4), 5_000).unwrap();
        let mut l = line(&s, 2).unwrap().unwrap();
        l.state = state::LIVE;
        typed::put(&mut s, &keys::eth_line(2), &l).unwrap();
        end_by_entry(&mut s, &r, 2, 10).unwrap(); // endBlock 97
                                                  // Head 96 completes: 96 is endBlock - 1, so the line drains stamped
                                                  // with the head's own time.
        let commit = on_commit(&mut s, &r, 96, 1_400, &no_events()).unwrap();
        assert_eq!(commit, (true, 2 * 3_700 + 6_900), "EthDeliver read and written, the line read");
        assert_eq!(complete(&mut s, 96, 1_400).unwrap(), (1, 1));
        let l = line(&s, 2).unwrap().unwrap();
        assert_eq!((l.state, l.done_number, l.done_timestamp), (state::DRAINED, 96, 1_400));
        let d = deliver(&s).unwrap().unwrap();
        assert_eq!((d.ending, d.done_number, d.done_timestamp), (0, 96, 1_400));
    }

    #[test]
    fn a_registers_end_by_time() {
        let r = rules();
        let mut s = opened();
        set_line(&mut s, &r, 3, &param(3, 6), 5_000).unwrap();
        let mut l = line(&s, 3).unwrap().unwrap();
        l.state = state::ENDED;
        l.end_time = 2_000;
        typed::put(&mut s, &keys::eth_line(3), &l).unwrap();
        set_ending(&mut s, 3, true).unwrap();
        // A head stamped below endTime sets nothing.
        assert_eq!(on_commit(&mut s, &r, 96, 1_999, &no_events()).unwrap().1, 2 * 3_700 + 6_900);
        complete(&mut s, 96, 1_999).unwrap();
        assert_eq!(line(&s, 3).unwrap().unwrap().end_block, 0);
        // The first head stamped at or after it: endBlock H + 1, drained at
        // H itself.
        // This one sets endBlock: its write too, 2 x 10,600.
        assert_eq!(on_commit(&mut s, &r, 128, 2_000, &no_events()).unwrap().1, 2 * (3_700 + 6_900));
        assert_eq!(line(&s, 3).unwrap().unwrap().end_block, 129);
        complete(&mut s, 128, 2_000).unwrap();
        let l = line(&s, 3).unwrap().unwrap();
        assert_eq!((l.state, l.done_number, l.done_timestamp), (state::DRAINED, 128, 2_000));
    }
}
