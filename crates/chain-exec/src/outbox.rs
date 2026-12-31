//! The outbox, which opens at rule version 18 (P61 1.25, "Outbox"):
//! `outbox_append`, role 6's handler `on_consumed`, `outbox_settle`, and
//! the queue item OUTBOX_END. The entry's id and the root are chain-tx's
//! (`outbox`).
//!
//! No switch of its own: the bridge's BRIDGE_LOCK and BRIDGE_BURN append,
//! `on_consumed` runs only for the carried events of a line of role 6, and
//! OUTBOX_END runs only once an append queued it. The hook of an entry's end
//! is its issuing part's: the bridge's for kinds 3 and 4
//! (`bridge::on_outbox_end`). Kind 8 DECISION, its hook and the delivery
//! jobs' step in `on_consumed` come with "Decision export and delivery
//! jobs" (P61 1.28, 1.31), the only part that writes kind 8.
//!
//! **Why an expired entry never executed** (the section's four facts): the
//! contract executes only before `expiresAt`, the register reports in the
//! same transaction, nothing is appended to a register that is not LIVE,
//! and a register is read until a head stamped past its `lastDeadline`; so
//! once a line's delivered point is at or past an entry's deadline, every
//! `Consumed` of it before the deadline has been handed over, and an entry
//! still pending then never executed.

use chain_state::keys;
use chain_state::queue::{self, Item, OUTBOX_END};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::eth_lines::EthEvent;
use chain_tx::hash::{uint_word, word_address, word_u64, ListAcc, B32};
use chain_tx::outbox::{self as ob, class, kind, outcome, settled, EntryFields};
use chain_tx::rules::Rules;

use crate::error::{ExecError, Fail};
use crate::eth::lines;
use crate::typed::{self, OutboxEntry, OutboxRegister, OutboxState};

/// What an append writes, by its caller.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Append {
    pub fields: EntryFields,
    pub register_line: u16,
    pub hook_ref: B32,
}

/// `OutboxRegister[line].lastDeadline`, 0 when none.
pub fn last_deadline<V: StateView + ?Sized>(v: &V, register_line: u16) -> Result<u64, ExecError> {
    Ok(typed::get::<OutboxRegister, _>(v, &keys::outbox_register(register_line))?.last_deadline)
}

/// `OutboxState.count`, 0 before the first entry.
pub fn count<V: StateView + ?Sized>(v: &V) -> Result<u64, ExecError> {
    Ok(typed::get::<OutboxState, _>(v, &keys::outbox_state())?.count)
}

/// `outbox_append`: its two checks (0x2D01 OUTBOX_FULL, 0x2D08
/// REGISTER_NOT_LIVE, writing nothing), then the entry, the count, the
/// register's last deadline and, with `outboxEndTries` above 0, one
/// OUTBOX_END CHECK due an hour after the deadline. The caller adds the
/// prepayment once this returns. Returns `(index, entryId)`.
pub fn append(s: &mut dyn StateWrite, rules: &Rules, a: &Append, now_ms: u64) -> Result<(u64, B32), Fail> {
    let n = count(&*s)?;
    if n >= ob::LIST_MAX {
        return Err(Fail::Rule(Reject::new(codes::OUTBOX_FULL)));
    }
    if !lines::register_live(&*s, a.register_line)? {
        return Err(Fail::Rule(Reject::new(codes::REGISTER_NOT_LIVE)));
    }
    let register = lines::line(&*s, a.register_line)?.ok_or(ExecError::Invariant("a live register with no line"))?;
    let f = EntryFields { seq: 0, ..a.fields.clone() };
    let id = ob::entry_id(&rules.network_id, rules.eth_chain_id, n, &f, &register.account);
    let e = OutboxEntry {
        issuer_kind: f.issuer_kind,
        issuer: f.issuer,
        policy_hash: f.policy_hash,
        line: f.line,
        seq: 0,
        kind: f.kind,
        data_hash: f.data_hash,
        not_before: f.not_before,
        notice_sec: f.notice_sec,
        expires_at: f.expires_at,
        origin: f.origin,
        hook_ref: a.hook_ref,
        entry_id: id,
        register_line: a.register_line,
        prev_expires_at: 0,
    };
    typed::put(s, &keys::outbox_entry(n), &e)?;
    typed::put(s, &keys::outbox_state(), &OutboxState { count: n + 1 })?;
    let rk = keys::outbox_register(a.register_line);
    let last = last_deadline(&*s, a.register_line)?;
    typed::put(s, &rk, &OutboxRegister { last_deadline: last.max(f.expires_at) })?;
    if matches!(rules.joint_version(), 19 | 20)
        && matches!(f.kind, kind::CALL | kind::VOID | kind::LIMIT_LOWER)
        && (rules.runs(0x010c, 2) || rules.runs(0x0d03, 1) || rules.runs(0x0d04, 1))
    {
        queue_plain(s, n, now_ms, f.expires_at)?;
        return Ok((n, id));
    }
    if rules.outbox_end_tries > 0 {
        let due = f.expires_at.saturating_mul(1_000).saturating_add(ob::END_LAG_MS);
        queue::add(s, queue::EXPIRY, now_ms, check_item(n, due, rules.outbox_end_tries))?;
    }
    Ok((n, id))
}

/// A call, void or reduction holds no funds. Its own deadline ends it.
pub(crate) fn queue_plain(s: &mut dyn StateWrite, n: u64, now_ms: u64, expiry: u64) -> Result<(), ExecError> {
    let it = Item {
        kind: OUTBOX_END,
        due_time: expiry.saturating_mul(1000),
        object_ref: uint_word(n.into()),
        data: vec![0],
    };
    queue::add(s, queue::EXPIRY, now_ms, it)?;
    Ok(())
}

/// OUTBOX_END class 1 CHECK for entry `index`, `tries` left.
pub fn check_item(index: u64, due: u64, tries: u8) -> Item {
    Item { kind: OUTBOX_END, due_time: due, object_ref: uint_word(index.into()), data: vec![class::CHECK, tries] }
}

/// OUTBOX_END class 2 END for entry `index`.
pub fn end_item(index: u64, due: u64) -> Item {
    Item { kind: OUTBOX_END, due_time: due, object_ref: uint_word(index.into()), data: vec![class::END] }
}

/// Apply the issuing part's hook before deleting its entry (1.25).
fn hook(
    s: &mut dyn StateWrite,
    e: &OutboxEntry,
    index: u64,
    out: u8,
    height: u64,
    exports: bool,
) -> Result<(), ExecError> {
    if exports && e.kind == kind::DECISION {
        crate::jobs::on_export_end(s, &e.hook_ref, index, out)?;
        return Ok(());
    }
    if e.kind == kind::MIRROR_MINT {
        return crate::handlers::r19_bridge::nft::on_end(s, e, index, out);
    }
    if kind::value(e.kind) {
        crate::bridge::on_outbox_end(s, e.kind, &e.hook_ref, index, out, height)?;
    }
    Ok(())
}

/// The kinds `outbox_settle` ends (P61 1.25, step S2): the value entries
/// and kind 8 DECISION.
fn settles<V: StateView + ?Sized>(_v: &V, e: &OutboxEntry) -> Result<bool, ExecError> {
    if crate::handlers::r19_bridge::nft::enabled(_v, e)? {
        return Ok(true);
    }
    Ok(kind::value(e.kind) || e.kind == kind::DECISION)
}

/// `on_consumed`, the handler of role 6: a carried `Consumed` of register
/// line `line` ends its entry EXECUTED when the entry exists, names the
/// event's `entryLine` and `entryId`, and was written to this register:
/// the hook by kind, then the entry is deleted. The delivery jobs' step,
/// which pays the `relayer` the event names, comes with "Decision export
/// and delivery jobs" (P61 1.31). Anything else changes nothing. It never
/// fails the block; `height` is the block's. What it did.
pub fn on_consumed(s: &mut dyn StateWrite, line: u16, ev: &EthEvent, height: u64) -> Result<&'static str, ExecError> {
    Ok(consume(s, line, ev, height, None)?.0)
}

/// Earlier rows run only the issuing hook. With delivery jobs, meter the
/// matched entry's jobs after that hook and before releasing any escrow.
pub(crate) fn consume(
    s: &mut dyn StateWrite,
    line: u16,
    ev: &EthEvent,
    height: u64,
    delivery: Option<(&Rules, &crate::Block)>,
) -> Result<(&'static str, u64), ExecError> {
    let (index, relayer, e) = match consumed_entry(&*s, line, ev)? {
        Ok(m) => m,
        Err(what) => return Ok((what, 0)),
    };
    hook(s, &e, index, outcome::EXECUTED, height, delivery.is_some())?;
    let mut work = 0;
    if let Some((rules, block)) = delivery {
        work = crate::jobs::step_work(s, index, &relayer, rules)?;
        crate::jobs::on_entry_executed(s, index, &e, &relayer, rules, block)?;
    }
    records::remove(s, &keys::outbox_entry(index))?;
    Ok(("executed", work))
}

/// What a Consumed of a register line matches: the entry it ends EXECUTED,
/// with its index and the relayer the event names; else what `on_consumed`
/// returns without one ("length", "words", "no match").
type ConsumedMatch = Result<(u64, [u8; 20], OutboxEntry), &'static str>;

/// The entry a Consumed of register line `line` ends EXECUTED, its index
/// and the relayer it names; else what `on_consumed` returns without one
/// ("length", "words", "no match").
fn consumed_entry<V: StateView + ?Sized>(v: &V, line: u16, ev: &EthEvent) -> Result<ConsumedMatch, ExecError> {
    if ev.data_length != 128 || ev.data.len() != 128 {
        return Ok(Err("length"));
    }
    let w = |i: usize| -> B32 { ev.data[32 * i..32 * i + 32].try_into().expect("32 bytes") };
    let (Some(entry_line), Some(index), Some(relayer)) =
        (word_address(&w(0)), word_u64(&ev.data[32..64]), word_address(&w(3)))
    else {
        return Ok(Err("words"));
    };
    let k = keys::outbox_entry(index);
    if !records::exists(v, &k)? {
        return Ok(Err("no match"));
    }
    let e = typed::get::<OutboxEntry, _>(v, &k)?;
    if e.line != entry_line || e.entry_id != w(2) || e.register_line != line {
        return Ok(Err("no match"));
    }
    Ok(Ok((index, relayer, e)))
}

/// `outbox_settle(index)`: GONE when the entry is absent (S1) or ends now
/// EXPIRED (S5, through the hook); PENDING for a kind other than 3, 4 or 8
/// (S2), a register marked changed (S3), or a delivered point not yet at
/// its deadline (S4). With the case, for the tests.
pub fn settle(s: &mut dyn StateWrite, index: u64, height: u64) -> Result<(u8, &'static str), ExecError> {
    settle_in(s, index, height, false)
}

pub(crate) fn settle_in(
    s: &mut dyn StateWrite,
    index: u64,
    height: u64,
    exports: bool,
) -> Result<(u8, &'static str), ExecError> {
    let k = keys::outbox_entry(index);
    if !records::exists(&*s, &k)? {
        return Ok((settled::GONE, "S1"));
    }
    let e = typed::get::<OutboxEntry, _>(&*s, &k)?;
    if !settles(s, &e)? {
        return Ok((settled::PENDING, "S2"));
    }
    if lines::line(&*s, e.register_line)?.is_some_and(|l| l.code_changed == 1) {
        return Ok((settled::PENDING, "S3"));
    }
    match lines::eth_delivered_line(&*s, e.register_line)? {
        Some(d) if d.timestamp >= e.expires_at => {}
        _ => return Ok((settled::PENDING, "S4")),
    }
    hook(s, &e, index, outcome::EXPIRED, height, exports)?;
    records::remove(s, &k)?;
    Ok((settled::GONE, "S5"))
}

/// Whether entry `index` is gone or `settle` would end it now: S1 to S4 as
/// the settle reads them, writing nothing (DELIVERY_JOB_SETTLE's step 9
/// counts the return that follows, P61 1.31).
pub fn would_end<V: StateView + ?Sized>(v: &V, index: u64) -> Result<bool, ExecError> {
    let k = keys::outbox_entry(index);
    if !records::exists(v, &k)? {
        return Ok(true);
    }
    let e = typed::get::<OutboxEntry, _>(v, &k)?;
    if !settles(v, &e)? || lines::line(v, e.register_line)?.is_some_and(|l| l.code_changed == 1) {
        return Ok(false);
    }
    Ok(lines::eth_delivered_line(v, e.register_line)?.is_some_and(|d| d.timestamp >= e.expires_at))
}

/// OUTBOX_END's price before it runs, by its class alone (4.4): CHECK
/// 20,500, END 28,900.
pub fn fit_cost(it: &Item) -> u64 {
    match it.data.first() {
        Some(&0) if it.data.len() == 1 => 5000,
        Some(&class::END) => chain_tx::work::bridge::END,
        _ => chain_tx::work::bridge::CHECK,
    }
}

/// One OUTBOX_END item at block time `now`: class 2 runs the settle; class
/// 1 ends for an absent entry (case 1) or a register marked changed (case
/// 2, the entry held); adds END with this item's `dueTime` once the
/// register's delivered point is at or past the deadline (case 3); else
/// with tries left above 1 adds CHECK with one try fewer, due now (case 4);
/// else ends, and the entry waits for a paid settle (case 5).
pub fn run_end(s: &mut dyn StateWrite, it: &Item, now: u64, height: u64) -> Result<&'static str, ExecError> {
    run_end_in(s, it, now, height, false)
}

pub(crate) fn run_end_in(
    s: &mut dyn StateWrite,
    it: &Item,
    now: u64,
    height: u64,
    exports: bool,
) -> Result<&'static str, ExecError> {
    let Some(index) = word_u64(&it.object_ref) else {
        return Ok("not an index");
    };
    match it.data.first().copied() {
        Some(0) if it.data.len() == 1 && it.kind == OUTBOX_END && now >= it.due_time => {
            let k = keys::outbox_entry(index);
            if !records::exists(s, &k)? {
                return Ok("already ended");
            }
            let e = typed::get::<OutboxEntry, _>(s, &k)?;
            if !matches!(e.kind, kind::CALL | kind::VOID | kind::LIMIT_LOWER)
                || it.due_time != e.expires_at.saturating_mul(1000)
            {
                return Ok("unmatched deadline");
            }
            records::remove(s, &k)?;
            return Ok("deadline");
        }
        Some(class::END) => return Ok(settle_in(s, index, height, exports)?.1),
        Some(class::CHECK) => {}
        _ => return Ok("no class"),
    }
    let tries = it.data.get(1).copied().unwrap_or(0);
    let k = keys::outbox_entry(index);
    if !records::exists(&*s, &k)? {
        return Ok("case 1: absent");
    }
    let e = typed::get::<OutboxEntry, _>(&*s, &k)?;
    if lines::line(&*s, e.register_line)?.is_some_and(|l| l.code_changed == 1) {
        return Ok("case 2: held");
    }
    if lines::eth_delivered_line(&*s, e.register_line)?.is_some_and(|d| d.timestamp >= e.expires_at) {
        queue::add(s, queue::EXPIRY, now, end_item(index, it.due_time))?;
        return Ok("case 3: END added");
    }
    if tries > 1 {
        queue::add(s, queue::EXPIRY, now, check_item(index, now, tries - 1))?;
        return Ok("case 4: CHECK again");
    }
    Ok("case 5: waits for a settle")
}

/// Brings the node's frontier of the list to the outbox's count after a
/// block, pushing each new entry's id in index order. Every entry appended
/// in a block still exists at its end (a `Consumed` or an expiry needs a
/// later block), so its record holds the id.
pub fn catch_up<V: StateView + ?Sized>(v: &V, acc: &mut ListAcc) -> Result<(), ExecError> {
    let n = count(v)?;
    while acc.len() < n {
        let i = acc.len();
        let k = keys::outbox_entry(i);
        let e = typed::get_present::<OutboxEntry, _>(v, &k, "an entry appended in this block is gone")?;
        acc.push(e.entry_id);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words() {
        let mut w = [0u8; 32];
        w[31] = 7;
        assert_eq!(word_u64(&w), Some(7));
        w[23] = 1;
        assert_eq!(word_u64(&w), None);
        assert_eq!(word_u64(&[0; 31]), None);
    }

    #[test]
    fn items() {
        let c = check_item(5, 9_000, 1);
        assert_eq!((c.kind, c.due_time, c.data.clone()), (0x0F78, 9_000, vec![1, 1]));
        assert_eq!(word_u64(&c.object_ref), Some(5));
        assert_eq!(end_item(5, 9_000).data, vec![2]);
    }
}
