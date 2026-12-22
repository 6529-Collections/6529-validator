//! Synthetic ordinary rehearsal only. AI shared proposal draft A §§930–1005.
use crate::{consensus::Cx8, error::ExecError, params::Env};
use chain_state::{records, StateView, StateWrite};
use chain_tx::schema::Value;
const KEY: [u8; 2] = chain_state::keys::family::HALT_CLOCK.to_be_bytes();
const BAD: ExecError = ExecError::Invariant("inconsistent AI live clock");
const KEEP: u64 = 31 * 86_400_000;
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Clock {
    pub halted: u64,
    gaps: Vec<(u64, u64)>,
}
impl Clock {
    pub fn read(s: &dyn StateView, now: u64) -> Result<Self, ExecError> {
        let f = records::read(s, &KEY)?;
        let [Value::Uint(total), Value::List(gaps)] = &f[..] else { return Err(BAD) };
        let mut clock = Self { halted: u64::try_from(*total).map_err(|_| BAD)?, gaps: vec![] };
        if clock.halted > now || (clock.halted == 0) != gaps.is_empty() {
            return Err(BAD);
        }
        let (mut last, mut sum) = (0u64, 0u64);
        for item in gaps {
            let [Value::Uint(end), Value::Uint(width)] = item.as_struct().ok_or(BAD)? else { return Err(BAD) };
            let (end, width) = (u64::try_from(*end).map_err(|_| BAD)?, u64::try_from(*width).map_err(|_| BAD)?);
            if width == 0 || end > now || end.checked_sub(width).ok_or(BAD)? <= last {
                return Err(BAD);
            }
            last = end;
            sum = sum.checked_add(width).ok_or(BAD)?;
            clock.gaps.push((end, width));
        }
        if sum > clock.halted {
            return Err(BAD);
        }
        if let Some((end, len)) = clock.gaps.first() {
            if clock.halted - sum > end - len {
                return Err(BAD);
            }
        }
        Ok(clock)
    }
    pub fn live(&self, at: u64) -> Result<u64, ExecError> {
        let mut h = self.halted;
        for &(end, len) in &self.gaps {
            h = h.checked_sub(end.saturating_sub(at).min(len)).ok_or(BAD)?
        }
        at.checked_sub(h).ok_or(BAD)
    }
    fn append(&mut self, at: u64, len: u64) -> Result<(), ExecError> {
        if len == 0 || self.gaps.last().is_some_and(|g| at.saturating_sub(len) <= g.0) {
            return Err(BAD);
        }
        self.halted = self.halted.checked_add(len).ok_or(BAD)?;
        self.gaps.push((at, len));
        let live = at.checked_sub(self.halted).ok_or(BAD)?;
        while live.checked_sub(self.live(self.gaps[0].0)?).ok_or(BAD)? >= KEEP {
            self.gaps.remove(0);
        }
        if self.gaps.len() > 32 {
            let first = self.gaps.remove(0);
            self.gaps[0].1 = self.gaps[0].1.checked_add(first.1).ok_or(BAD)?;
        }
        Ok(())
    }
    fn save(&self, s: &mut dyn StateWrite) -> Result<(), ExecError> {
        let n = |x: u64| Value::Uint(x.into());
        let gaps = self.gaps.iter().map(|&(end, len)| Value::Struct(vec![n(end), n(len)])).collect();
        records::write(s, &KEY, vec![n(self.halted), Value::List(gaps)])?;
        Ok(())
    }
}
/// Called once after MERGE_WORK, before scans and any payment. The parent
/// slot and schedule come from verified block execution, never the payer.
pub fn decide(s: &mut dyn StateWrite, env: &Env<'_>, cx: &Cx8<'_>) -> Result<(), ExecError> {
    let r = &env.params.rules;
    if !r.joint_19() {
        return Ok(());
    }
    crate::consensus::in_force(cx, env.params)?;
    let t = env.block.time_ms;
    if cx.parent_slot >= cx.slot
        || cx.sched.slot_start_ms(cx.slot) != Some(t)
        || r.gap_min_ms < 10 * u64::from(r.slot_ms)
        || r.gap_min_ms == 0
    {
        return Err(BAD);
    }
    if !cx.sched.rules_at(cx.parent_slot).ok_or(BAD)?.joint_19() {
        return Ok(());
    }
    let start = cx.sched.slot_start_ms(cx.parent_slot + 1).ok_or(BAD)?;
    let g = t.checked_sub(start).ok_or(BAD)?;
    if g >= r.gap_min_ms {
        let mut clock = Clock::read(s, start)?;
        clock.append(t, g)?;
        clock.save(s)?;
    }
    Ok(())
}

use crate::{error::Fail, handlers::Cx, items::QueueRun};
use chain_state::queue;
pub const RECLAIM: u8 = queue::AI_RECLAIM;
pub(crate) fn live_at(s: &dyn StateView, cx: &Cx<'_>) -> Result<u64, Fail> {
    let r = &cx.params.rules;
    let at = cx.block.time_ms;
    if !chain_tx::ai_payments::extended(r) {
        return Ok(at);
    }
    let c = Clock::read(s, at)?;
    cx.meter.add(if c.halted == 0 { r.prices().absent() } else { r.prices().read() })?;
    Ok(c.live(at)?)
}
pub(crate) fn lane(cx: &Cx<'_>) -> u8 {
    if chain_tx::ai_payments::extended(&cx.params.rules) {
        RECLAIM
    } else {
        queue::EXPIRY
    }
}
/// One-time bridge for items originally in queue 1. It is never run for
/// a new channel. Before removing the old item, preserve its index work.
pub(crate) fn bridge(s: &mut dyn StateWrite, env: &Env<'_>, it: &queue::Item) -> Result<(), ExecError> {
    let r = &env.params.rules;
    if !chain_tx::ai_payments::extended(r) {
        return Err(BAD);
    }
    let at = env.block.time_ms;
    let live = Clock::read(s, at)?.live(at)?;
    if live / queue::BUCKET_MS > it.due_time / queue::BUCKET_MS {
        crate::handlers::ai_channels::settle_checked(s, it, env, live)?;
        return Ok(());
    }
    if !it.data.is_empty() {
        return Err(BAD);
    }
    if crate::handlers::ai_payments::legacy::converting(s, r)? {
        crate::handlers::ai_payments::legacy::catch_up(s, &it.object_ref, r, at)?;
    }
    queue::add(s, RECLAIM, live, it.clone())?;
    Ok(())
}
/// Deciding work is charged before the ordinary scans. Its first item
/// runs even when earlier work has exhausted this block's allowance.
pub fn deadlines(s: &mut dyn StateWrite, env: &Env<'_>, remaining: u64) -> Result<QueueRun, ExecError> {
    use crate::handlers::ai_payments;
    let r = &env.params.rules;
    if !chain_tx::ai_payments::extended(r) {
        return Ok(QueueRun::default());
    }
    let ceiling =
        u128::from(r.txs_max_ru()) * u128::from(r.system_work_bps) * u128::from(r.deadline_work_bps) / 100_000_000;
    let room = remaining.min(u64::try_from(ceiling).map_err(|_| BAD)?);
    let now = env.block.time_ms;
    let live = Clock::read(s, now)?.live(now)?;
    let mut work = 0u64;
    let ran = queue::run(s, queue::AI_DECIDING, live, u64::MAX, room, ai_payments::item_cost, |s, it| {
        if it.kind != ai_payments::DECIDE_DEPOSIT || it.due_time > live {
            return Err(BAD);
        }
        ai_payments::settle_deposit(s, &it, env)?;
        work = work.checked_add(ai_payments::item_cost(&it)).ok_or(BAD)?;
        Ok(())
    })?;
    Ok(QueueRun { work, ran })
}
/// Both kinds share one FIFO, first-item guarantee and per-block ceiling.
pub fn reclaim(s: &mut dyn StateWrite, env: &Env<'_>, budget: u64) -> Result<QueueRun, ExecError> {
    let r = &env.params.rules;
    if !chain_tx::ai_payments::extended(r) {
        return Ok(QueueRun::default());
    }
    let at = env.block.time_ms;
    let c = Clock::read(s, at)?;
    let live = c.live(at)?;
    use crate::handlers::{ai_channels, ai_payments};
    let price = |it: &queue::Item| match it.kind {
        crate::handlers::champion_anchor::EXPIRE if chain_tx::champion_anchor::enabled(r) => 8_700,
        ai_payments::TICKET_EXPIRY => ai_payments::item_cost(it),
        _ => chain_tx::work::ai_channels::payment_settle(),
    };
    let mut work = 0u64;
    let ran = queue::run(s, RECLAIM, live, r.reclaim_items_max.into(), budget, price, |s, it| {
        if it.due_time > live {
            return Err(BAD);
        }
        match it.kind {
            queue::AI_CHANNEL_SETTLE => {
                ai_channels::settle_checked(s, &it, env, live)?;
            }
            crate::handlers::champion_anchor::EXPIRE if chain_tx::champion_anchor::enabled(r) => {
                crate::handlers::champion_anchor::expire(s, &it, live)?;
            }
            ai_payments::TICKET_EXPIRY => ai_payments::expire_ticket(s, &it, env)?,
            _ => return Err(BAD),
        }
        work = work.checked_add(price(&it)).ok_or(BAD)?;
        Ok(())
    })?;
    Ok(QueueRun { work, ran })
}
