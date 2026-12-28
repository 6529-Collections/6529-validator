//! Queue 3 freeze notices. Time alone ends a freeze. A notice checks
//! any separate held-head timer but cannot execute or fund an act.
use super::{DAY, LAPSE, QUEUE, TERM};
use crate::{
    error::ExecError,
    items::{self, ItemCosts, QueueRun},
    params::Env,
};
use chain_state::{
    keys,
    queue::{self, Item},
    records::{self, AccessError},
    state::{Overlay, StateWrite},
};
use chain_tx::{hash::ZERO32, schema::Value, Rules};

const MINUTE: u64 = 60_000;
const MAX_NOTICES: usize = 8;
const MAX_GAP: u64 = 64;
const COUNTED_MAX: u64 = 16;
const BAD: ExecError = ExecError::Invariant("invalid champion notice queue");

// The preceding row wrote day buckets and did not service them. Their
// largest label is at most the last preceding day plus 90. Minute
// labels start at the actual cut in the authenticated schedule.
// Move only the old head to WorkCursor, keeping every bucket and item
// byte at its original key. New lifts need not wait for the old 90 days.
fn separate(s: &mut dyn StateWrite, r: &Rules, now: u64) -> Result<(), ExecError> {
    let cut = r.actions_since_ms;
    let first_day = cut / DAY;
    let first_minute = cut / MINUTE;
    if cut > now || !cut.is_multiple_of(DAY) || first_day + TERM / DAY > first_minute {
        return Err(BAD);
    }
    let head = queue::head(s, QUEUE)?;
    if head.pending == 0 || head.bucket >= first_minute {
        return Ok(());
    }
    let cursor = keys::work_cursor(LAPSE, &ZERO32);
    if head.bucket >= first_day || records::exists(s, &cursor)? {
        return Err(BAD);
    }
    let key = keys::queue(QUEUE);
    let raw = s.get(&key).map_err(AccessError::State)?.ok_or(BAD)?;
    records::write(s, &cursor, vec![Value::Uint(1), Value::Bytes(raw), Value::Uint(0)])?;
    s.delete(&key).map_err(AccessError::State)?;
    Ok(())
}

pub(super) fn push(s: &mut dyn StateWrite, r: &Rules, now: u64, it: Item) -> Result<(), ExecError> {
    separate(s, r, now)?;
    queue::add_in(s, QUEUE, now / MINUTE, it.due_time / MINUTE, it)?;
    Ok(())
}

// After a long gap, walking 90 days minute by minute would need 129,600
// absent bucket proofs. For a small queue the authenticated item count
// proves exactly which buckets remain. Older day keys sort before every
// minute key. With a larger backlog, resume from the stored head in the
// next block rather than demanding an unbounded witness.
fn seek(s: &mut dyn StateWrite, end: u64, prior: u64) -> Result<u64, ExecError> {
    let h = queue::head(s, QUEUE)?;
    if h.pending == 0 || end.saturating_sub(h.bucket) <= MAX_GAP {
        return Ok(end);
    }
    let total = h.pending.checked_add(prior).ok_or(BAD)?;
    if total > COUNTED_MAX {
        return Ok(h.bucket + MAX_GAP);
    }
    let prefix = keys::KeyBuilder::new(keys::family::QUEUE_ITEM).u8(QUEUE).build();
    let all = s.range_counted(&prefix, total).map_err(AccessError::State)?;
    let (next, _) = all.get(prior as usize).ok_or(BAD)?;
    let (_, fields) = records::decode_key(next).map_err(AccessError::Record)?;
    let [_, Value::Uint(bucket), Value::Uint(seq)] = fields.as_slice() else { return Err(BAD) };
    let bucket = u64::try_from(*bucket).map_err(|_| BAD)?;
    if bucket == h.bucket && *seq == u128::from(h.seq) {
        return Ok(end);
    }
    if bucket <= h.bucket || *seq != 0 || queue::bucket_count(s, QUEUE, h.bucket)? != h.seq {
        return Err(BAD);
    }
    if h.seq != 0 {
        s.delete(&keys::queue_bucket(QUEUE, h.bucket)).map_err(AccessError::State)?;
    }
    records::write(
        s,
        &keys::queue(QUEUE),
        vec![Value::Uint(bucket.min(end).into()), Value::Uint(0), Value::Uint(h.pending.into())],
    )?;
    Ok(end)
}

struct Run<'a> {
    env: &'a Env<'a>,
    budget: u64,
    costs: ItemCosts,
    out: QueueRun,
}

impl Run<'_> {
    // Each phase shares the same item count and budget. A block runs
    // exactly one over-budget item only if it would otherwise run none.
    fn drain(&mut self, s: &mut dyn StateWrite, width: u64, prior: u64) -> Result<(), ExecError> {
        let end = self.env.block.time_ms / width;
        while self.out.ran.len() < MAX_NOTICES {
            let stop = if width == MINUTE { seek(s, end, prior)? } else { end };
            let Some((bucket, seq, it)) = queue::next_ended_sparse(s, QUEUE, |b| b < stop)? else { break };
            if it.kind != LAPSE || it.due_time / width != bucket {
                return Err(BAD);
            }
            let total = self.out.work.checked_add(self.costs.cost(&it)).ok_or(BAD)?;
            if !self.out.ran.is_empty() && total > self.budget {
                break;
            }
            items::run_item_at(s, &it, self.env)?;
            queue::take(s, QUEUE, bucket, seq)?;
            self.out.ran.push((bucket, seq));
            self.out.work = total;
        }
        Ok(())
    }

    // Use the regular queue operations on the old head inside an overlay.
    // Publish its progress only as a cursor, never over the minute head.
    fn prior(&mut self, s: &mut dyn StateWrite) -> Result<u64, ExecError> {
        let cursor = keys::work_cursor(LAPSE, &ZERO32);
        let fields = records::read(s, &cursor)?;
        let [Value::Uint(stage), Value::Bytes(head), Value::Uint(done)] = fields.as_slice() else {
            return Err(BAD);
        };
        match *stage {
            0 if head.is_empty() && *done == 0 => return Ok(0),
            1 if !head.is_empty() => {}
            _ => return Err(BAD),
        }
        let key = keys::queue(QUEUE);
        let mut old = Overlay::new(&*s);
        old.set(&key, head.clone()).map_err(AccessError::State)?;
        self.drain(&mut old, DAY, 0)?;
        let pending = queue::head(&old, QUEUE)?.pending;
        let mut diff = old.into_diff();
        let changed = diff.remove(&key).ok_or(BAD)?;
        if changed.as_ref() == Some(head) {
            return Ok(pending);
        }
        for (k, value) in diff {
            match value {
                Some(v) => s.set(&k, v),
                None => s.delete(&k),
            }
            .map_err(AccessError::State)?;
        }
        if let Some(raw) = changed {
            let count = done.checked_add(self.out.ran.len() as u128).ok_or(BAD)?;
            records::write(s, &cursor, vec![Value::Uint(1), Value::Bytes(raw), Value::Uint(count)])?;
        } else {
            s.delete(&cursor).map_err(AccessError::State)?;
        }
        Ok(pending)
    }
}

/// One system pass, older day notices first and then ended minutes.
pub fn run(s: &mut dyn StateWrite, env: &Env<'_>, budget: u64) -> Result<QueueRun, ExecError> {
    let r = &env.params.rules;
    if !chain_tx::actions::active(r) {
        return Ok(QueueRun::default());
    }
    separate(s, r, env.block.time_ms)?;
    let mut pass = Run { env, budget, costs: ItemCosts::of(env.params), out: QueueRun::default() };
    let prior = pass.prior(s)?;
    pass.drain(s, MINUTE, prior)?;
    Ok(pass.out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        handlers::testkit::env,
        params::{Block, Params},
    };
    use chain_state::{
        state::{Diff, Recorder},
        State, StateView,
    };
    use chain_tx::{
        ids::NETWORK_ID_CHAIN_1,
        schedule::{with_eth_start, Entry, Schedule, TEST_ETH_START},
        versions,
    };

    fn notice(due_time: u64) -> Item {
        Item { kind: LAPSE, object_ref: [33; 32], due_time, data: vec![] }
    }

    fn rows() -> (Params, Params) {
        let first = Rules::v1(NETWORK_ID_CHAIN_1);
        let span = DAY / u64::from(first.slot_ms);
        let start = u64::from(first.issuance_start_day) * DAY;
        let mut entries = vec![Entry::new(1, first.params(), 0, start)];
        for version in 2..=20 {
            let day = u64::from(version - 1);
            let row = Entry::new(version, versions::entry_params(version).unwrap(), day * span, start + day * DAY);
            entries.push(if version == 13 { with_eth_start(row, &TEST_ETH_START) } else { row });
        }
        let schedule = Schedule::new(entries, NETWORK_ID_CHAIN_1);
        assert!(schedule.check().is_empty());
        let at = |slot| Params::new(schedule.rules_at(slot).unwrap().clone());
        (at(19 * span - 1), at(19 * span))
    }

    fn service(s: &dyn StateView, p: &Params, time_ms: u64, budget: u64) -> (QueueRun, Diff) {
        let env = Env { block: Block { height: 1, time_ms }, params: p, ..env() };
        let mut overlay = Overlay::new(s);
        let result = run(&mut overlay, &env, budget).unwrap();
        let diff = overlay.into_diff();
        assert_eq!(result.work, result.ran.len() as u64 * 26_100);
        assert!(diff.len() <= 4 + 2 * result.ran.len());
        (result, diff)
    }

    #[test]
    fn skipped_minutes_prove_each_empty_bucket_and_write_only_the_head() {
        let (_, p) = rows();
        let cut = p.rules.actions_since_ms;
        let base = cut / MINUTE;
        let now = cut + 200 * MINUTE;
        let mut s = State::new();
        for offset in 65..82 {
            push(&mut s, &p.rules, cut, notice(cut + offset * MINUTE)).unwrap();
        }
        let rec = Recorder::new(&s);
        let (empty, diff) = service(&rec, &p, now, 0);
        assert_eq!(empty, QueueRun::default());
        assert_eq!(diff.keys().collect::<Vec<_>>(), [&keys::queue(QUEUE)]);
        let reads = rec.keys();
        for n in 0..64 {
            assert!(reads.contains(&keys::queue_bucket(QUEUE, base + n)));
        }
        assert!(!reads.contains(&keys::queue_bucket(QUEUE, base + 64)));
        let witness = s.witness(&reads);
        assert_eq!(service(&witness, &p, now, 0), (empty, diff.clone()));
        s.apply(&diff).unwrap();
        assert_eq!(queue::head(&s, QUEUE).unwrap().bucket, base + 64);

        let start = now + u64::from(p.rules.slot_ms);
        for (i, n) in [8, 8, 1].into_iter().enumerate() {
            let at = start + i as u64 * u64::from(p.rules.slot_ms);
            let (out, diff) = service(&s, &p, at, if n == 1 { 0 } else { u64::MAX });
            assert_eq!(out.ran.len(), n);
            for (key, value) in &diff {
                assert!(value.is_some() || s.get(key).unwrap().is_some());
            }
            s.apply(&diff).unwrap();
        }
        assert_eq!(s.len(), (0, 0));
    }

    #[test]
    fn day_and_minute_heads_share_one_first_notice_after_a_gap() {
        let (old, p) = rows();
        let cut = p.rules.actions_since_ms;
        let mut s = State::new();
        let posted = cut - MINUTE;
        let due = posted + TERM;
        let day = queue::add(&mut s, QUEUE, posted, notice(due)).unwrap();
        assert_eq!(service(&s, &old, posted, u64::MAX), (QueueRun::default(), Diff::new()));
        let cursor = keys::work_cursor(LAPSE, &ZERO32);
        let (empty, carry) = service(&s, &p, cut + 65 * DAY, 0);
        assert_eq!(empty, QueueRun::default());
        assert_eq!(carry.len(), 2);
        assert_eq!(carry[&keys::queue(QUEUE)], None);
        assert!(carry[&cursor].is_some());
        s.apply(&carry).unwrap();
        assert_eq!(queue::item(&s, QUEUE, day.0, day.1).unwrap(), notice(due));

        push(&mut s, &p.rules, due, notice(due)).unwrap();
        let minute = (due / MINUTE, 0);
        let closed = cut + TERM;
        for room in [0, 26_100, 52_199] {
            let (out, diff) = service(&s, &p, closed, room);
            assert_eq!(out.ran, [day]);
            assert_eq!(diff.len(), 3);
            assert_eq!(diff[&cursor], None);
            assert_eq!(diff[&keys::queue_bucket(QUEUE, day.0)], None);
            assert_eq!(diff[&keys::queue_item(QUEUE, day.0, day.1)], None);
        }
        let (out, diff) = service(&s, &p, closed, 52_200);
        assert_eq!(out.ran, [day, minute]);
        assert_eq!(diff.len(), 6);
        s.apply(&diff).unwrap();
        assert_eq!(s.len(), (0, 0));
    }

    #[test]
    fn a_late_cut_keeps_the_actual_day_head_and_starts_an_independent_minute_queue() {
        let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
        let cut = (u64::from(r.issuance_start_day) + 300) * DAY;
        r.actions_since_ms = cut;
        let mut state = State::new();
        let old = cut - MINUTE;
        let old_item = notice(old + TERM);
        let position = queue::add(&mut state, QUEUE, old, old_item.clone()).unwrap();
        let cursor = keys::work_cursor(LAPSE, &ZERO32);
        let prior = chain_state::StateView::get(&state, &keys::queue(QUEUE)).unwrap().unwrap();
        push(&mut state, &r, cut, notice(cut)).unwrap();
        assert_eq!(records::read(&state, &cursor).unwrap(), [Value::Uint(1), Value::Bytes(prior), Value::Uint(0)]);
        assert_eq!(queue::item(&state, QUEUE, position.0, position.1).unwrap(), old_item);
        assert_eq!(queue::item(&state, QUEUE, cut / MINUTE, 0).unwrap(), notice(cut));
        let roots = state.roots();
        separate(&mut state, &r, cut + DAY).unwrap();
        assert_eq!(state.roots(), roots);
    }

    #[test]
    fn missing_early_or_ambiguous_notice_cut_stops_before_migration() {
        let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
        let cut = u64::from(r.issuance_start_day) * DAY;
        let mut state = State::new();
        queue::add(&mut state, QUEUE, cut - MINUTE, notice(cut)).unwrap();
        let roots = state.roots();
        for at in [0, cut - DAY, cut - 1, cut + DAY] {
            r.actions_since_ms = at;
            assert_eq!(separate(&mut state, &r, cut), Err(BAD));
            assert_eq!(state.roots(), roots);
        }
    }
}
