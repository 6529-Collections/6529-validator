//! Reopen the paid creation and wake from one selected branch. The rules
//! at the original slot determine whether it can carry the extra section.
//! Block heights select candidates. They cannot certify any of the facts.
use super::{
    bad_record, decode, encode, length, missing, read_block, Bundle, Diff, ExecError, Point, Schedule, State, Store,
    StoreError,
};
use chain_block::{
    codec::Block,
    store_inclusion::Evidence,
    store_sidecar::{self, Notice},
};
use chain_exec::{
    consensus::Bls,
    handlers::standing::follow::retained::branch::{trial::Paid, Accepted, Branch, Record},
    EpochClock, Params,
};
use chain_tx::{actions, rules::DAY_MS};
use std::sync::OnceLock;
use std::time::Instant;

pub(super) type Recovered<'s> = OnceLock<Branch<'s>>;

/// The one local ACT may re-use its preflight reads. The real block still
/// gets a new view, fee timeline, lease and execution. No disk record,
/// block result, input authority or preview lease is copied into it.
pub(crate) struct StorePath {
    numbers: super::Cache,
    archive: chain_exec::handlers::standing::follow::retained::Staged,
    wake: Option<chain_exec::handlers::standing::follow::retained::branch::StagedBranch>,
    tip: chain_exec::handlers::standing::follow::Checkpoint,
    first: u64,
    points: Vec<Point>,
    through: usize,
}

impl StorePath {
    pub(crate) fn resume<'s>(
        self,
        schedule: &'s Schedule,
        parent: &chain_block::frame::Parent<'_>,
    ) -> Option<Bundle<'s>> {
        let last = self.points.last()?;
        if self.tip.root != parent.root
            || self.tip.height != parent.height
            || last.header.slot != parent.slot
            || last.state.roots() != parent.state.roots()
        {
            return None;
        }
        let stores = OnceLock::new();
        if let Some(wake) = self.wake {
            let branch = wake.resume(schedule)?;
            branch.view(self.tip).ok()?;
            stores.set(branch).ok()?;
        }
        Some(Bundle {
            numbers: self.numbers,
            archive: self.archive.resume(schedule)?,
            stores,
            tip: self.tip,
            first: self.first,
            points: self.points,
            through: self.through,
            schedule,
        })
    }
}

// No ordinary result count can have this prefix. Store the values at
// the cut, not the values at block end or an unverified success flag.
const TAG: &[u8; 4] = b"ACT1";

pub(super) fn journal(state: &State, prefix: Option<&Diff>, undo: Vec<u8>) -> Result<Vec<u8>, StoreError> {
    let Some(prefix) = prefix else { return Ok(undo) };
    let mut before = state.fork();
    before.apply(prefix).map_err(|_| bad_record())?;
    let after = encode(&before, prefix, &[])?;
    let mut bytes = TAG.to_vec();
    length(&mut bytes, after.len())?;
    bytes.extend_from_slice(&after);
    bytes.extend_from_slice(&undo);
    Ok(bytes)
}

pub(super) fn split<'a>(bytes: &'a [u8], sched: &Schedule, slot: u64) -> Option<(&'a [u8], Option<Diff>)> {
    let Some(rest) = bytes.strip_prefix(TAG) else { return Some((bytes, None)) };
    if !actions::store_profile(sched.rules_at(slot)?) {
        return None;
    }
    let len = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?);
    let (after, undo) = rest.get(4..)?.split_at_checked(len as usize)?;
    let (results, writes) = decode(after)?;
    results.is_empty().then_some((undo, Some(writes)))
}

fn accepted(p: &Point) -> Accepted<'_> {
    Accepted { header: &p.header, state: &p.state, fields: &p.fields }
}

fn paid<'a>(p: &'a Point, e: &'a Evidence) -> Option<Paid<'a>> {
    let [bytes] = p.txs.as_slice() else { return None };
    Some(Paid { block: accepted(p), bytes, inclusion: e.inclusion() })
}

fn notice<'a>(block: &'a Block, schedule: &Schedule) -> Option<Notice<'a>> {
    let rules = schedule.rules_at(block.header.slot)?;
    if !actions::store_profile(rules) {
        return None;
    }
    let [bytes] = block.body.section(actions::store_section(rules))?.items.as_slice() else { return None };
    store_sidecar::decode(bytes)
}

fn original<S: Store>(store: &S, p: &Point) -> Result<Block, ExecError> {
    read_block(store, &p.header.block_root(), p.header.height)
}

// Advance one cursor. Every accepted height must extend the branch, even
// when a later parent has no store section of its own.
fn through(
    branch: &mut Branch<'_>,
    path: &mut std::slice::Iter<'_, Point>,
    height: u64,
    until: Option<Instant>,
) -> Option<()> {
    for p in path {
        super::check_time(until).ok()?;
        if branch.append(accepted(p)).ok()?.height == height {
            return Some(());
        }
    }
    None
}

impl<'s> Bundle<'s> {
    pub(crate) fn stage_store(self) -> StorePath {
        StorePath {
            numbers: self.numbers,
            archive: self.archive.stage(),
            wake: self.stores.into_inner().map(Branch::into_staged),
            tip: self.tip,
            first: self.first,
            points: self.points,
            through: self.through,
        }
    }

    /// Check the local operator's proposed attachment on this exact
    /// parent. No preview can populate the accepted branch's cache.
    pub(crate) fn preview_store<S: Store>(
        &self,
        store: &S,
        slot: u64,
        a: &chain_tx::envelope::Admitted,
        bytes: &[u8],
        bls: &dyn Bls,
        until: Instant,
    ) -> Result<bool, ExecError> {
        super::check_time(Some(until))?;
        let (at, created, renewed, start, wake) = match store_sidecar::decode(bytes) {
            Some(Notice::Create(_)) => return Ok(true), // The charged ACT checks this signature.
            Some(Notice::Post(at, created, renewed, start, wake)) => (at, created, renewed, start, wake),
            None => return Ok(false),
        };
        let (Some(appt), Some(carrier), Some(first)) = (self.at(at), self.at(created), self.at(start)) else {
            return Ok(false);
        };
        let Some(last) = self.points.last() else { return Ok(false) };
        let blocks = [original(store, appt)?, original(store, carrier)?];
        let renewal = if let Some(h) = renewed {
            let Some(p) = self.at(h) else { return Ok(false) };
            Some((p, original(store, p)?))
        } else {
            None
        };
        let check = || {
            let [appoint_block, create_block] = &blocks;
            let Notice::Create(signed) = notice(create_block, self.schedule)? else { return None };
            let app_ev = Evidence::verified(appoint_block, &appt.results, self.schedule, bls)?;
            let act_ev = Evidence::verified(create_block, &carrier.results, self.schedule, bls)?;
            let appointment = paid(appt, &app_ev)?;
            let act = paid(carrier, &act_ev)?;
            let time = self.schedule.slot_start_ms(slot)?;
            let params = self.store_params(slot)?;
            let mut branch = Branch::new(self.schedule).ok()?;
            let mut path = self.points.iter();
            through(&mut branch, &mut path, created, Some(until))?;
            let cut = self.store_cut(carrier)?;
            let (id, _) = branch.retain_paid_creation(&params, appointment, act, &cut, &signed, bls).ok()?;
            if !wake.body.starts_with(&id) {
                return None;
            }
            through(&mut branch, &mut path, last.header.height, Some(until))?;
            let proof;
            let active = if let Some((p, block)) = renewal.as_ref() {
                proof = Evidence::verified(block, &p.results, self.schedule, bls)?;
                paid(p, &proof)?
            } else {
                appointment
            };
            branch.preview_wake(&params, active, (accepted(first), accepted(last)), (a, time), &wake, bls).ok()
        };
        let valid = check().is_some();
        super::check_time(Some(until))?;
        Ok(valid)
    }

    fn store_params(&self, slot: u64) -> Option<Params> {
        let activation = self.schedule.entries().first()?.activation_time_ms;
        Some(Params {
            rules: self.schedule.rules_at(slot)?.clone(),
            activation_day: u32::try_from(activation / DAY_MS).ok()?,
            epochs: EpochClock::of(self.schedule)?,
        })
    }

    fn store_cut(&self, carrier: &Point) -> Option<State> {
        let mut cut = self.at(carrier.header.height.checked_sub(1)?)?.state.fork();
        cut.apply(carrier.store_prefix.as_ref()?).ok()?;
        Some(cut)
    }

    pub(super) fn recover_store<S: Store>(
        &self,
        store: &S,
        bls: &dyn Bls,
        until: Option<Instant>,
    ) -> Result<(), ExecError> {
        let tip = self.points.last().ok_or_else(missing)?;
        if self.stores.get().is_some() || !self.schedule.rules_at(tip.header.slot).is_some_and(actions::store_profile) {
            return Ok(());
        }
        // The first occupied slot at or after the minute closes is the
        // only eligible post. The 30-second slot in the middle can carry
        // a block of its own, including a change to the freeze record.
        let midnight = self.tip.time_ms - self.tip.time_ms % DAY_MS;
        let i = self.points.partition_point(|p| p.fields.native_time < midnight);
        let [first, next, tail @ ..] = &self.points[i..] else { return Ok(()) };
        let Some(end) = midnight.checked_add(60_000) else { return Ok(()) };
        let post = if next.fields.native_time < end {
            let Some(post) = tail.first() else { return Ok(()) };
            post
        } else {
            next
        };
        let rules = self.schedule.rules_at(post.header.slot).ok_or_else(missing)?;
        if first.fields.native_time != midnight
            || !actions::store_profile(rules)
            || !post.sections.iter().any(|(id, _)| *id == actions::store_section(rules))
        {
            return Ok(());
        }
        let block = original(store, post)?;
        let Some(Notice::Post(at, created, renewed, start, _)) = notice(&block, self.schedule) else { return Ok(()) };
        let (Some(appointment), Some(carrier)) = (self.at(at), self.at(created)) else {
            return Ok(());
        };
        if start != first.header.height || carrier.store_prefix.is_none() {
            return Ok(());
        }
        // An accepted ordinary anchor can carry a proposal that does not
        // authenticate a wake. Such a proposal earns no replay authority.
        let blocks = [original(store, appointment)?, original(store, carrier)?, block];
        let renewal = if let Some(h) = renewed {
            let Some(p) = self.at(h) else { return Ok(()) };
            Some((p, original(store, p)?))
        } else {
            None
        };
        if let Some(branch) = self.reopen([appointment, carrier, first, post], &blocks, renewal.as_ref(), bls, until) {
            let _ = self.stores.set(branch);
        }
        super::check_time(until)
    }

    fn reopen(
        &self,
        [appt, carrier, start, post]: [&Point; 4],
        blocks: &[Block; 3],
        renewal: Option<&(&Point, Block)>,
        bls: &dyn Bls,
        until: Option<Instant>,
    ) -> Option<Branch<'s>> {
        let [appoint_block, create_block, post_block] = blocks;
        let Notice::Create(signed) = notice(create_block, self.schedule)? else { return None };
        let Notice::Post(_, _, _, _, wake) = notice(post_block, self.schedule)? else { return None };
        let app_ev = Evidence::verified(appoint_block, &appt.results, self.schedule, bls)?;
        let act_ev = Evidence::verified(create_block, &carrier.results, self.schedule, bls)?;
        let post_ev = Evidence::verified(post_block, &post.results, self.schedule, bls)?;
        let appointment = paid(appt, &app_ev)?;
        let act = paid(carrier, &act_ev)?;
        let anchor = paid(post, &post_ev)?;
        let cut = self.store_cut(carrier)?;
        let params = self.store_params(post.header.slot)?;
        let mut retained = Branch::new(self.schedule).ok()?;
        let mut path = self.points.iter();
        through(&mut retained, &mut path, carrier.header.height, until)?;
        // The receipt under this block's state binds the cut roots,
        // the signed child, its charged parent and the committee.
        let (store, _) = retained.retain_paid_creation(&params, appointment, act, &cut, &signed, bls).ok()?;
        if !wake.body.starts_with(&store) {
            return None;
        }
        through(&mut retained, &mut path, post.header.height, until)?;
        let renew_ev;
        let active = if let Some((p, block)) = renewal {
            renew_ev = Evidence::verified(block, &p.results, self.schedule, bls)?;
            paid(p, &renew_ev)?
        } else {
            appointment
        };
        let next = self.at(start.header.height.checked_add(1)?)?;
        let middle = (next.header.height != post.header.height).then(|| accepted(next));
        retained.retain_paid_wake_path(&params, active, (accepted(start), middle), anchor, &wake, bls).ok()?;
        // Certify at the original POST, then prove the current parent.
        // FOLLOW still compares its store against the wake's starting state.
        if post.header.height != self.tip.height {
            through(&mut retained, &mut path, self.tip.height, until)?;
            retained.retain(accepted(self.points.last()?), Record::Store(store)).ok()?;
        }
        retained.view(self.tip).ok()?;
        Some(retained)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::import::ordered::needs_history_under;
    use chain_tx::Rules;

    #[test]
    fn storage_prefix_is_strictly_scoped_and_keeps_the_earlier_values() {
        let schedule = actions::store_calendar();
        let ordinary = actions::calendar(&Rules::v1(actions::NET));
        let active = schedule.entries().last().unwrap().activation_slot;
        let old = schedule.rules_at(active - 1).unwrap();
        let selected = schedule.rules_at(active).unwrap();
        let plain = ordinary.rules_at(active).unwrap();
        assert!(needs_history_under(selected, actions::FOLLOW, 1));
        assert!(!needs_history_under(selected, actions::FOLLOW, 2));
        for rules in [plain, old] {
            assert!(!needs_history_under(rules, actions::FOLLOW, 1));
        }

        let key = vec![0x0b, 0x13, 3];
        let later = vec![0x0b, 0x13, 4];
        let mut state = State::new();
        let existing = Diff::from([(later.clone(), Some(vec![0x0b, 0x13, 0, 1, 5]))]);
        state.apply(&existing).unwrap();
        let before = state.roots();
        let cut = Diff::from([(key, Some(vec![0x0b, 0x13, 0, 1, 9])), (later, None)]);
        let undo = encode(&state, &cut, &[]).unwrap();
        assert_eq!(journal(&state, None, undo.clone()).unwrap(), undo);
        let encoded = journal(&state, Some(&cut), undo.clone()).unwrap();
        assert_eq!(state.roots(), before);
        assert!(split(&encoded, &ordinary, active).is_none());
        assert!(split(&encoded, &schedule, active - 1).is_none());
        let (tail, writes) = split(&encoded, &schedule, active).unwrap();
        assert_eq!(tail, undo);
        assert_eq!(writes.as_ref(), Some(&cut));
        state.apply(&writes.unwrap()).unwrap();
        assert_ne!(state.roots(), before);
        state.apply(&decode(tail).unwrap().1).unwrap();
        assert_eq!(state.roots(), before);
        assert!(decode(&encoded).is_none());
        for end in 0..encoded.len() {
            let truncated = &encoded[..end];
            assert!(split(truncated, &schedule, active).and_then(|(body, _)| decode(body)).is_none());
        }
        let mut wrong = encoded.clone();
        wrong[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(split(&wrong, &schedule, active).is_none());
        wrong = encoded;
        wrong[11] = 1;
        assert!(split(&wrong, &schedule, active).is_none());
    }
}
