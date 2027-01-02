//! Daily profile credits for API readers. A row belongs to the exact
//! finalized post-state that applied its day. The previous row belongs to
//! the previous day's own post-state, even if wallets have moved since.

mod archive;
#[cfg(test)]
mod tests;

use super::details::Details;
use chain_exec::daily::TdhDailyApply;
use chain_exec::ratings::cap::{bound_wallets, cap_wallets_on};
use chain_exec::tdh::{self, DayLists, HeldLists};
use chain_exec::typed::{self, Principal};
use chain_state::keys::family;
use chain_state::state::StateScan;
use chain_state::{State, StateCommitment};
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, PoisonError};

use crate::engine::tree::Held;
use crate::store::Store;

/// Two complete snapshots, including their own previous-day figures.
/// An API index that would exceed the local budgets is unavailable, never
/// a truncated list presented as the complete day.
const KEEP: usize = 2;
const MAX_PROFILES: usize = 500_000;
const MAX_BINDINGS: usize = 1_000_000;
const SCAN: usize = 1024;

/// The applied lists, block and both trees of its post-state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub network_id: B32,
    pub root: B32,
    pub app_state_root: B32,
    pub registration_root: B32,
    pub day: u32,
    pub height: u64,
    pub slot: u64,
    pub time_ms: u64,
    pub roots: DayLists,
    pub token_root: B32,
}

/// One Principal, including those with no bindings or no qualifying holdings.
/// Missing history and a known previous credit of zero are distinct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub id: B32,
    pub handle: String,
    pub kind: u8,
    pub status: u8,
    pub wallets: Vec<[u8; 20]>,
    pub tdh: u128,
    pub previous_tdh: Option<u128>,
    pub change: Option<i128>,
}

/// One immutable, ID-ordered day. Its lists and any available intermediate
/// figures stay with the index, independent of head and read-view eviction.
#[derive(Clone)]
pub struct Snapshot {
    pub source: Source,
    pub previous: Option<Source>,
    pub lists: Arc<HeldLists>,
    pub details: Option<Arc<Details>>,
    pub rows: Vec<Profile>,
}

type Baseline<'a> = (Source, &'a [Profile]);

impl Snapshot {
    fn baseline(&self) -> Baseline<'_> {
        (self.source, &self.rows)
    }

    fn compare(mut self, prior: Option<Baseline<'_>>) -> Option<Self> {
        let src = self.source;
        if let Some((p, rows)) = prior.filter(|(p, _)| {
            p.day.checked_add(1) == Some(src.day)
                && p.network_id == src.network_id
                && p.height < src.height
                && p.slot < src.slot
        }) {
            self.previous = Some(p);
            // Both indexes are strictly ordered by ID. A missing ID did
            // not exist on that day and has no numeric change.
            let mut prev = rows.iter().peekable();
            for row in &mut self.rows {
                while prev.peek().is_some_and(|r| r.id < row.id) {
                    prev.next();
                }
                row.compared(prev.next_if(|r| r.id == row.id).map(|r| r.tdh))?;
            }
        }
        Some(self)
    }

    pub fn checked_details(&self) -> Option<&Details> {
        self.details.as_deref().filter(|d| d.matches(&self.source.roots.wallet_root, &self.source.token_root))
    }

    /// One principal in logarithmic time.
    pub fn get(&self, id: &B32) -> Option<&Profile> {
        self.rows.binary_search_by_key(id, |r| r.id).ok().map(|i| &self.rows[i])
    }

    /// Exclusive principal cursor. The returned cursor is the last ID
    /// served, and only present if there are further rows.
    pub fn page(&self, after: Option<&B32>, limit: usize) -> (&[Profile], Option<B32>) {
        let start = after.map_or(0, |id| self.rows.partition_point(|r| r.id <= *id));
        let end = start.saturating_add(limit).min(self.rows.len());
        let rows = &self.rows[start..end];
        (rows, rows.last().filter(|_| end < self.rows.len()).map(|r| r.id))
    }
}

impl Profile {
    fn compared(&mut self, previous: Option<u128>) -> Option<()> {
        self.previous_tdh = previous;
        self.change = match previous {
            Some(value) => Some(i128::try_from(self.tdh).ok()?.checked_sub(i128::try_from(value).ok()?)?),
            None => None,
        };
        Some(())
    }
}

/// StateCommitment is kept with the disk index to check its source against
/// the exact ancestor's header on a restart.
struct Stamp {
    fields: StateCommitment,
    slot: u64,
    root: B32,
    item: TdhDailyApply,
}

impl Stamp {
    fn source(&self) -> Source {
        let day = self.item.cycle_day;
        Source {
            network_id: self.fields.network_id,
            root: self.root,
            app_state_root: self.fields.app_state_root,
            registration_root: self.fields.registration_root,
            day,
            height: self.fields.height,
            slot: self.slot,
            time_ms: self.fields.native_time,
            roots: DayLists::of(day, &self.item.record()),
            token_root: self.item.token_root,
        }
    }
}

struct Capture {
    stamp: Stamp,
    state: State,
    lists: Arc<HeldLists>,
    details: Option<Arc<Details>>,
}

impl Capture {
    /// Never use the current tip to explain an earlier day, or the previous
    /// day's credit with new bindings. This whole pass runs off the driver.
    fn build(&self, previous: Option<Baseline<'_>>) -> Option<Snapshot> {
        let source = self.stamp.source();
        let state = &self.state;
        if state.is_witness()
            || state.roots() != (source.app_state_root, source.registration_root)
            || source.day == 0
            || tdh::current_day(state).ok()?? != source.roots
            || super::applied_item(state, source.day).ok()?? != self.stamp.item
            || self.lists.roots(source.day)? != source.roots
        {
            return None;
        }
        let previous = previous.filter(|(p, _)| {
            super::applied_item(state, p.day)
                .ok()
                .flatten()
                .is_some_and(|item| item.token_root == p.token_root && DayLists::of(p.day, &item.record()) == p.roots)
        });
        let mut rows = Vec::new();
        let mut left = MAX_BINDINGS;
        let prefix = family::PRINCIPAL.to_be_bytes();
        let mut after: Option<Vec<u8>> = None;
        loop {
            let page = state.range(&prefix, after.as_deref(), SCAN).ok()?;
            if rows.len().checked_add(page.len())? > MAX_PROFILES {
                return None;
            }
            for (key, raw) in &page {
                let id = key.get(2..)?.try_into().ok()?;
                let p = typed::from_value::<Principal>(raw).ok()?;
                left = left.checked_sub(usize::from(p.wallets))?;
                let wallets = bound_wallets(state, &id).ok()?;
                let tdh = cap_wallets_on(&*self.lists, &source.roots, &wallets).ok()?;
                rows.push(Profile {
                    id,
                    handle: p.handle,
                    kind: p.kind,
                    status: p.status,
                    wallets,
                    tdh,
                    previous_tdh: None,
                    change: None,
                });
            }
            if page.len() < SCAN {
                break;
            }
            after = Some(page.last()?.0.clone());
        }
        let details = self.details.clone().filter(|d| d.matches(&source.roots.wallet_root, &source.token_root));
        Snapshot { source, previous: None, lists: self.lists.clone(), details, rows }.compare(previous)
    }
}

type Days = Arc<Mutex<BTreeMap<u32, Arc<Snapshot>>>>;

/// A stopped node's private copy. Open only sources on the finalized
/// branch. Complete any bounded recovery before serving requests, without
/// starting a worker or writing either index back into the copy.
pub fn frozen(dir: &Path, store: &impl Store, schedule: &Schedule, lists: &HeldLists) -> BTreeMap<u32, Arc<Snapshot>> {
    let days = Days::default();
    if let Some(recovery) = archive::Recovery::capture(store, schedule, lists) {
        recovery.restore(dir, &days, Mode::Frozen);
    }
    let mut held = days.lock().unwrap_or_else(PoisonError::into_inner);
    std::mem::take(&mut *held)
}

#[derive(Clone, Copy)]
enum Mode {
    Live,
    Frozen,
}

/// A worker takes ownership of a fork and a shared list. Even in rapid
/// catch-up the queue holds at most the two visible days and their
/// preceding baseline. Indexing never gates votes or block acceptance.
pub struct History {
    days: Days,
    pending: Arc<Mutex<VecDeque<Work>>>,
    waiting: Mutex<BTreeMap<u32, (TdhDailyApply, Waiting)>>,
    wake: mpsc::SyncSender<()>,
}

enum Waiting {
    Live(Box<(Stamp, State)>),
    Restart(archive::Recovery),
}

fn matching(lists: &HeldLists, item: &TdhDailyApply) -> Option<Arc<HeldLists>> {
    let day = item.cycle_day;
    let held = lists.one_day(day)?;
    (held.roots(day)? == DayLists::of(day, &item.record())).then(|| Arc::new(held))
}

enum Work {
    Applied(Box<Capture>),
    Restore(Box<archive::Recovery>),
}

impl History {
    pub(super) fn open(dir: PathBuf, figures: Arc<Mutex<super::details::Cache>>) -> std::io::Result<Self> {
        let (wake, receiver) = mpsc::sync_channel(1);
        let pending = Arc::new(Mutex::new(VecDeque::new()));
        let days = Days::default();
        let history = Self { days: days.clone(), pending: pending.clone(), waiting: Mutex::default(), wake };
        std::thread::Builder::new().name("tdh-profiles".into()).spawn(move || {
            while receiver.recv().is_ok() {
                loop {
                    let job = pending.lock().unwrap_or_else(PoisonError::into_inner).pop_front();
                    match job {
                        Some(Work::Applied(c)) => publish(&dir, &days, *c, None, Mode::Live),
                        Some(Work::Restore(r)) => r.restore(&dir, &days, Mode::Live),
                        None => break,
                    }
                }
                enrich(&dir, &days, &figures);
            }
        })?;
        Ok(history)
    }

    pub fn get(&self, day: u32) -> Option<Arc<Snapshot>> {
        self.days.lock().unwrap_or_else(PoisonError::into_inner).get(&day).cloned()
    }

    fn enqueue(&self, job: Work) {
        let mut queue = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if queue.len() > KEEP {
            queue.pop_front();
        }
        queue.push_back(job);
        drop(queue);
        self.refresh();
    }

    pub(super) fn refresh(&self) {
        // A full channel means the worker already has a wake-up pending.
        let _ = self.wake.try_send(());
    }

    pub(in crate::engine) fn applied(
        &self,
        block: &Held,
        state: &State,
        lists: &HeldLists,
        details: Option<Arc<Details>>,
    ) {
        let [item] = block.applied.tdh.as_slice() else { return };
        let stamp = Stamp {
            fields: block.applied.commitment.clone(),
            root: block.record.root,
            slot: block.record.slot,
            item: *item,
        };
        let day = item.cycle_day;
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.retain(|&d, _| d >= day.saturating_sub((KEEP - 1) as u32));
        let Some(lists) = matching(lists, item) else {
            // Agreement allows a day to be applied before its lists arrive.
            // Keep only the exact finalized fork, never a later head state.
            waiting.insert(day, (*item, Waiting::Live(Box::new((stamp, state.fork())))));
            return;
        };
        drop(waiting);
        self.enqueue(Work::Applied(Box::new(Capture { stamp, state: state.fork(), lists, details })));
    }

    pub(in crate::engine) fn restart(&self, store: &impl Store, schedule: &Schedule, lists: &HeldLists) {
        if let Some(recovery) = archive::Recovery::capture(store, schedule, lists) {
            let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            for item in &recovery.missing {
                waiting.insert(item.cycle_day, (*item, Waiting::Restart(recovery.deferred())));
            }
            drop(waiting);
            self.enqueue(Work::Restore(Box::new(recovery)));
        }
    }

    pub(in crate::engine) fn adopted(&self, item: &TdhDailyApply, lists: &HeldLists, details: Option<Arc<Details>>) {
        let day = item.cycle_day;
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        if waiting.get(&day).is_none_or(|(expected, _)| expected != item) {
            return;
        }
        let Some(lists) = matching(lists, item) else { return };
        let Some((_, source)) = waiting.remove(&day) else { return };
        drop(waiting);
        self.enqueue(match source {
            Waiting::Live(c) => {
                let (stamp, state) = *c;
                Work::Applied(Box::new(Capture { stamp, state, lists, details }))
            }
            Waiting::Restart(r) => Work::Restore(Box::new(r.retry(*item, lists))),
        });
    }
}

fn publish(dir: &Path, days: &Days, capture: Capture, baseline: Option<Baseline<'_>>, mode: Mode) {
    let day = capture.stamp.item.cycle_day;
    let Some(before) = day.checked_sub(1) else { return };
    let previous = days.lock().unwrap_or_else(PoisonError::into_inner).get(&before).cloned();
    let Some(snapshot) = capture.build(previous.as_deref().map(Snapshot::baseline).or(baseline)) else {
        tracing::warn!(day, "API mode: could not build the complete finalized TDH profile index");
        return;
    };
    if matches!(mode, Mode::Live) && archive::save(dir, &capture.stamp, &snapshot).is_none() {
        tracing::warn!(day, "API mode: could not persist the finalized TDH profile index");
    }
    install(days, snapshot);
}

fn install(days: &Days, snapshot: Snapshot) {
    let mut held = days.lock().unwrap_or_else(PoisonError::into_inner);
    let day = snapshot.source.day;
    let previous = held.entry(day).or_insert_with(|| Arc::new(snapshot)).clone();
    let newest = held.last_key_value().map_or(0, |(&k, _)| k);
    let current = held.split_off(&newest.saturating_sub((KEEP - 1) as u32));
    let retired = std::mem::replace(&mut *held, current);
    let next = day.checked_add(1).and_then(|d| held.get(&d)).filter(|s| s.previous.is_none()).cloned();
    drop(held);
    drop(retired);
    // Ordered finalization, but either day's lists can arrive first. The
    // single writer compares a new copy off lock. An earlier page keeps
    // its own Arc and the new comparison changes the pagination key.
    if let Some(next) = next {
        if let Some(complete) = (*next).clone().compare(Some(previous.baseline())) {
            days.lock().unwrap_or_else(PoisonError::into_inner).insert(next.source.day, Arc::new(complete));
        }
    }
}

/// Optional calculations can follow the lists. Upgrade a missing
/// explanation only once, on this same worker, leaving existing readers
/// and the immutable credit, source and previous-day values untouched.
fn enrich(dir: &Path, days: &Days, figures: &Mutex<super::details::Cache>) {
    let current = days.lock().unwrap_or_else(PoisonError::into_inner).clone();
    for (day, snapshot) in current {
        if snapshot.details.is_some() {
            continue;
        }
        let s = &snapshot.source;
        let matched =
            figures.lock().unwrap_or_else(PoisonError::into_inner).get(day, &s.roots.wallet_root, &s.token_root);
        if let Some(details) = matched {
            if details.save(dir, s).is_none() {
                tracing::warn!(day, "API mode: could not persist the optional TDH figures");
            }
            let updated = Snapshot { details: Some(details), ..(*snapshot).clone() };
            days.lock().unwrap_or_else(PoisonError::into_inner).insert(day, Arc::new(updated));
        }
    }
}
