//! The API's private, replaceable index, never an execution input. Keep a
//! third compact day on disk for the older visible day's delta. Files are
//! checked, atomically replaced and bounded by fixed ring positions.

use super::*;
use crate::engine::daily::applied_item;
use crate::engine::history::profiles::Path as FinalizedPath;
use crate::store::file;
use chain_tx::schema::Reader;

const MAGIC: &[u8; 8] = b"6529TDHP";
const VERSION: u16 = 1;
const MAX_BYTES: usize = 64 << 20;

fn path(dir: &Path, day: u32) -> PathBuf {
    dir.join(format!("profiles-{}.bin", day as usize % (KEEP + 1)))
}

pub(super) fn save(dir: &Path, stamp: &Stamp, snapshot: &Snapshot) -> Option<()> {
    let mut raw = stamp.fields.encode();
    raw.extend(stamp.slot.to_be_bytes());
    raw.extend(stamp.root);
    raw.extend(stamp.item.system_item());
    raw.extend(u32::try_from(snapshot.rows.len()).ok()?.to_be_bytes());
    for r in &snapshot.rows {
        raw.extend(r.id);
        raw.extend([r.kind, r.status, u8::try_from(r.handle.len()).ok()?]);
        raw.extend(r.handle.as_bytes());
        raw.push(u8::try_from(r.wallets.len()).ok()?);
        for w in &r.wallets {
            raw.extend(w);
        }
        raw.extend(r.tdh.to_be_bytes());
        if raw.len() > MAX_BYTES {
            return None;
        }
    }
    file::make_dir(dir).ok()?;
    file::write_checked(&path(dir, stamp.item.cycle_day), MAGIC, VERSION, &raw).ok()?;
    if let Some(d) = snapshot.checked_details() {
        if d.save(dir, &snapshot.source).is_none() {
            tracing::warn!(day = snapshot.source.day, "API mode: could not persist the optional TDH figures");
        }
    }
    Some(())
}

struct Saved {
    stamp: Stamp,
    rows: Vec<Profile>,
}

impl Saved {
    fn read(dir: &Path, day: u32, path_to_tip: &FinalizedPath) -> Option<Self> {
        let (VERSION, bytes) = file::read_bounded(&path(dir, day), MAGIC, MAX_BYTES).ok()?? else { return None };
        let mut reader = Reader::new(&bytes);
        let stamp = Stamp {
            fields: StateCommitment::read(&mut reader)?,
            slot: reader.u64().ok()?,
            root: reader.b32().ok()?,
            item: TdhDailyApply::decode_item(reader.take(2 + TdhDailyApply::BODY_LEN).ok()?).ok()?,
        };
        if stamp.item.cycle_day != day || !path_to_tip.accepts(&stamp.root, stamp.slot, &stamp.fields, &stamp.item) {
            return None;
        }
        let n = reader.len_prefix(MAX_PROFILES as u32).ok()?;
        let mut rows: Vec<Profile> = Vec::new();
        let mut left = MAX_BINDINGS;
        for _ in 0..n {
            let id = reader.b32().ok()?;
            if rows.last().is_some_and(|r| id <= r.id) {
                return None;
            }
            let kind = reader.u8().ok()?;
            let status = reader.u8().ok()?;
            let len = usize::from(reader.u8().ok()?);
            let handle = std::str::from_utf8(reader.take(len).ok()?).ok()?.to_owned();
            let count = usize::from(reader.u8().ok()?);
            left = left.checked_sub(count)?;
            let mut wallets = Vec::with_capacity(count);
            for _ in 0..count {
                wallets.push(reader.take(20).ok()?.try_into().ok()?);
            }
            let tdh = reader.u128().ok()?;
            if tdh > count as u128 * u128::from(u64::MAX) {
                return None;
            }
            rows.push(Profile { id, kind, status, handle, wallets, tdh, previous_tdh: None, change: None });
        }
        reader.finish().ok()?;
        Some(Self { stamp, rows })
    }

    fn checked(self, lists: &HeldLists, item: &TdhDailyApply) -> Option<Self> {
        let src = self.stamp.source();
        if self.stamp.item != *item || lists.roots(src.day)? != src.roots {
            return None;
        }
        for r in &self.rows {
            if cap_wallets_on(lists, &src.roots, &r.wallets).ok()? != r.tdh {
                return None;
            }
        }
        Some(self)
    }
}

pub(super) struct Recovery {
    // Shared only with the worker's retries for missing startup lists.
    // A peer arrival must never start a fresh ancestry walk on the driver.
    chain: Arc<Mutex<FinalizedPath>>,
    recent: Vec<(TdhDailyApply, Arc<HeldLists>)>,
    pub(super) missing: Vec<TdhDailyApply>,
}

impl Recovery {
    pub(super) fn capture(store: &impl Store, schedule: &Schedule, lists: &HeldLists) -> Option<Self> {
        let state = store.finalized_state();
        let current = tdh::current_day(state).ok()??.day;
        let chain = FinalizedPath::capture(store, schedule, current)?;
        let mut recent = Vec::new();
        let mut missing = Vec::new();
        for day in (1..=current).rev().take(KEEP) {
            let Some(item) = applied_item(state, day).ok()? else { continue };
            if let Some(held) = matching(lists, &item) {
                recent.push((item, held));
            } else {
                missing.push(item);
            }
        }
        Some(Self { chain: Arc::new(Mutex::new(chain)), recent, missing })
    }

    pub(super) fn deferred(&self) -> Self {
        Self { chain: self.chain.clone(), recent: Vec::new(), missing: Vec::new() }
    }

    pub(super) fn retry(mut self, item: TdhDailyApply, lists: Arc<HeldLists>) -> Self {
        self.recent.push((item, lists));
        self
    }

    pub(super) fn restore(self, dir: &Path, days: &Days, mode: Mode) {
        let Self { chain, recent, .. } = self;
        let chain = chain.lock().unwrap_or_else(PoisonError::into_inner);
        let mut saved = BTreeMap::new();
        let mut missing = Vec::new();
        for (item, lists) in &recent {
            let day = item.cycle_day;
            if let Some(hit) = Saved::read(dir, day, &chain).and_then(|s| s.checked(lists, item)) {
                saved.insert(day, hit);
            } else {
                missing.push(*item);
            }
        }
        // The third file is only a historical baseline. Do not publish
        // it as a readable snapshot without its canonical lists.
        let older = recent.last().and_then(|(item, _)| item.cycle_day.checked_sub(1));
        let baseline = older.and_then(|d| Saved::read(dir, d, &chain));
        let baseline = baseline.as_ref().map(|old| (old.stamp.source(), old.rows.as_slice()));
        let mut rebuilt = BTreeMap::new();
        if !missing.is_empty() {
            let complete = chain.recover(&missing, |&item, state, block, fields| {
                let stamp = Stamp { item, fields, slot: block.slot, root: block.root };
                rebuilt.insert(item.cycle_day, (stamp, state));
            });
            if complete.is_none() {
                tracing::warn!("API mode: the retained history cannot reconstruct every recent TDH profile day");
            }
        }
        for (item, lists) in recent.into_iter().rev() {
            let day = item.cycle_day;
            if let Some(s) = saved.remove(&day) {
                let source = s.stamp.source();
                let prior = days.lock().unwrap_or_else(PoisonError::into_inner).get(&(day - 1)).cloned();
                let previous = prior.as_deref().map(Snapshot::baseline).or(baseline);
                let details = Details::load(dir, &source, &lists);
                let snapshot = Snapshot { source, previous: None, lists, details, rows: s.rows };
                if let Some(snapshot) = snapshot.compare(previous) {
                    install(days, snapshot);
                }
            } else if let Some((stamp, state)) = rebuilt.remove(&day) {
                let details = Details::load(dir, &stamp.source(), &lists);
                publish(dir, days, Capture { stamp, state, lists, details }, baseline, mode);
            }
        }
    }
}
