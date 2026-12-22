//! R2's restart half (CHAIN-SPEC 2.7 and 8.8): a store that the release's
//! chain checkpoint can't start is set aside, and the chain is fetched again
//! from the checkpoint.
//!
//! At a restart, before the engine opens on its store, [`refetch_of`] reads
//! the store against the release's checkpoint:
//! - its finalized chain is off the release chain, has a gap, or the store
//!   judged the checkpoint's block invalid: fork choice's restart would
//!   refuse it (`OffRelease`) or, with finalized still the anchor, the
//!   node would stall. [`Refetch::Mismatch`]. A store behind the
//!   checkpoint, which doesn't hold its block, is read against the release
//!   chain it walked and kept for this restart (chain-node
//!   `driver::choice::stored_release`): its finalized block must be that
//!   chain's checkpoint at its epoch, as fork choice's restart checks;
//! - it was down for 2.7's bound or more (144 h at launch) on a finalized
//!   block that old, it doesn't hold the checkpoint's block, and the
//!   checkpoint itself is younger than the bound: fork choice's restart
//!   would refuse it too old, and a start from the checkpoint is allowed.
//!   [`Refetch::OffLong`]. With a checkpoint as old, no start is allowed
//!   and the node needs a newer release: nothing is set aside.
//!
//! The checkpoint's slot counts only when its line fits the chain's
//! schedule; a line that doesn't is judged by its block alone, and what the
//! store lacks is left to fork choice's restart.
//!
//! Then [`set_aside`] moves the chain store and its index, everything in
//! the chain's folder but this computer's own TDH days (`days/`, the daily
//! side's), its own transactions waiting to go out (`mempool/`) and sync's
//! kept stop, to `<folder>.old-<UTC time>`. The store's held fault bundles
//! (`evidence/holding.bin`) go with it: a fault held but not yet in a block
//! is dropped here, and the nodes that hold it offer it again. Keys, the
//! signer, the daily data and the address book live elsewhere and don't
//! move. At most one set-aside store is kept: the one before goes.
//!
//! The marker, `refetch.json`, is written first and says where the store
//! goes, so a crash at any step leaves the marker and one copy of the
//! store, and the next open finishes the move ([`finish_set_aside`]). It
//! tells status and the app why until the chain is followed again, and
//! while it stands nothing is set aside again under the same checkpoint.
//! Once the chain is followed the marker goes, and the log says where the
//! set-aside store is, for the holder to delete.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use chain_node::sm::forkchoice::SlotClock;
use chain_node::store::{BlockInfo, Known, Store};
use chain_tx::hash::B32;
pub use node_api::chain::Refetch;
use node_api::release::ChainCheckpoint;
use serde::{Deserialize, Serialize};

/// The folder's entries that stay: this computer's own TDH days (the
/// daily side's), its own transactions waiting to go out (`mempool/`), and
/// sync's kept stop, which is the network's word, not the store's.
const KEEP: [&str; 3] = ["days", "mempool", super::run::FOLLOW_STOP];
/// The marker the fetch leaves for status and the app.
pub const MARKER: &str = "refetch.json";

/// The marker's contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marker {
    pub why: Refetch,
    /// When the store was set aside, Unix ms.
    pub at_ms: u64,
    /// Where it goes: the folder beside the chain's.
    pub set_aside: String,
    /// The checkpoint line the chain is fetched again from.
    #[serde(default)]
    pub checkpoint: String,
    /// The set-aside store's size.
    #[serde(default)]
    pub bytes: u64,
    /// Whether the store is all in the set-aside folder: until then, the
    /// next open finishes the move.
    #[serde(default)]
    pub moved: bool,
}

impl Marker {
    /// Where the store goes: the marker's folder, beside `dir`, wherever
    /// the chain's folder is now.
    pub fn to(&self, dir: &Path) -> PathBuf {
        let name = Path::new(&self.set_aside).file_name().map(|n| n.to_owned()).unwrap_or_default();
        dir.with_file_name(name)
    }
}

/// Why a restart on `store` fetches the chain again from checkpoint `cp`,
/// or `None`. `anchor` is the genesis anchor's root; `fits` says the line
/// fits the chain's schedule: its slot counts only then. `now` gives a
/// trusted time, called only when the age decides, and `None` when the
/// clock isn't trusted (the age then decides nothing here, and fork
/// choice's restart refuses a too-old store as before).
pub fn refetch_of<S: Store + ?Sized, C: SlotClock + ?Sized>(
    store: &S,
    anchor: B32,
    cp: &ChainCheckpoint,
    fits: bool,
    clock: &C,
    now: &mut dyn FnMut() -> Option<u64>,
) -> Option<Refetch> {
    let saved = store.saved()?;
    let fin_root = if saved.finalized.root == [0; 32] { anchor } else { saved.finalized.root };
    // A missing finalized block is fork choice's own error, not this one.
    let fin = valid(store, &fin_root, anchor)?;
    match store.known(&cp.root) {
        Some(Known::Valid(top)) => {
            if fin.slot >= top.slot {
                // Finalized at or past the checkpoint: its chain passes
                // through the checkpoint's block.
                (walk(store, fin, top.slot, anchor) != Some(cp.root)).then_some(Refetch::Mismatch)
            } else {
                // Finalized below it: the checkpoint's chain reaches
                // finalized's block, with no gap, the anchor included.
                (walk(store, top, fin.slot, anchor) != Some(fin_root)).then_some(Refetch::Mismatch)
            }
            // The age then counts from the checkpoint's block, which a start
            // from the checkpoint would too: nothing to gain.
        }
        Some(Known::Invalid(_)) => Some(Refetch::Mismatch),
        // A store that doesn't hold the checkpoint's block, under a release
        // it keeps that stands (a walked chain still coming in): read as
        // fork choice's restore reads it, so a store the restore refuses
        // (`OffRelease`) is fetched again here, never left off. Else by
        // the line's slot.
        None => match standing_release(chain_node::driver::choice::stored_release(store), store, cp) {
            Some(r) => {
                if off_release(store, anchor, &r, fin, saved.finalized.epoch, clock) {
                    return Some(Refetch::Mismatch);
                }
                // The age as fork choice's restore reads it under that
                // release: from the later of finalized's block and the
                // release's.
                let now = now()?;
                let old = too_old(saved.time_ms, Some(fin.slot.max(r.slot)), now, clock);
                let fresh_ok = fits && !too_old(saved.time_ms, Some(cp.slot), now, clock);
                (old && fresh_ok).then_some(Refetch::OffLong)
            }
            None => behind(cp, fin, fits, saved.time_ms, clock, now),
        },
    }
}

/// [`refetch_of`] for a store that doesn't hold the checkpoint's block and
/// keeps no release that stands: the line's slot, which only a line that
/// fits says.
fn behind<C: SlotClock + ?Sized>(
    cp: &ChainCheckpoint,
    fin: BlockInfo,
    fits: bool,
    saved_ms: u64,
    clock: &C,
    now: &mut dyn FnMut() -> Option<u64>,
) -> Option<Refetch> {
    if !fits {
        return None;
    }
    if fin.slot >= cp.slot {
        return Some(Refetch::Mismatch);
    }
    let now = now()?;
    let old = too_old(saved_ms, Some(fin.slot), now, clock);
    let fresh_ok = !too_old(saved_ms, Some(cp.slot), now, clock);
    (old && fresh_ok).then_some(Refetch::OffLong)
}

/// The release this store keeps (`stored`, chain-node
/// `driver::choice::stored_release`) that stands for checkpoint `cp` at a
/// restart, for fork choice's restore and for [`refetch_of`] alike: `cp`'s
/// own (its walk ended, the store doesn't hold its block yet), or an
/// earlier release's while its own walked chain is still coming in (the
/// store doesn't hold its block either). One whose block the store holds
/// is done with: a store behind `cp` walks `cp`'s chain.
pub fn standing_release<S: Store + ?Sized>(
    stored: Option<chain_node::sm::forkchoice::Release>,
    store: &S,
    cp: &ChainCheckpoint,
) -> Option<chain_node::sm::forkchoice::Release> {
    stored.filter(|r| {
        (r.root == cp.root && r.epoch == cp.epoch)
            || (r.epoch < cp.epoch && !matches!(store.known(&r.root), Some(Known::Valid(_))))
    })
}

/// Whether fork choice's restore refuses this store under release `r`
/// (`OffRelease`, 8.8): finalized's block, `fin` at epoch `fin_epoch`,
/// below the release block's slot and not the release chain's checkpoint
/// at that epoch (`relCpAt`); or at or past that slot, with its ancestor
/// there, through the store's records, not the release block. The release
/// block itself lost passes, its child's parent naming it; a gap above
/// the slot doesn't.
fn off_release<S: Store + ?Sized, C: SlotClock + ?Sized>(
    store: &S,
    anchor: B32,
    r: &chain_node::sm::forkchoice::Release,
    fin: BlockInfo,
    fin_epoch: u64,
    clock: &C,
) -> bool {
    if fin.slot < r.slot {
        return fin.root != r.checkpoint_at(anchor, clock.first_slot(fin_epoch));
    }
    let mut at = fin;
    loop {
        if at.slot <= r.slot {
            return at.root != r.root;
        }
        if at.parent == r.root {
            return false;
        }
        match valid(store, &at.parent, anchor) {
            Some(p) => at = p,
            None => return true,
        }
    }
}

/// 2.7's age at a restart at `time_ms`, as fork choice's restore reads it
/// (`chain_node::sm::forkchoice::restart_too_old`).
fn too_old<C: SlotClock + ?Sized>(saved_ms: u64, start_slot: Option<u64>, time_ms: u64, clock: &C) -> bool {
    chain_node::sm::forkchoice::restart_too_old(saved_ms, start_slot, time_ms, clock).is_some()
}

/// The block `root` as the store holds it valid; the anchor as a block at
/// slot 0, which the store keeps apart.
fn valid<S: Store + ?Sized>(store: &S, root: &B32, anchor: B32) -> Option<BlockInfo> {
    match store.known(root) {
        Some(Known::Valid(b)) => Some(b),
        _ if *root == anchor => Some(BlockInfo { root: anchor, parent: [0; 32], slot: 0, height: 0, day: 0 }),
        _ => None,
    }
}

/// The block at or before `slot` on `from`'s chain, through the store's
/// records; `None` at a gap, a parent the store doesn't hold as valid.
fn walk<S: Store + ?Sized>(store: &S, from: BlockInfo, slot: u64, anchor: B32) -> Option<B32> {
    let mut at = from;
    while at.slot > slot {
        at = valid(store, &at.parent, anchor)?;
    }
    Some(at.root)
}

/// What [`set_aside`] did, for the log.
#[derive(Debug)]
pub struct SetAside {
    pub to: PathBuf,
    pub bytes: u64,
    /// The set-aside store before, removed, with its size.
    pub removed: Vec<(PathBuf, u64)>,
}

/// Moves the chain store in `dir` aside, all but what it keeps, to
/// `<dir>.old-<stamp>`, under the marker, then removes any older
/// `<dir>.old-*`. The store must be closed. `checkpoint` is the line the
/// chain is fetched again from.
pub fn set_aside(dir: &Path, why: Refetch, checkpoint: &str, now_ms: u64) -> io::Result<SetAside> {
    set_aside_cut(dir, why, checkpoint, now_ms, u8::MAX)
}

/// [`set_aside`]'s steps, the first `steps` of them: a test cuts it short
/// where a crash could.
fn set_aside_cut(dir: &Path, why: Refetch, checkpoint: &str, now_ms: u64, steps: u8) -> io::Result<SetAside> {
    let mut to = sibling(dir, &format!(".old-{}", stamp(now_ms)));
    let mut n = 1;
    while to.exists() || part_of(&to).exists() {
        n += 1;
        to = sibling(dir, &format!(".old-{}-{n}", stamp(now_ms)));
    }
    let bytes = store_size(dir);
    let mut m = Marker {
        why,
        at_ms: now_ms,
        set_aside: to.display().to_string(),
        checkpoint: checkpoint.to_string(),
        bytes,
        moved: false,
    };
    let cut = |removed| Ok(SetAside { to: to.clone(), bytes, removed });
    // 1: the marker, first, says where the store goes.
    write_marker(dir, &m)?;
    if steps <= 1 {
        return cut(Vec::new());
    }
    // 2 to 4: the `.part` folder made, the store moved into it, and the
    // folder named.
    move_to(dir, &to, steps - 1)?;
    if steps <= 4 {
        return cut(Vec::new());
    }
    // 5: the marker says it moved.
    m.moved = true;
    write_marker(dir, &m)?;
    if steps <= 5 {
        return cut(Vec::new());
    }
    // 6: the set-aside store before goes.
    cut(remove_olds(dir, &to)?)
}

/// The store from `dir` into `to`'s `.part` folder, which is then named
/// `to`: the first `steps` of the three (the folder made, the store moved,
/// the folder named).
fn move_to(dir: &Path, to: &Path, steps: u8) -> io::Result<()> {
    let part = part_of(to);
    fs::create_dir_all(&part)?;
    if steps <= 1 {
        return Ok(());
    }
    move_store(dir, &part)?;
    if steps <= 2 {
        return Ok(());
    }
    fs::rename(&part, to)
}

/// What [`finish_set_aside`] did, for the log.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Finished {
    /// Where it moved the store, when a crash had cut the move short.
    pub moved: Option<PathBuf>,
    /// The set-aside store before, removed, with its size.
    pub removed: Vec<(PathBuf, u64)>,
}

/// A set-aside a crash cut short, finished from its marker: the store
/// moved into the marker's folder, and the set-aside store before removed.
/// Call before the store opens.
pub fn finish_set_aside(dir: &Path) -> io::Result<Finished> {
    let Some(mut m) = marker(dir) else { return Ok(Finished::default()) };
    let to = m.to(dir);
    let mut done = Finished::default();
    if !m.moved {
        // A named folder means the move ended before the crash: nothing
        // opens the store while the marker says it is moving.
        if !to.exists() {
            move_to(dir, &to, u8::MAX)?;
        }
        m.moved = true;
        write_marker(dir, &m)?;
        done.moved = Some(to.clone());
    }
    done.removed = remove_olds(dir, &to)?;
    Ok(done)
}

/// The marker in `dir`, when a fetch left one.
pub fn marker(dir: &Path) -> Option<Marker> {
    serde_json::from_slice(&fs::read(dir.join(MARKER)).ok()?).ok()
}

/// The marker in `dir` gone, once the chain is followed again.
pub fn clear_marker(dir: &Path) -> io::Result<()> {
    match fs::remove_file(dir.join(MARKER)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The marker written whole: through a temporary file, renamed over.
fn write_marker(dir: &Path, m: &Marker) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{MARKER}.tmp"));
    fs::write(&tmp, serde_json::to_vec_pretty(m).map_err(io::Error::other)?)?;
    fs::rename(&tmp, dir.join(MARKER))
}

/// Whether `dir`'s entry `name` stays when the store goes aside: what it
/// keeps ([`KEEP`]) and the marker.
fn stays(name: &std::ffi::OsStr) -> bool {
    name.to_string_lossy().starts_with(MARKER) || KEEP.iter().any(|k| name == *k)
}

/// Every entry of `dir` but those that stay, into `to`.
fn move_store(dir: &Path, to: &Path) -> io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for e in fs::read_dir(dir)? {
        let e = e?;
        let n = e.file_name();
        if !stays(&n) {
            fs::rename(e.path(), to.join(&n))?;
        }
    }
    Ok(())
}

/// The bytes of every entry of `dir` that goes aside.
fn store_size(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else { return 0 };
    rd.filter_map(Result::ok).filter(|e| !stays(&e.file_name())).map(|e| size(&e.path())).sum()
}

/// Every finished `<dir>.old-*` but `keep`, removed.
fn remove_olds(dir: &Path, keep: &Path) -> io::Result<Vec<(PathBuf, u64)>> {
    let mut removed = Vec::new();
    for old in olds(dir)? {
        if old != keep {
            let b = size(&old);
            fs::remove_dir_all(&old)?;
            removed.push((old, b));
        }
    }
    Ok(removed)
}

/// Every finished `<dir>.old-*` beside `dir`.
fn olds(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let (Some(parent), name) = (dir.parent(), file_name(dir)) else { return Ok(Vec::new()) };
    let mut out = Vec::new();
    for e in fs::read_dir(parent)? {
        let p = e?.path();
        let n = file_name(&p);
        if n.starts_with(&format!("{name}.old-")) && !n.ends_with(".part") && p.is_dir() {
            out.push(p);
        }
    }
    Ok(out)
}

fn part_of(to: &Path) -> PathBuf {
    sibling(to, ".part")
}

fn sibling(dir: &Path, suffix: &str) -> PathBuf {
    dir.with_file_name(format!("{}{suffix}", file_name(dir)))
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// `20261115T143005Z`, UTC, from Unix ms.
fn stamp(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (y, m, d) = civil(days as i64);
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// The proleptic Gregorian date of a day count from 1970-01-01.
fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// The bytes under `p`, files only.
fn size(p: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(p) else { return 0 };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    fs::read_dir(p).map(|rd| rd.filter_map(Result::ok).map(|e| size(&e.path())).sum()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_node::driver::clock::ScheduleClock;
    use chain_node::sm::forkchoice::{ChainCheckpoint as FcCheckpoint, Saved};
    use chain_node::store::mem::MemStore;
    use chain_node::store::{AnchorRecord, BlockRecord, InvalidRecord};
    use std::sync::Arc;

    const HOUR: u64 = 3_600_000;

    struct World {
        store: MemStore,
        anchor: B32,
        clock: ScheduleClock,
        net: B32,
    }

    fn r(n: u8) -> B32 {
        [n; 32]
    }

    /// A store on the test genesis's anchor holding blocks 1 to 6, block
    /// `n` at slot `10 n` on `n - 1`, finalized at block `fin` (0: the
    /// anchor), last written at block `fin`'s slot time.
    fn world(fin: u8) -> World {
        let g = super::super::start::tests::genesis();
        let anchor = g.anchor.root;
        let clock = ScheduleClock::new(Arc::new(g.schedule.clone())).unwrap();
        let mut store = MemStore::new();
        store
            .put_anchor(AnchorRecord { chain_activation_id: [1; 32], root: anchor, genesis_files_root: [2; 32] })
            .unwrap();
        let mut parent = anchor;
        for n in 1..=6u8 {
            let rec = BlockRecord {
                root: r(n),
                parent,
                slot: 10 * u64::from(n),
                height: u64::from(n),
                day: 0,
                beside: Default::default(),
            };
            store.put_block(&rec, &[n]).unwrap();
            parent = r(n);
        }
        let root = if fin == 0 { [0; 32] } else { r(fin) };
        let cp = FcCheckpoint { epoch: 0, root };
        let time_ms = clock.slot_start(10 * u64::from(fin));
        store
            .put_saved(&Saved {
                justified: cp,
                finalized: cp,
                unrealized_justified: cp,
                unrealized_finalized: cp,
                time_ms,
                marks: None,
            })
            .unwrap();
        World { store, anchor, clock, net: *g.network_id() }
    }

    impl World {
        fn cp(&self, root: B32, slot: u64) -> ChainCheckpoint {
            ChainCheckpoint {
                network_id: self.net,
                epoch: 0,
                slot,
                root,
                tdh_day: 0,
                time_ms: self.clock.slot_start(slot),
            }
        }

        fn at(&self, slot: u64) -> u64 {
            self.clock.slot_start(slot)
        }

        fn check(&self, cp: &ChainCheckpoint, now: Option<u64>) -> Option<Refetch> {
            refetch_of(&self.store, self.anchor, cp, true, &self.clock, &mut || now)
        }

        /// A line that doesn't fit the chain's schedule.
        fn check_unfit(&self, cp: &ChainCheckpoint, now: Option<u64>) -> Option<Refetch> {
            refetch_of(&self.store, self.anchor, cp, false, &self.clock, &mut || now)
        }
    }

    /// A store whose finalized chain passes through the checkpoint's block,
    /// at or below finalized, starts; one where finalized is below the
    /// checkpoint on its chain starts too.
    #[test]
    fn a_store_on_the_release_chain_starts() {
        let w = world(4);
        assert_eq!(w.check(&w.cp(r(2), 20), Some(w.at(41))), None, "the checkpoint below finalized");
        assert_eq!(w.check(&w.cp(r(4), 40), Some(w.at(41))), None, "finalized is the checkpoint");
        assert_eq!(w.check(&w.cp(r(6), 60), Some(w.at(61))), None, "the checkpoint above finalized");
        let w = world(0);
        assert_eq!(w.check(&w.cp(r(3), 30), Some(w.at(31))), None, "finalized at the anchor");
    }

    /// A store whose chain doesn't match the release's is set aside:
    /// finalized past the checkpoint's slot on another block, the
    /// checkpoint's block judged invalid, a checkpoint the store lacks
    /// below finalized's slot, or finalized off the checkpoint's chain.
    #[test]
    fn a_store_off_the_release_chain_is_fetched_again() {
        let mut w = world(4);
        let other = BlockRecord { root: r(9), parent: r(1), slot: 20, height: 2, day: 0, beside: Default::default() };
        w.store.put_block(&other, &[9]).unwrap();
        assert_eq!(w.check(&w.cp(r(9), 20), Some(w.at(41))), Some(Refetch::Mismatch), "another block at its slot");
        w.store.put_invalid(&InvalidRecord { root: r(8), parent: r(5), slot: 55, day: 0, reject: None }).unwrap();
        assert_eq!(w.check(&w.cp(r(8), 55), None), Some(Refetch::Mismatch), "judged invalid");
        assert_eq!(w.check(&w.cp(r(7), 30), None), Some(Refetch::Mismatch), "not held, below finalized");
        let mut w = world(0);
        w.store.put_block(&other, &[9]).unwrap();
        let mut saved = w.store.saved().unwrap();
        saved.finalized = FcCheckpoint { epoch: 0, root: r(9) };
        w.store.put_saved(&saved).unwrap();
        assert_eq!(w.check(&w.cp(r(5), 50), Some(w.at(51))), Some(Refetch::Mismatch), "finalized off its chain");
    }

    /// A store behind the checkpoint, which walked the release chain and
    /// kept it for this restart: its finalized block must be that chain's
    /// checkpoint at its epoch, as fork choice's restart checks (8.8). On
    /// it, the store starts; off it, it is fetched again, never refused at
    /// the restart. A chain kept for another checkpoint isn't read.
    #[test]
    fn a_store_behind_the_checkpoint_is_read_against_the_chain_it_walked() {
        use chain_node::driver::choice::release_bytes;
        use chain_node::sm::forkchoice::Release;
        use chain_node::store::Blob;
        let mut w = world(4);
        // Finalized at block 4, slot 40, at the first epoch whose first
        // slot is at or past it.
        let epoch = (0..).find(|e| w.clock.first_slot(*e) >= 40).unwrap();
        assert!(w.clock.first_slot(epoch) < 50, "block 4 is the checkpoint at that epoch");
        let mut saved = w.store.saved().unwrap();
        saved.finalized = FcCheckpoint { epoch, root: r(4) };
        w.store.put_saved(&saved).unwrap();
        let cp = ChainCheckpoint { epoch: 9, ..w.cp(r(9), 90) };
        let kept = |chain: &[(u8, u64)]| Release {
            epoch: 9,
            root: r(9),
            slot: 90,
            chain: chain.iter().map(|(n, slot)| (r(*n), *slot)).chain([(r(9), 90)]).collect(),
        };
        assert_eq!(w.check(&cp, Some(w.at(41))), None, "behind, nothing walked yet");
        let on = kept(&[(1, 10), (2, 20), (3, 30), (4, 40), (5, 50), (6, 60)]);
        w.store.put_blob(Blob::Release, &release_bytes(&on)).unwrap();
        assert_eq!(w.check(&cp, Some(w.at(41))), None, "finalized on the walked chain");
        let off = kept(&[(1, 10), (2, 20), (13, 35), (14, 70)]);
        w.store.put_blob(Blob::Release, &release_bytes(&off)).unwrap();
        assert_eq!(w.check(&cp, Some(w.at(41))), Some(Refetch::Mismatch), "finalized off the walked chain");
        let other = ChainCheckpoint { epoch: 9, ..w.cp(r(15), 90) };
        assert_eq!(w.check(&other, Some(w.at(41))), None, "another checkpoint's chain isn't read");
        // An earlier release's chain still coming in stands for a later
        // checkpoint, as fork choice's restore takes it: read the same.
        let later = ChainCheckpoint { epoch: 12, ..w.cp(r(16), 120) };
        assert_eq!(w.check(&later, Some(w.at(41))), Some(Refetch::Mismatch), "the earlier one, finalized off it");
        w.store.put_blob(Blob::Release, &release_bytes(&on)).unwrap();
        assert_eq!(w.check(&later, Some(w.at(41))), None, "the earlier one, finalized on it");
        // Finalized past the release block's slot: its ancestor there must
        // be the release block.
        let at35 = Release { epoch: 9, root: r(13), slot: 35, chain: [(r(13), 35)].into_iter().collect() };
        w.store.put_blob(Blob::Release, &release_bytes(&at35)).unwrap();
        let cp35 = ChainCheckpoint { epoch: 9, ..w.cp(r(13), 35) };
        assert_eq!(w.check(&cp35, Some(w.at(41))), Some(Refetch::Mismatch), "block 3 at slot 30, not the release's");
    }

    /// A gap in the store's chain below the checkpoint's block is damage,
    /// whatever finalized is: the anchor too, where fork choice's restart
    /// check would let it through and the node would stall (the rc.20
    /// gate's test).
    #[test]
    fn finalized_at_the_anchor_and_a_gap_below_the_checkpoints_block_is_fetched_again() {
        let mut w = world(0);
        let top = BlockRecord { root: r(20), parent: r(19), slot: 90, height: 9, day: 0, beside: Default::default() };
        w.store.put_block(&top, &[20]).unwrap();
        assert_eq!(w.check(&w.cp(r(20), 90), Some(w.at(91))), Some(Refetch::Mismatch));
        let mut w = world(2);
        w.store.put_block(&top, &[20]).unwrap();
        assert_eq!(w.check(&w.cp(r(20), 90), Some(w.at(91))), Some(Refetch::Mismatch), "and above finalized");
    }

    /// Off longer than the bound on a store older than the checkpoint, the
    /// checkpoint young: fetched again. Under the bound, with a checkpoint
    /// as old, or with no trusted time: not.
    #[test]
    fn a_long_off_store_older_than_a_young_checkpoint_is_fetched_again() {
        let w = world(2);
        let bound = w.clock.values(w.clock.slot_at(w.at(20))).restart_age_bound_ms.unwrap();
        assert_eq!(bound, 144 * HOUR, "2.7's bound at launch");
        // A checkpoint a slot after the store's finalized block.
        let cp = w.cp(r(7), 21);
        let saved = w.at(20);
        assert_eq!(w.check(&cp, Some(saved + 24 * HOUR)), None, "under the bound");
        // Down past the bound by two of the test schedule's six-hour slots.
        let now = saved + bound + 12 * HOUR;
        let young = ChainCheckpoint { slot: w.clock.slot_at(now - HOUR), time_ms: now - HOUR, ..cp };
        assert_eq!(w.check(&young, Some(now)), Some(Refetch::OffLong));
        assert_eq!(w.check(&cp, Some(now)), None, "an old checkpoint: a newer release");
        assert_eq!(w.check(&young, None), None, "no trusted time");
    }

    /// A line off the chain's schedule says nothing by its slot: a healthy
    /// store behind it, or one long off, is left to fork choice's restart.
    /// Its block, when the store holds it, is judged as any line's.
    #[test]
    fn a_line_off_the_schedule_is_judged_by_its_block_alone() {
        let mut w = world(2);
        let bound = w.clock.values(w.clock.slot_at(w.at(20))).restart_age_bound_ms.unwrap();
        let now = w.at(20) + bound + 12 * HOUR;
        // A slot it doesn't hold, below finalized's and past it, its time
        // not its slot's start.
        let below = ChainCheckpoint { time_ms: w.at(10) + 1, ..w.cp(r(7), 10) };
        let above = ChainCheckpoint { slot: w.clock.slot_at(now - HOUR), time_ms: now - HOUR + 1, ..w.cp(r(7), 0) };
        assert_eq!(w.check(&below, Some(w.at(21))), Some(Refetch::Mismatch), "a line that fits");
        assert_eq!(w.check_unfit(&below, Some(w.at(21))), None, "the slot below finalized");
        assert_eq!(w.check(&above, Some(now)), Some(Refetch::OffLong), "a line that fits");
        assert_eq!(w.check_unfit(&above, Some(now)), None, "long off");
        // A block it holds, on the chain or off it.
        assert_eq!(w.check_unfit(&w.cp(r(4), 40), Some(w.at(41))), None, "on the chain");
        let other = BlockRecord { root: r(9), parent: r(1), slot: 20, height: 2, day: 0, beside: Default::default() };
        w.store.put_block(&other, &[9]).unwrap();
        assert_eq!(w.check_unfit(&w.cp(r(9), 20), Some(w.at(41))), Some(Refetch::Mismatch), "off it");
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("refetch-{name}-{}", std::process::id()));
        for e in fs::read_dir(std::env::temp_dir()).unwrap().flatten() {
            if file_name(&e.path()).starts_with(&format!("{}.old-", file_name(&d))) {
                let _ = fs::remove_dir_all(e.path());
            }
        }
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("days")).unwrap();
        fs::create_dir_all(d.join("blocks")).unwrap();
        fs::write(d.join("blocks").join("1.seg"), [7u8; 1000]).unwrap();
        fs::write(d.join("days").join("20770.bin"), [1u8; 10]).unwrap();
        fs::create_dir_all(d.join("mempool")).unwrap();
        fs::write(d.join("mempool").join("own.log"), [2u8; 10]).unwrap();
        fs::write(d.join("node.lock"), b"").unwrap();
        d
    }

    /// 2026-11-15T12:00:00Z.
    const T: u64 = 1_794_744_000_000;

    const LINE: &str = "the checkpoint line";

    /// Whether the store is in `to` alone, and what stays in `d`.
    fn aside_once(d: &Path, to: &Path) -> bool {
        to.join("blocks").join("1.seg").exists()
            && to.join("node.lock").exists()
            && !d.join("blocks").exists()
            && !d.join("node.lock").exists()
            && d.join("days").join("20770.bin").exists()
            && d.join("mempool").join("own.log").exists()
            && !to.join("days").exists()
            && !to.join(MARKER).exists()
    }

    /// The store goes aside, all but `days/` and `mempool/`; the marker
    /// says why, from what, where and how much; one set-aside store is
    /// kept, the one before removed.
    #[test]
    fn set_aside_moves_the_store_but_the_days_and_keeps_one() {
        let d = scratch("aside");
        let s = set_aside(&d, Refetch::OffLong, LINE, T).unwrap();
        assert_eq!(s.to, d.with_file_name(format!("{}.old-20261115T120000Z", file_name(&d))));
        assert!(aside_once(&d, &s.to));
        assert_eq!(s.bytes, 1000);
        assert!(s.removed.is_empty());
        let m = marker(&d).unwrap();
        assert_eq!((m.why, m.at_ms, m.bytes, m.moved), (Refetch::OffLong, T, 1000, true));
        assert_eq!((m.checkpoint.as_str(), m.to(&d)), (LINE, s.to.clone()));
        assert!(!d.join(format!("{MARKER}.tmp")).exists());
        fs::create_dir_all(d.join("state")).unwrap();
        fs::write(d.join("state").join("f"), [0u8; 5]).unwrap();
        let s2 = set_aside(&d, Refetch::Mismatch, LINE, T + HOUR).unwrap();
        assert_eq!(s2.removed, vec![(s.to.clone(), 1000)]);
        assert!(!s.to.exists() && s2.to.join("state").join("f").exists());
        assert_eq!(olds(&d).unwrap(), vec![s2.to.clone()]);
        assert_eq!(marker(&d).unwrap().why, Refetch::Mismatch);
        // The same second again: another name, not the folder there.
        fs::create_dir_all(d.join("state")).unwrap();
        let s3 = set_aside(&d, Refetch::Mismatch, LINE, T + HOUR).unwrap();
        assert_eq!(file_name(&s3.to), format!("{}-2", file_name(&s2.to)));
        assert_eq!(s3.removed.len(), 1);
        clear_marker(&d).unwrap();
        assert_eq!(marker(&d), None);
        clear_marker(&d).unwrap();
        let _ = fs::remove_dir_all(&s3.to);
        let _ = fs::remove_dir_all(&d);
    }

    /// A crash at any step of the set-aside leaves the marker and one copy
    /// of the store, and the next open finishes it: the store in the
    /// marker's folder alone, the marker saying it moved, and the set-aside
    /// store before removed. Before the first step, nothing has moved.
    #[test]
    fn a_set_aside_cut_short_at_any_step_is_finished() {
        for steps in 0..=6u8 {
            let d = scratch(&format!("cut{steps}"));
            let before = d.with_file_name(format!("{}.old-20261101T000000Z", file_name(&d)));
            fs::create_dir_all(before.join("blocks")).unwrap();
            fs::write(before.join("blocks").join("0.seg"), [3u8; 50]).unwrap();
            if steps > 0 {
                set_aside_cut(&d, Refetch::OffLong, LINE, T, steps).unwrap();
            }
            let done = finish_set_aside(&d).unwrap();
            let to = d.with_file_name(format!("{}.old-20261115T120000Z", file_name(&d)));
            if steps == 0 {
                assert_eq!(done, Finished::default());
                assert!(marker(&d).is_none() && d.join("blocks").join("1.seg").exists() && before.exists());
                let _ = fs::remove_dir_all(&before);
                let _ = fs::remove_dir_all(&d);
                continue;
            }
            assert!(aside_once(&d, &to), "cut after step {steps}");
            assert!(!part_of(&to).exists(), "cut after step {steps}");
            let m = marker(&d).unwrap();
            assert_eq!(
                (m.why, m.moved, m.checkpoint.as_str()),
                (Refetch::OffLong, true, LINE),
                "cut after step {steps}"
            );
            assert_eq!(done.moved.is_some(), steps <= 4, "cut after step {steps}");
            assert_eq!(done.removed, if steps <= 5 { vec![(before.clone(), 50)] } else { Vec::new() });
            assert_eq!(olds(&d).unwrap(), vec![to.clone()], "cut after step {steps}");
            assert_eq!(finish_set_aside(&d).unwrap(), Finished::default(), "nothing left to finish");
            let _ = fs::remove_dir_all(&to);
            let _ = fs::remove_dir_all(&d);
        }
    }

    /// A crash partway through the move, the `.part` folder holding part
    /// of the store: the next open moves the rest.
    #[test]
    fn a_move_cut_short_partway_is_finished() {
        let d = scratch("part");
        set_aside_cut(&d, Refetch::Mismatch, LINE, T, 2).unwrap();
        let to = d.with_file_name(format!("{}.old-20261115T120000Z", file_name(&d)));
        fs::rename(d.join("node.lock"), part_of(&to).join("node.lock")).unwrap();
        assert_eq!(finish_set_aside(&d).unwrap().moved, Some(to.clone()));
        assert!(aside_once(&d, &to) && !part_of(&to).exists());
        let _ = fs::remove_dir_all(&to);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_stamp_is_utc() {
        assert_eq!(stamp(T), "20261115T120000Z");
        assert_eq!(stamp(0), "19700101T000000Z");
        assert_eq!(stamp(951_782_400_000), "20000229T000000Z");
    }
}
