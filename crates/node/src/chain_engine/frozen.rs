//! A frozen snapshot, for recordings: `validator run --api-frozen-snapshot`
//! serves API mode over a stopped node's data dir, as it stands, and never
//! starts the node.
//!
//! - **Never the node.** No network (no peers, no Tor, no Ethereum, no
//!   release check), no driver, no daily computation, no page: the chain's
//!   store opens with its engine once, API mode's views are published once
//!   (`taps::publish_once`), and the engine is dropped. So the snapshot
//!   holds the copy's finalized block, its head pinned to it
//!   (`Hub::freeze`), and can't move. API mode's own files (the feed, the
//!   day memberships) and the token rows open from the copy, so the routes
//!   a gateway client records answer as the stopped node's would.
//! - **Never a write to the data dir.** The chain's genesis, its store and
//!   API mode's files are copied first to a private folder,
//!   `<temp>/6529-frozen-<pid>`, made by this process alone (mode 0700 on
//!   Unix, refused if it exists), and everything opens there; the copy goes
//!   when the server stops, or when its start fails or is stopped. A start
//!   removes the copies of processes no longer running. A running node on
//!   the data dir (its store's lock held), too little room, or a temporary
//!   folder inside the data dir refuses the start, in one line.
//! - **Never a live node's answer.** `/v1/status` is 200 with `frozen`
//!   and the snapshot's block; every answer carries `X-6529-Frozen:
//!   <height>` and `Cache-Control: no-store`; a submit is refused
//!   (`api_mode::routes`).
//! - **Only on purpose.** A command-line option, never a key of the file,
//!   the app's settings or the page. A validator key in the data dir, or a
//!   file that names a peer (`Config::frozen_snapshot_refusals`), refuses
//!   it: one line for each.
//!
//! A proof's `stateProof` is null here: the store keeps the finalized
//! block's root and state, not the StateCommitment fields a StateProof
//! binds; its TreeProof still verifies against `treeRoot`, the snapshot's
//! `appStateRoot`.

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chain_api::api_mode::{self, Hub, Server};
use chain_node::bls::KeysBls;
use chain_node::driver::Peer;
use chain_node::engine::daily::days::OwnDays;
use chain_node::engine::{Engine, NodeBls};
use chain_node::store::disk::DiskStore;
use chain_node::store::Store;
use node_api::{Config, DataDir, NetworkParams};

use super::run::{chain_dir, devnet_genesis_dir, genesis_of};

/// The start of each copy's folder name under the temporary folder.
pub const COPY_PREFIX: &str = "6529-frozen-";

/// Room kept free beside the copy on the temporary folder's volume.
pub const SPARE_BYTES: u64 = 256 << 20;

/// What a frozen start reads besides the data dir: the temporary folder,
/// the address, the free bytes of a folder's volume (the system's, at the
/// caller), the stop flag a copy checks, and where its lines go.
pub struct Setup<'a> {
    pub network: &'a NetworkParams,
    pub data: &'a DataDir,
    /// Where the copy is made: the system's temporary folder.
    pub parent: &'a Path,
    pub listen: SocketAddr,
    /// The bytes free on the volume holding a folder, when the system says.
    pub free_bytes: &'a dyn Fn(&Path) -> Option<u64>,
    /// Set by Ctrl-C: a copy under way stops, and its folder goes.
    pub stop: &'a AtomicBool,
    /// Each step's line for the holder: a stale copy removed, the copy.
    pub say: &'a dyn Fn(&str),
    /// Checks the genesis and the replay; `None`, the node's (`KeysBls`).
    pub bls: Option<Arc<dyn NodeBls + Send + Sync>>,
}

/// A frozen snapshot's server: its hub, its listener and its copy, removed
/// when it drops.
pub struct Frozen {
    pub hub: Arc<Hub>,
    pub server: Server,
    /// The snapshot's height: its copy's finalized block.
    pub height: u64,
    copy: CopyDir,
}

impl Frozen {
    /// The private copy it serves.
    pub fn copy(&self) -> &Path {
        &self.copy.0
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        self.server.stop();
    }
}

/// The copy's folder, removed when dropped: from the moment it is made, so
/// a failed or stopped start leaves none.
struct CopyDir(PathBuf);

impl Drop for CopyDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether `data` holds a validator key: a keystore or a plaintext key in
/// its keys folder, read without opening either.
pub fn holds_keys(data: &DataDir) -> bool {
    std::fs::read_dir(data.keys()).is_ok_and(|rd| {
        rd.flatten().any(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.ends_with(".keystore.json") || n.ends_with(".secret")
        })
    })
}

/// Why `config` and `data` can't serve a frozen snapshot: one line for
/// each setting that names a peer, and one for a validator key. Empty: it
/// may start.
pub fn refusals(config: &Config, data: &DataDir) -> Vec<String> {
    let mut out = config.frozen_snapshot_refusals();
    if holds_keys(data) {
        out.push(format!(
            "{} holds a validator key: a frozen snapshot serves a copy without keys (empty its keys folder)",
            data.keys().display()
        ));
    }
    out
}

/// Whether a process holds the lock at `path`: it opens for reading only,
/// never made, and a shared lock is tried and let go.
fn locked(path: &Path) -> bool {
    let Ok(f) = std::fs::OpenOptions::new().read(true).open(path) else { return false };
    match f.try_lock_shared() {
        Ok(()) => {
            let _ = f.unlock();
            false
        }
        Err(std::fs::TryLockError::WouldBlock) => true,
        Err(std::fs::TryLockError::Error(_)) => false,
    }
}

/// Refuses a data dir a node runs on: its own lock, or a chain store's
/// lock under its chain folder, held. A copy of a running node's files
/// would not be one state.
fn not_running(data: &DataDir, chain: &Path) -> Result<(), String> {
    let mut locks = vec![data.lock()];
    if let Ok(rd) = std::fs::read_dir(chain) {
        locks.extend(rd.flatten().map(|e| e.path().join("node.lock")));
    }
    if locks.iter().any(|l| locked(l)) {
        return Err(format!(
            "a validator is running on {}: stop it first, or serve a copy made while it was stopped",
            data.root().display()
        ));
    }
    Ok(())
}

/// The bytes under `dir`, every file counted; none for a missing one.
fn bytes_under(dir: &Path) -> io::Result<u64> {
    let rd = match std::fs::read_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        r => r?,
    };
    let mut sum = 0u64;
    for e in rd {
        let e = e?;
        let t = e.file_type()?;
        if t.is_dir() {
            sum = sum.saturating_add(bytes_under(&e.path())?);
        } else if t.is_file() {
            sum = sum.saturating_add(e.metadata()?.len());
        }
    }
    Ok(sum)
}

/// `from`, copied whole to `to`: folders and files, no link followed; a
/// missing `from` copies nothing. Stops when `stop` is set.
fn copy_tree(from: &Path, to: &Path, stop: &AtomicBool) -> io::Result<()> {
    let rd = match std::fs::read_dir(from) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        r => r?,
    };
    std::fs::create_dir_all(to)?;
    for e in rd {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "stopped"));
        }
        let e = e?;
        let t = e.file_type()?;
        let dest = to.join(e.file_name());
        if t.is_dir() {
            copy_tree(&e.path(), &dest, stop)?;
        } else if t.is_file() {
            std::fs::copy(e.path(), &dest)?;
        }
    }
    Ok(())
}

/// Removes the copies under `parent` whose process no longer runs (a crash
/// or a kill left them); returns the folders removed.
pub fn remove_stale(parent: &Path) -> Vec<PathBuf> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System};
    let Ok(rd) = std::fs::read_dir(parent) else { return Vec::new() };
    let mut sys = System::new_with_specifics(RefreshKind::nothing());
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    let own = std::process::id();
    let mut removed = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(pid) = name.strip_prefix(COPY_PREFIX).and_then(|p| p.parse::<u32>().ok()) else { continue };
        if pid == own || sys.process(Pid::from_u32(pid)).is_some() {
            continue;
        }
        if std::fs::remove_dir_all(e.path()).is_ok() {
            removed.push(e.path());
        }
    }
    removed
}

/// Whether the copy's `need` bytes fit in `free` with [`SPARE_BYTES`]
/// beside it; an unknown `free` lets it try.
pub fn room(free: Option<u64>, need: u64, parent: &Path, src: &Path) -> Result<(), String> {
    match free {
        Some(free) if free < need.saturating_add(SPARE_BYTES) => Err(format!(
            "{} has {} MB free; a frozen snapshot's copy of {} needs {} MB and 256 MB beside it (TMPDIR, TEMP or \
             TMP sets the temporary folder)",
            parent.display(),
            free >> 20,
            src.display(),
            need >> 20
        )),
        _ => Ok(()),
    }
}

/// Makes the copy's folder for this process alone: refused when the path
/// exists already (another process's, or a link someone planted).
fn make_private(path: &Path) -> Result<CopyDir, String> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    match b.create(path) {
        Ok(()) => Ok(CopyDir(path.to_path_buf())),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(format!(
            "{} exists already: a frozen snapshot makes its copy's folder itself (remove it, or stop the process \
             that serves it)",
            path.display()
        )),
        Err(e) => Err(format!("{} couldn't be made: {e}", path.display())),
    }
}

/// Serves `s.data`'s chain as a frozen snapshot on `s.listen`, from a
/// private copy under `s.parent` (the module doc): the port bound, the
/// copy made, the store and the engine opened on it, the views published
/// once, the engine dropped, and API mode started with every answer
/// marked frozen. Drafts read the snapshot's own block time, so two
/// recordings of one copy draft alike. The checks of [`refusals`] come
/// first, at the caller.
///
/// # Errors
///
/// One line: no chain or no store in the data dir, a node running on it,
/// a port in use, no room, a temporary folder inside the data dir, a copy
/// that failed or was stopped, or a genesis or store that doesn't open.
pub fn serve(s: Setup<'_>) -> Result<Frozen, String> {
    let src = chain_dir(s.data);
    if !src.is_dir() {
        return Err(format!("{} holds no chain to serve", src.display()));
    }
    not_running(s.data, &src)?;
    // A temporary folder inside the data dir, refused before anything is
    // made or removed under it.
    let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if canonical(s.parent).starts_with(canonical(s.data.root())) {
        return Err(format!(
            "the temporary folder {} is inside the data dir {}: set TMPDIR, TEMP or TMP to a folder outside it",
            s.parent.display(),
            s.data.root().display()
        ));
    }
    let listener = TcpListener::bind(s.listen).map_err(|e| format!("API mode can't listen on {}: {e}", s.listen))?;
    for gone in remove_stale(s.parent) {
        (s.say)(&format!("Removed {}, the copy of a frozen snapshot no longer running.", gone.display()));
    }
    let path = s.parent.join(format!("{COPY_PREFIX}{}", std::process::id()));
    let copy = make_private(&path)?;
    let data = DataDir::new(&copy.0);
    let chain = chain_dir(&data);
    let stopped = |e: io::Error| match e.kind() {
        io::ErrorKind::Interrupted => "stopped (Ctrl-C) while copying; the copy is removed".to_string(),
        _ => format!("{} couldn't be copied to {}: {e}", src.display(), chain.display()),
    };
    // The genesis first (a devnet's; a release carries its own), then the
    // store it names and API mode's files, once the room is there.
    copy_tree(&devnet_genesis_dir(s.data), &devnet_genesis_dir(&data), s.stop).map_err(stopped)?;
    let bls = s.bls.unwrap_or_else(|| Arc::new(KeysBls::new()));
    let genesis = genesis_of(s.network, &data, &*bls)?
        .ok_or_else(|| "this release and network have no chain genesis to serve".to_string())?;
    let store_src = genesis.store_dir(&src);
    if !store_src.is_dir() {
        return Err(format!(
            "{} holds no chain store for this network's genesis ({}): nothing to serve",
            src.display(),
            store_src.display()
        ));
    }
    let api_src = src.join("api");
    let need = bytes_under(&store_src)
        .and_then(|a| bytes_under(&api_src).map(|b| a.saturating_add(b)))
        .map_err(|e| format!("{} couldn't be read: {e}", src.display()))?;
    room((s.free_bytes)(s.parent), need, s.parent, &src)?;
    (s.say)(&format!("Copying {} MB of {} to {}.", need >> 20, src.display(), copy.0.display()));
    let store_dir = genesis.store_dir(&chain);
    copy_tree(&store_src, &store_dir, s.stop).map_err(stopped)?;
    copy_tree(&api_src, &chain.join("api"), s.stop).map_err(stopped)?;
    let store = DiskStore::open(&store_dir).map_err(|e| format!("the chain's store: {e}"))?;
    if store.anchor().is_none() {
        return Err(format!("{} holds no chain: its store was never started", store_src.display()));
    }
    let genesis_day = (genesis.activation_ms() / chain_tx::rules::DAY_MS) as u32;
    let days =
        Arc::new(OwnDays::open(store_dir.join("days"), genesis_day).map_err(|e| format!("the chain's TDH days: {e}"))?);
    let (engine, _) = Engine::open(store, &genesis.anchor, genesis.schedule.clone(), bls, days.clone(), Peer::Own)
        .map_err(|e| format!("the chain's engine didn't open: {e}"))?;
    let hub = Hub::open(&chain.join("api")).map_err(|e| format!("API mode's files: {e}"))?;
    hub.freeze();
    let profiles = Arc::new(chain_node::engine::daily::profiles::frozen(
        &chain.join("api").join("tdh-profiles"),
        engine.store(),
        engine.sched(),
        engine.tdh(),
    ));
    let figures = profiles.clone();
    hub.set_details(Arc::new(move |day, wallet, token| {
        let details = figures.get(&day)?.details.as_ref()?;
        details.matches(wallet, token).then(|| details.clone())
    }));
    hub.set_profiles(Arc::new(move |day| profiles.get(&day).cloned()));
    hub.set_tokens(Arc::new(move |day, root, count| days.tokens(day, root, count)));
    api_mode::taps::publish_once(hub.clone(), &engine, 0);
    drop(engine);
    let height = hub.frozen().ok_or_else(|| "the chain's state couldn't be read".to_string())?;
    let mut cfg = api_mode::Config::new(s.listen, chain.join("api"));
    cfg.frozen = Some(height);
    let server = api_mode::start_on(listener, &cfg, hub.clone())
        .map_err(|e| format!("API mode can't listen on {}: {e}", s.listen))?;
    Ok(Frozen { hub, server, height, copy })
}
