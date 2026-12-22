//! [`ReplaySource`]: a devnet's cycles (docs/node/ARCHITECTURE.md §9.3) on
//! its accelerated clock.
//!
//! - `kind = "recorded"`: the daily job's canonical inputs, one directory
//!   per cycle, `<dir>/<day>/canonical-input.jsonl.gz` (or the daily job's
//!   own layout, `<dir>/<day>/rust/canonical-input.jsonl.gz`). They hold real
//!   addresses and live outside every repository.
//! - `kind = "synthetic"`: [`crate::synthetic::SyntheticChain`] from the
//!   genesis's seed.
//!
//! Cycle N's input is served once protocol time reaches `t_N +
//! finality_delay_seconds` (`t_N + 20 h` on a day the node's
//! `withhold_finality_days` names: a late window), and never while the
//! devnet knob [`ReplaySource::with_compute_block`] names a file that
//! exists (rule version 5's activation devnet: a node that can't compute),
//! as
//! `CycleData::Replay`, with `SourceEvidence { class: VERIFIED,
//! source_text: "replay" }`. Its type is `UncheckedHistory`: only
//! `SignableRoot::devnet_replay` can sign it, and that refuses mainnet's
//! NETWORK_ID. `block_is_canonical` and `latest_finalized` answer from the
//! cutoffs (B_N and B_N + 1 of each day).
//!
//! **Two servers.** The replay answers as two servers that read the same
//! bundles, `replay` and `replay-mirror`. On a day the node's
//! `source_outage_days` names, `replay` fails and the cycle comes from
//! `replay-mirror` (the data-source failover); the cycle's
//! `SourceEvidence::servers` and the status say which answered.
//!
//! **History from the network (D130).** A late joiner
//! ([`ReplaySource::with_network_history`]) holds no history at start: like
//! a mainnet node in the default `history.mode = "network"`, it waits for
//! the node to agree on a STRONG cycle M's history with its peers and to
//! fetch the bundle (`sync/history`). [`DataSource::import_agreed`] anchors
//! the bundle to the agreed `historyRoot` (every leaf hashed) and to this
//! node's own B_M; cycle M then comes from the bundle's logs as
//! `CycleData::ReplayAgreedBundle`, never signed, so the node can reproduce
//! the agreed root. Once [`DataSource::confirm_agreed`] confirms it, every
//! later cycle is the bundle's logs followed by the replay's own blocks
//! after B_M (`CycleData::ReplayNetworkAgreed`, signable on a devnet only).
//! Every replay node serves `sync/history` pages
//! ([`DataSource::history_page`]) of any history it replays.
//!
//! **Serving from a store (S17).** With `serve_history_from_store` (a
//! devnet node's `[devnet.faults]`), a node that replays its own history
//! keeps it in a store of the mainnet format, as mainnet's checked scan
//! does: eth's `Store` under `eth/store`, one segment per day ending at its
//! cutoff, written as the days become final. It serves `sync/history` from
//! that store through the code [`crate::EthSource`] serves with
//! ([`crate::served`]), not from memory, so a devnet tests the path mainnet
//! serves with (on the live network, 2026-11-02, every mainnet node
//! refused, because only the replay served pages, and the devnets passed). The store has no checked
//! segments: a replay has no headers to check; its cutoffs are the replay's.
//!
//! **Kept across restarts.** With a state directory
//! ([`ReplaySource::with_state_dir`], the node's `eth/`), a late joiner keeps
//! the agreement and the bundle it took there, as the mainnet store keeps
//! its history: a restart checks the kept bundle against the agreed history
//! again and holds it, rather than taking the whole history from peers once
//! more (round 2: a devnet Pi re-downloaded about 130 MB after every power
//! cut, and showed "rebuilding day one" for days it had signed).
//!
//! **A fork horizon (rc.25).** A mainnet build reads no Ethereum block
//! stamped at or after its fork horizon (`eth::scan::MAINNET_HORIZON`), and
//! a day's cutoff witness is B_N and B_N + 1, so it computes no cycle whose
//! B_N + 1 is stamped at or after the horizon: with the horizon at a
//! midnight t_N, the last day it computes is N - 1 (eth's
//! `the_day_whose_cutoff_is_at_the_horizon_does_not_complete`). A devnet
//! reads no Ethereum block at all, so a node's `[devnet] eth_horizon_ms`
//! ([`ReplaySource::with_eth_horizon_ms`]) gives its replay the same end
//! result: such a cycle is never served, for the daily path or worked out
//! again, and the node can't compute it. It models that result, not
//! mainnet's wait on the way to it: on mainnet the light client stops
//! first, at the next fork's first slot, so the finalized anchor stays a
//! few minutes before the horizon and day N's input waits for finality;
//! here the cycle's B_N + 1 is final on the devnet's clock and the input
//! waits for the source. Only on a devnet whose NETWORK_ID is not
//! mainnet's ([`devnet_eth_horizon`]); absent, nothing changes.

use crate::recorded;
use crate::served::{self, HeldCutoff, HistoryServer, Pages};
use crate::synthetic::SyntheticChain;
use crate::CycleData;
use eth::canonical::prepare_recorded;
use eth::history::{anchor_bundle, HistoryBundle, ProvenHistory};
use eth::store::Segment;
use eth::{CanonicalInput, HistoryCommitment, IngestedLog, RecordedCutoff, SegmentSink, Store, UncheckedHistory};
use ethverify::B256;
use keys::digests::SourceClass;
use node_api::devnet::{Bundles, DevnetFaults};
use node_api::network::{NetworkKind, NetworkParams};
use node_api::ports::{
    AgreedImport, ConfirmError, DataError, DataSource, DataStatus, HistoryState, Prepared, ServerStatus,
};
use node_api::status::{SERVER_FAILING, SERVER_OK};
use node_api::types::{Cutoff, HistoryKind, SourceEvidence, WaitReason};
use node_api::{Clock, DevnetGenesis, PortError, B32};
use protocol::messages::History;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Protocol seconds after `t_N` at which a withheld day's B_N + 1 becomes
/// final (S11: a late window).
pub const WITHHELD_FINALITY_SECONDS: u64 = 20 * 3_600;

/// The replay's first server.
pub const PRIMARY: &str = "replay";
/// Its second, which a node takes a cycle from when the first fails.
pub const MIRROR: &str = "replay-mirror";

/// The store a node with `serve_history_from_store` keeps, under its
/// state directory (the node's `eth/`, where mainnet's is).
pub const STORE_DIR: &str = "store";

/// The agreement a late joiner took, under its state directory: written
/// after the bundle, so its presence means both are whole.
pub const AGREED_FILE: &str = "devnet-agreed-history.json";
/// The bundle's bytes, as peers served them.
pub const AGREED_BUNDLE_FILE: &str = "devnet-agreed-history.bundle";

enum Source {
    Recorded(PathBuf),
    Synthetic(Box<SyntheticChain>),
}

/// The history a late joiner took from the network (D130).
struct Joined {
    /// The agreed cycle M.
    day: u32,
    /// Its agreed root, which this node must reproduce.
    cycle_root: B32,
    /// B_M.
    through: u64,
    /// The bundle's logs, every leaf hashed to the agreed history.
    logs: Arc<Vec<IngestedLog>>,
    /// Whether the node reproduced the agreed root from them.
    confirmed: bool,
}

/// The store of a node serving from one, and the cutoffs written to it.
#[derive(Default)]
struct Kept {
    store: Option<Store>,
    /// The cutoff of each day written, from `first_day - 1` on.
    written: Vec<HeldCutoff>,
    /// Why the store could not be written, if it could not.
    error: Option<String>,
}

/// A devnet's replay of recorded or synthetic cycles.
pub struct ReplaySource {
    genesis: DevnetGenesis,
    clock: Arc<dyn Clock>,
    faults: DevnetFaults,
    base: Option<PathBuf>,
    network_history: bool,
    source: Mutex<Option<Arc<Source>>>,
    cutoffs: Mutex<BTreeMap<u32, RecordedCutoff>>,
    inputs: Mutex<BTreeMap<u32, Arc<CycleData>>>,
    /// Each replayed day's history, as computed (for `sync/history`).
    histories: Mutex<BTreeMap<u32, History>>,
    joined: Mutex<Option<Joined>>,
    pages: Mutex<Option<Arc<Pages>>>,
    /// Where a late joiner keeps the history it took (`None`: memory only).
    state_dir: Option<PathBuf>,
    /// `serve_history_from_store`: the history replayed kept in a store of
    /// the mainnet format, and served from it.
    store_serving: bool,
    kept: Mutex<Kept>,
    served: HistoryServer,
    /// Each day's consolidation source (P26 §6.0); none: the events up to
    /// B_N on every day.
    consolidations: Option<Arc<dyn node_api::ports::Consolidations>>,
    /// The devnet knob `block-compute` (chain-node's `devnet_knobs`): while
    /// this file exists no cycle's input is served.
    compute_block: Option<PathBuf>,
    /// `[devnet] eth_horizon_ms` where it is honoured: Unix ms of the
    /// devnet's clock.
    eth_horizon_ms: Option<u64>,
}

/// `[devnet] eth_horizon_ms` as a replay on `network` honours it: on a
/// devnet whose NETWORK_ID is not mainnet's, `horizon_ms`; anywhere else,
/// none.
#[must_use]
pub fn devnet_eth_horizon(network: &NetworkParams, horizon_ms: Option<u64>) -> Option<u64> {
    horizon_ms.filter(|_| network.kind == NetworkKind::Devnet && !network.is_mainnet_id())
}

fn cutoff_of(c: &RecordedCutoff) -> Cutoff {
    Cutoff {
        day: u32::try_from(c.day).unwrap_or(u32::MAX),
        number: c.number,
        hash: c.hash.0,
        timestamp: c.timestamp,
        next_hash: c.next_hash.0,
        next_timestamp: c.next_timestamp,
    }
}

fn recorded_cutoff(b: &eth::Boundary) -> RecordedCutoff {
    RecordedCutoff {
        day: b.day(),
        number: b.number(),
        hash: b.hash(),
        timestamp: b.timestamp(),
        next_hash: b.next_hash(),
        next_timestamp: b.next_timestamp(),
    }
}

/// The day's file in either layout.
pub fn recorded_file(dir: &Path, day: u32) -> PathBuf {
    let flat = dir.join(day.to_string()).join("canonical-input.jsonl.gz");
    if flat.exists() {
        flat
    } else {
        dir.join(day.to_string()).join("rust").join("canonical-input.jsonl.gz")
    }
}

/// `input` with its logs replaced: `logs`, then (with `after`) the input's
/// own logs of blocks after `after`. The cutoffs and floors stay the
/// input's: the replay is this node's own chain.
fn with_logs(
    input: &CanonicalInput<UncheckedHistory>,
    logs: &[IngestedLog],
    after: Option<u64>,
) -> Result<CanonicalInput<UncheckedHistory>, String> {
    let mut all = logs.to_vec();
    if let Some(b) = after {
        all.extend(input.raw_logs().iter().filter(|l| l.block_number > b).cloned());
    }
    let cutoff = recorded_cutoff(input.cutoff());
    let previous = input.previous_cutoff().map(recorded_cutoff);
    prepare_recorded(all, cutoff, previous, input.floors().entries().to_vec()).map_err(|e| e.to_string())
}

fn history_of(c: HistoryCommitment) -> History {
    History { root: c.root.0, count: c.count }
}

impl ReplaySource {
    /// The replay of `genesis`'s bundles on `clock` (the devnet's).
    pub fn new(genesis: DevnetGenesis, clock: Arc<dyn Clock>) -> Self {
        ReplaySource {
            genesis,
            clock,
            faults: DevnetFaults::default(),
            base: None,
            network_history: false,
            source: Mutex::new(None),
            cutoffs: Mutex::new(BTreeMap::new()),
            inputs: Mutex::new(BTreeMap::new()),
            histories: Mutex::new(BTreeMap::new()),
            joined: Mutex::new(None),
            pages: Mutex::new(None),
            state_dir: None,
            store_serving: false,
            kept: Mutex::new(Kept::default()),
            served: HistoryServer::new(),
            consolidations: None,
            compute_block: None,
            eth_horizon_ms: None,
        }
    }

    /// `[devnet] eth_horizon_ms`: no cycle whose B_N + 1 is stamped at or
    /// after `horizon_ms` (Unix ms of the devnet's clock) is served, so the
    /// node computes none, the end result a mainnet build reaches past its
    /// fork horizon (not mainnet's exact wait: see the module). Ignored unless
    /// the genesis's network is a devnet whose NETWORK_ID is not mainnet's
    /// ([`devnet_eth_horizon`]); `None` sets none.
    #[must_use]
    pub fn with_eth_horizon_ms(mut self, horizon_ms: Option<u64>) -> Self {
        self.eth_horizon_ms = self.genesis.network().ok().and_then(|n| devnet_eth_horizon(&n, horizon_ms));
        self
    }

    /// The horizon this replay honours, Unix ms.
    #[must_use]
    pub fn eth_horizon_ms(&self) -> Option<u64> {
        self.eth_horizon_ms
    }

    /// Why cycle `day` is past the horizon: its B_N + 1 is stamped at or
    /// after it. `Ok(None)` when it is not, or no horizon is set.
    fn past_horizon(&self, day: u32) -> Result<Option<String>, PortError> {
        let Some(h) = self.eth_horizon_ms else { return Ok(None) };
        let c = self.cutoff(day)?;
        if c.next_timestamp.saturating_mul(1_000) < h {
            return Ok(None);
        }
        Ok(Some(format!(
            "cycle {day}'s block B_N + 1 ({}) is stamped at or after this node's Ethereum fork horizon \
             ([devnet] eth_horizon_ms = {h}): no block from there on is read, as a mainnet build reads none past \
             its horizon",
            c.number + 1
        )))
    }

    /// [`Self::past_horizon`] as the daily path and the backfill take it:
    /// a wait for the source. The day is never computed, as on mainnet;
    /// the wait differs (mainnet's light client stops before the horizon,
    /// so its input waits for finality), and only the end result is
    /// modelled.
    fn check_horizon(&self, day: u32) -> Result<(), DataError> {
        match self.past_horizon(day).map_err(DataError::Port)? {
            Some(why) => Err(DataError::Waiting(WaitReason::WaitingSource, why)),
            None => Ok(()),
        }
    }

    /// Asks `port` for each day's consolidation source (P26 §6.0): the
    /// devnet chain's identity switch.
    #[must_use]
    pub fn with_consolidations(mut self, port: Arc<dyn node_api::ports::Consolidations>) -> Self {
        self.consolidations = Some(port);
        self
    }

    /// The devnet knob `block-compute`: while `file` exists, every cycle
    /// waits for finality, as if B_N + 1 were not final yet, so the node
    /// computes nothing. The harness removes the file to let it go on.
    #[must_use]
    pub fn with_compute_block(mut self, file: impl Into<PathBuf>) -> Self {
        self.compute_block = Some(file.into());
        self
    }

    /// Whether the `block-compute` knob holds the computation now.
    fn compute_blocked(&self) -> bool {
        self.compute_block.as_ref().is_some_and(|f| f.exists())
    }

    /// The node's own faults (`[devnet.faults]`): `withhold_finality_days`
    /// and `source_outage_days` apply here, and `serve_history_from_store`.
    #[must_use]
    pub fn with_faults(mut self, faults: DevnetFaults) -> Self {
        self.store_serving = faults.serve_history_from_store;
        self.faults = faults;
        self
    }

    /// The directory a relative `bundles.dir` is read from: the genesis
    /// file's.
    #[must_use]
    pub fn with_base(mut self, dir: impl Into<PathBuf>) -> Self {
        self.base = Some(dir.into());
        self
    }

    /// A late joiner (`[devnet] history_from_network`): no history until
    /// the network's agreement is imported and confirmed (D130).
    #[must_use]
    pub fn with_network_history(mut self, on: bool) -> Self {
        self.network_history = on;
        self
    }

    /// Where a late joiner keeps the agreement and the bundle it took, so a
    /// restart holds them again ([`DataSource::start`]): the node's `eth/`.
    #[must_use]
    pub fn with_state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(dir.into());
        self
    }

    /// The genesis.
    pub fn genesis(&self) -> &DevnetGenesis {
        &self.genesis
    }

    /// The clock.
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    fn source(&self) -> Result<Arc<Source>, PortError> {
        let mut s = self.source.lock().map_err(|_| PortError::Io("a poisoned lock".into()))?;
        if let Some(s) = s.as_ref() {
            return Ok(s.clone());
        }
        let built = match &self.genesis.bundles {
            Bundles::Recorded { dir } => {
                let dir = match &self.base {
                    Some(b) if dir.is_relative() => b.join(dir),
                    _ => dir.clone(),
                };
                if !dir.is_dir() {
                    return Err(PortError::Invalid(format!(
                        "the recorded cycles' directory {} is missing",
                        dir.display()
                    )));
                }
                Source::Recorded(dir)
            }
            Bundles::Synthetic { seed } => Source::Synthetic(Box::new(
                SyntheticChain::new(*seed, self.genesis.first_day, self.genesis.last_day)
                    .map_err(PortError::Invalid)?,
            )),
        };
        let built = Arc::new(built);
        *s = Some(built.clone());
        Ok(built)
    }

    /// The days the devnet serves: `first_day - 1` (the first weights)
    /// through `last_day`.
    fn serves(&self, day: u32) -> bool {
        day + 1 >= self.genesis.first_day && day <= self.genesis.last_day
    }

    /// Protocol time at which cycle `day`'s B_N + 1 is final here.
    pub fn release_time(&self, day: u32) -> u64 {
        let t_n = u64::from(day) * 86_400;
        let delay = if self.faults.withhold_finality_days.contains(&day) {
            WITHHELD_FINALITY_SECONDS
        } else {
            self.genesis.finality_delay_seconds
        };
        t_n + delay
    }

    fn cutoff(&self, day: u32) -> Result<RecordedCutoff, PortError> {
        if let Some(c) = self.cutoffs.lock().ok().and_then(|c| c.get(&day).copied()) {
            return Ok(c);
        }
        let c = match self.source()?.as_ref() {
            Source::Synthetic(chain) => chain.cutoff(day),
            Source::Recorded(dir) => {
                let path = recorded_file(dir, day);
                let header = recorded::read_header(&path).map_err(PortError::Unavailable)?;
                recorded::cutoff_of(&header["cutoff"], "cutoff").map_err(PortError::Invalid)?
            }
        };
        if let Ok(mut m) = self.cutoffs.lock() {
            m.insert(day, c);
        }
        Ok(c)
    }

    /// Cycle `day` as the bundles hold it, read now.
    fn replayed(&self, day: u32) -> Result<CanonicalInput<UncheckedHistory>, DataError> {
        let no = |why: String| DataError::NoResult(protocol::messages::NotSignedReason::InputInvalid, why);
        let input = match self.source().map_err(DataError::Port)?.as_ref() {
            Source::Synthetic(chain) => chain.input(day).map_err(no)?,
            Source::Recorded(dir) => {
                let path = recorded_file(dir, day);
                let rec = recorded::read(&path)
                    .map_err(|e| DataError::Waiting(WaitReason::WaitingSource, format!("{}: {e}", path.display())))?;
                if rec.day() != Some(u64::from(day)) {
                    return Err(no(format!("{} is not cycle {day}'s", path.display())));
                }
                rec.to_input().map_err(no)?
            }
        };
        if let Ok(mut h) = self.histories.lock() {
            h.insert(day, history_of(input.history()));
        }
        Ok(input)
    }

    /// Cycle `day`'s data: the replay's, or on a late joiner the network's
    /// history (D130) with this node's own later blocks.
    fn load(&self, day: u32) -> Result<Arc<CycleData>, DataError> {
        if let Some(i) = self.inputs.lock().ok().and_then(|m| m.get(&day).cloned()) {
            return Ok(i);
        }
        let data = self.build(day)?;
        if let Ok(mut m) = self.inputs.lock() {
            // Two days at most: the cycle and the one before.
            while m.len() >= 2 {
                let first = *m.keys().next().unwrap_or(&0);
                m.remove(&first);
            }
            m.insert(day, data.clone());
        }
        Ok(data)
    }

    /// A day's input as [`Self::load`] gives it, without keeping it among
    /// the daily path's two: a past day asked for the chain
    /// ([`DataSource::past_input`]) never pushes the daily path's out.
    fn load_past(&self, day: u32) -> Result<Arc<CycleData>, DataError> {
        match self.inputs.lock().ok().and_then(|m| m.get(&day).cloned()) {
            Some(i) => Ok(i),
            None => self.build(day),
        }
    }

    /// Day `day`'s input, made afresh.
    fn build(&self, day: u32) -> Result<Arc<CycleData>, DataError> {
        let data = if self.network_history {
            let (agreed, logs, through, confirmed) = {
                let j = self.joined.lock().map_err(|_| DataError::Port(PortError::Io("a poisoned lock".into())))?;
                match j.as_ref() {
                    None => {
                        return Err(DataError::Waiting(
                            WaitReason::WaitingHistory,
                            "waiting for the network's history".into(),
                        ))
                    }
                    Some(j) => (j.day, j.logs.clone(), j.through, j.confirmed),
                }
            };
            if day < agreed {
                return Err(DataError::Waiting(
                    WaitReason::WaitingHistory,
                    format!("cycle {day} is before the agreed cycle {agreed}: this node holds no history for it"),
                ));
            }
            if day > agreed && !confirmed {
                return Err(DataError::Waiting(
                    WaitReason::WaitingHistory,
                    format!("cycle {agreed}'s agreed root is not reproduced here yet"),
                ));
            }
            let own = self.replayed(day)?;
            let no = |why: String| DataError::NoResult(protocol::messages::NotSignedReason::InputInvalid, why);
            if day == agreed {
                CycleData::ReplayAgreedBundle(with_logs(&own, &logs, None).map_err(no)?)
            } else {
                let input = with_logs(&own, &logs, Some(through)).map_err(no)?;
                if let Ok(mut h) = self.histories.lock() {
                    h.insert(day, history_of(input.history()));
                }
                CycleData::ReplayNetworkAgreed(input)
            }
        } else {
            CycleData::Replay(self.replayed(day)?)
        };
        Ok(Arc::new(data))
    }

    /// The latest day whose B_N + 1 is final now.
    fn latest_released(&self) -> Option<u32> {
        let now = self.clock.now();
        (self.genesis.first_day.saturating_sub(1)..=self.genesis.last_day).rev().find(|d| self.release_time(*d) <= now)
    }

    /// The input of `data`, whichever kind.
    fn input_of(data: &CycleData) -> Option<&CanonicalInput<UncheckedHistory>> {
        match data {
            CycleData::Replay(i) | CycleData::ReplayAgreedBundle(i) | CycleData::ReplayNetworkAgreed(i) => Some(i),
            _ => None,
        }
    }

    /// The bundle of the replayed day whose history is `history`, encoded
    /// and indexed for `sync/history`; the latest one asked for is kept.
    fn pages_of(&self, history: &History) -> Result<Arc<Pages>, PortError> {
        if let Some(p) = self.pages.lock().ok().and_then(|p| p.clone()).filter(|p| p.history() == *history) {
            return Ok(p);
        }
        let last = self.latest_released().ok_or(PortError::Refused("no cycle is final yet".into()))?;
        let first = self.genesis.first_day.saturating_sub(1);
        // Days whose history is known first, then the others, newest first.
        let known: Vec<u32> = self
            .histories
            .lock()
            .map(|h| h.iter().filter(|(_, v)| *v == history).map(|(d, _)| *d).collect())
            .unwrap_or_default();
        let others = (first..=last).rev().filter(|d| !known.contains(d));
        for day in known.iter().copied().filter(|d| (first..=last).contains(d)).chain(others) {
            if self.histories.lock().ok().and_then(|h| h.get(&day).copied()).is_some_and(|h| h != *history) {
                continue;
            }
            let Ok(data) = self.load(day) else { continue };
            let Some(input) = Self::input_of(&data) else { continue };
            if history_of(input.history()) != *history {
                continue;
            }
            let logs = input.raw_logs().to_vec();
            let cut = input.cutoff();
            let start = logs
                .first()
                .map_or(eth::history::history_start(), |l| l.block_number)
                .min(eth::history::history_start());
            let bundle = HistoryBundle {
                start,
                start_parent_hash: B256::ZERO,
                through: cut.number(),
                through_hash: cut.hash(),
                through_timestamp: cut.timestamp(),
                logs,
            };
            let p = Arc::new(Pages::of_bundle(&bundle, *history, day)?);
            if let Ok(mut c) = self.pages.lock() {
                *c = Some(p.clone());
            }
            return Ok(p);
        }
        Err(PortError::Refused("no replayed cycle has this history".into()))
    }
}

impl ReplaySource {
    /// `bundle`'s logs, every leaf hashed to `history` and the bundle ending
    /// at this node's own B_`day` (the agreement must be of this chain's
    /// cutoff, as the light client checks it on mainnet).
    fn anchored_logs(&self, day: u32, history: History, bundle: &[u8]) -> Result<Vec<IngestedLog>, PortError> {
        let own = self.cutoff(day)?;
        let mut bundle = HistoryBundle::decode(bundle).map_err(|e| PortError::Invalid(e.to_string()))?;
        // The bundle ends at B_M, as `EthSource::import_agreed` takes it.
        (bundle.through, bundle.through_hash, bundle.through_timestamp) = (own.number, own.hash, own.timestamp);
        let proven = ProvenHistory {
            cut_number: own.number,
            cut_hash: own.hash,
            cut_timestamp: own.timestamp,
            history: HistoryCommitment { root: B256::from(history.root), count: history.count },
        };
        let anchored = anchor_bundle(bundle, &proven).map_err(|e| PortError::Refused(e.to_string()))?;
        Ok(anchored.bundle().logs.clone())
    }

    fn kept_paths(&self) -> Option<(PathBuf, PathBuf)> {
        self.state_dir.as_ref().map(|d| (d.join(AGREED_FILE), d.join(AGREED_BUNDLE_FILE)))
    }

    /// Keeps the agreement (with `bundle`, its bytes first) for the next
    /// start. Best effort: a node that cannot write takes the history from
    /// peers again after a restart, as before.
    fn keep(&self, j: &Joined, history: History, bundle: Option<&[u8]>) {
        let Some((file, bundle_file)) = self.kept_paths() else { return };
        if let Some(dir) = file.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let write = |path: &Path, bytes: &[u8]| -> std::io::Result<()> {
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, bytes)?;
            std::fs::rename(&tmp, path)
        };
        if let Some(b) = bundle {
            let _ = std::fs::remove_file(&file);
            if write(&bundle_file, b).is_err() {
                return;
            }
        }
        let text = serde_json::json!({
            "day": j.day,
            "cycle_root": node_api::hex::h32(&j.cycle_root),
            "through": j.through,
            "history_root": node_api::hex::h32(&history.root),
            "history_count": history.count,
            "confirmed": j.confirmed,
        })
        .to_string();
        let _ = write(&file, text.as_bytes());
    }

    fn forget(&self) {
        if let Some((file, bundle_file)) = self.kept_paths() {
            let _ = std::fs::remove_file(file);
            let _ = std::fs::remove_file(bundle_file);
        }
    }

    /// The agreed history as kept, without its bundle.
    fn kept_history(&self) -> Option<History> {
        let (file, _) = self.kept_paths()?;
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(file).ok()?).ok()?;
        let root = node_api::hex::parse32(v.get("history_root")?.as_str()?).ok()?;
        Some(History { root, count: v.get("history_count")?.as_u64()? })
    }

    /// The history an earlier run kept, checked again: its bundle against
    /// the agreed history and this node's own cutoff. Anything that does
    /// not check is forgotten, and the node takes the history from peers.
    fn reload(&self) -> Option<(Joined, History)> {
        let (file, bundle_file) = self.kept_paths()?;
        let text = std::fs::read_to_string(&file).ok()?;
        let read = || -> Option<(Joined, History)> {
            let v: serde_json::Value = serde_json::from_str(&text).ok()?;
            let b32 = |k: &str| node_api::hex::parse32(v.get(k)?.as_str()?).ok();
            let day = u32::try_from(v.get("day")?.as_u64()?).ok()?;
            let history = History { root: b32("history_root")?, count: v.get("history_count")?.as_u64()? };
            let through = v.get("through")?.as_u64()?;
            if through != self.cutoff(day).ok()?.number {
                return None;
            }
            let bundle = std::fs::read(&bundle_file).ok()?;
            let logs = self.anchored_logs(day, history, &bundle).ok()?;
            let j = Joined {
                day,
                cycle_root: b32("cycle_root")?,
                through,
                logs: Arc::new(logs),
                confirmed: v.get("confirmed")?.as_bool()?,
            };
            Some((j, history))
        };
        let got = read();
        if got.is_none() {
            self.forget();
        }
        got
    }
}

impl ReplaySource {
    fn store_dir(&self) -> Option<PathBuf> {
        self.state_dir.as_ref().map(|d| d.join(STORE_DIR))
    }

    /// The days written to a store opened again: its commits, one per day
    /// from `first_day - 1`, each ending at that day's cutoff; `None` when
    /// they are not this replay's.
    fn written_in(&self, store: &Store) -> Option<Vec<HeldCutoff>> {
        let first = self.genesis.first_day.saturating_sub(1);
        let mut out = Vec::new();
        for (i, c) in store.commits().iter().enumerate() {
            let day = first + u32::try_from(i).ok()?;
            let own = self.cutoff(day).ok()?;
            if (c.to(), c.to_hash(), c.to_timestamp()) != (own.number, own.hash, own.timestamp) {
                return None;
            }
            out.push(HeldCutoff { day, number: own.number, hash: own.hash, timestamp: own.timestamp });
        }
        Some(out)
    }

    /// `serve_history_from_store`: writes every day final now and not
    /// written yet to the store, one unchecked segment per day ending at its
    /// cutoff (a store this replay did not write is replaced). Cheap when
    /// nothing is new.
    fn follow_store(&self) -> Result<(), PortError> {
        let Some(last) = self.latest_released() else { return Ok(()) };
        let dir = self.store_dir().ok_or(PortError::Invalid("serving from a store needs a state directory".into()))?;
        let io = |e: eth::Error| PortError::Io(e.to_string());
        let mut kept = self.kept.lock().map_err(|_| PortError::Io("a poisoned lock".into()))?;
        if kept.store.is_none() {
            let store = Store::open(&dir).map_err(io)?;
            match self.written_in(&store) {
                Some(w) => {
                    kept.written = w;
                    kept.store = Some(store);
                }
                None => {
                    drop(store);
                    std::fs::remove_dir_all(&dir).map_err(|e| PortError::Io(e.to_string()))?;
                    kept.written.clear();
                    kept.store = Some(Store::open(&dir).map_err(io)?);
                    self.served.forget();
                }
            }
        }
        let first = self.genesis.first_day.saturating_sub(1);
        let next = first + u32::try_from(kept.written.len()).unwrap_or(u32::MAX);
        if next > last {
            return Ok(());
        }
        // Day `last`'s input holds every log through its cutoff.
        let data = self.load(last).map_err(|e| match e {
            DataError::Port(p) => p,
            DataError::Waiting(_, m) | DataError::NoResult(_, m) => PortError::Unavailable(m),
        })?;
        let input = Self::input_of(&data).ok_or(PortError::Invalid("not a replayed input".into()))?;
        let logs = input.raw_logs();
        let Kept { store, written, .. } = &mut *kept;
        let store = store.as_mut().ok_or(PortError::Io("the store is not open".into()))?;
        for day in next..=last {
            let c = self.cutoff(day)?;
            let (from, parent) = match store.last_commit() {
                Some(l) => (l.to() + 1, l.to_hash()),
                None => (eth::contracts::HISTORY_START, eth::contracts::CHAIN_START.1),
            };
            let lo = logs.partition_point(|l| l.block_number < from);
            let hi = logs.partition_point(|l| l.block_number <= c.number);
            let segment = Segment::unchecked(
                (from, c.number),
                parent,
                (c.hash, c.timestamp),
                &eth::contracts::address_set(),
                logs[lo..hi].to_vec(),
            )
            .map_err(io)?;
            store.commit(segment).map_err(io)?;
            written.push(HeldCutoff { day, number: c.number, hash: c.hash, timestamp: c.timestamp });
        }
        Ok(())
    }

    /// `sync/history` from the store, as mainnet's source serves it.
    fn page_from_store(
        &self,
        history: &History,
        from_leaf: u64,
        max_leaves: u32,
    ) -> Result<(Vec<u8>, bool), PortError> {
        self.served.page(history, from_leaf, max_leaves, |srv| {
            let read = {
                let kept = served::lock_within(&self.kept, served::STORE_WAIT, "the store")?;
                if let Some(e) = &kept.error {
                    return Err(PortError::Refused(format!("the replay's store could not be written: {e}")));
                }
                let store =
                    kept.store.as_ref().ok_or(PortError::Refused("the replay's store is not written yet".into()))?;
                srv.read_store(store, &kept.written, history)
            };
            srv.finish(read, history)
        })
    }
}

impl DataSource for ReplaySource {
    type Input = CycleData;

    fn start(&self) -> Result<(), PortError> {
        self.genesis.validate().map_err(PortError::Invalid)?;
        self.source()?;
        if self.network_history {
            let mut j = self.joined.lock().map_err(|_| PortError::Io("a poisoned lock".into()))?;
            if j.is_none() {
                *j = self.reload().map(|(kept, _)| kept);
            }
        }
        Ok(())
    }

    fn poll(&self, _now: u64) -> Result<DataStatus, PortError> {
        self.source()?;
        if self.store_serving && !self.network_history {
            let followed = self.follow_store().err().map(|e| e.to_string());
            if let Ok(mut k) = self.kept.lock() {
                k.error = followed;
            }
            self.served.drop_idle(served::IDLE);
        }
        Ok(self.status())
    }

    fn cycle_input(&self, day: u32) -> Result<Prepared<CycleData>, DataError> {
        if !self.serves(day) {
            return Err(DataError::Waiting(
                WaitReason::WaitingSource,
                format!("the devnet replays cycles {}-{}", self.genesis.first_day, self.genesis.last_day),
            ));
        }
        let release = self.release_time(day);
        if self.clock.now() < release {
            return Err(DataError::Waiting(WaitReason::WaitingFinality, format!("B_N + 1 is final at {release}")));
        }
        if self.compute_blocked() {
            return Err(DataError::Waiting(
                WaitReason::WaitingFinality,
                "the devnet knob block-compute holds every cycle".into(),
            ));
        }
        // Final, as mainnet's B_N + 1 past a horizon is: never read.
        self.check_horizon(day)?;
        // The day's consolidation source before its input is loaded: a day
        // that waits for the chain loads nothing.
        let consolidation = crate::consolidation_of(self.consolidations.as_ref(), day)?;
        // The data-source failover: on an outage day the first server fails
        // and the mirror, which reads the bundles itself, answers.
        let server = if self.faults.source_outage_days.contains(&day) { MIRROR } else { PRIMARY };
        if server == MIRROR {
            if let Ok(mut m) = self.inputs.lock() {
                m.remove(&day);
            }
        }
        let input = self.load(day)?;
        let ci = Self::input_of(&input).ok_or(DataError::Port(PortError::Invalid("not a replayed input".into())))?;
        let c = recorded_cutoff(ci.cutoff());
        let previous = ci.previous_cutoff().map(recorded_cutoff);
        let kind = input.kind();
        Ok(Prepared {
            day,
            kind,
            cutoff: cutoff_of(&c),
            previous_cutoff: previous.as_ref().map(cutoff_of),
            source: SourceEvidence {
                class: SourceClass::Verified,
                source_text: "replay".into(),
                anchor_number: c.number + 1,
                anchor_hash: c.next_hash.0,
                servers: vec![server.to_string()],
            },
            finalized_unix: release,
            // The devnet's own clock: the network's time.
            finality_raw: false,
            input: input.clone(),
            consolidation,
        })
    }

    /// The recorded cycle again, for the 6529 chain's TDH day: no clock
    /// read and no failover, only a day the devnet replays and not past the
    /// node's fork horizon, and only as the kind it replays as.
    fn past_input(&self, day: u32, kind: HistoryKind) -> Result<Prepared<CycleData>, DataError> {
        if !self.serves(day) {
            return Err(DataError::Port(PortError::Refused(format!(
                "the devnet replays cycles {}-{}, not {day}",
                self.genesis.first_day, self.genesis.last_day
            ))));
        }
        self.check_horizon(day)?;
        let consolidation = crate::consolidation_of(self.consolidations.as_ref(), day)?;
        let input = self.load_past(day)?;
        if matches!(input.as_ref(), CycleData::ReplayAgreedBundle(_)) {
            return Err(DataError::Port(PortError::Refused(format!(
                "cycle {day} is the agreed cycle, whose day comes from the bundle alone"
            ))));
        }
        if input.kind() != kind {
            return Err(DataError::Port(PortError::Refused(format!(
                "cycle {day} replays as {:?}, not {kind:?}",
                input.kind()
            ))));
        }
        let ci = Self::input_of(&input).ok_or(DataError::Port(PortError::Invalid("not a replayed input".into())))?;
        let c = recorded_cutoff(ci.cutoff());
        let previous = ci.previous_cutoff().map(recorded_cutoff);
        Ok(Prepared {
            day,
            kind,
            cutoff: cutoff_of(&c),
            previous_cutoff: previous.as_ref().map(cutoff_of),
            consolidation,
            source: SourceEvidence {
                class: SourceClass::Verified,
                source_text: "replay, worked out again".into(),
                anchor_number: c.number + 1,
                anchor_hash: c.next_hash.0,
                servers: vec![],
            },
            finalized_unix: self.release_time(day),
            finality_raw: false,
            input: Arc::new(CycleData::Recomputed(crate::Past(input))),
        })
    }

    fn block_is_canonical(&self, number: u64, hash: &B32) -> Result<bool, PortError> {
        let last = self.latest_released().ok_or(PortError::Unavailable("no cycle is final yet".into()))?;
        for day in (self.genesis.first_day.saturating_sub(1)..=last).rev() {
            let c = self.cutoff(day)?;
            if c.number == number {
                return Ok(c.hash.0 == *hash);
            }
            if c.number + 1 == number {
                return Ok(c.next_hash.0 == *hash);
            }
        }
        Err(PortError::Unavailable(format!("the replay knows only the cutoff blocks, not block {number}")))
    }

    fn latest_finalized(&self) -> Result<(u64, B32), PortError> {
        let day = self.latest_released().ok_or(PortError::Unavailable("no cycle is final yet".into()))?;
        let c = self.cutoff(day)?;
        Ok((c.number + 1, c.next_hash.0))
    }

    fn history_state(&self) -> HistoryState {
        let through = self.latest_released().and_then(|d| self.cutoff(d).ok()).map(|c| c.number);
        if self.network_history {
            return match self.joined.lock().ok().as_deref().and_then(Option::as_ref) {
                None => HistoryState::AwaitingAgreement,
                Some(j) if !j.confirmed => HistoryState::Imported { day: j.day },
                Some(j) => {
                    HistoryState::Held { kind: HistoryKind::NetworkAgreed, through: through.unwrap_or(j.through) }
                }
            };
        }
        match through {
            Some(through) => HistoryState::Held { kind: HistoryKind::Replay, through },
            None => HistoryState::Empty,
        }
    }

    fn import_agreed(&self, import: AgreedImport) -> Result<(), PortError> {
        if !self.network_history {
            return Err(PortError::Refused("this devnet node replays its own history".into()));
        }
        let (agreed, header) = (&import.agreed, &import.header);
        let day = agreed.cycle_day;
        if header.cycle_day != day {
            return Err(PortError::Invalid(format!(
                "the header is of cycle {}, the agreement of {day}",
                header.cycle_day
            )));
        }
        if header.root(&import.network_id) != agreed.cycle_root {
            return Err(PortError::Invalid("the header's root is not the agreed root".into()));
        }
        // B_M on this node's own chain, as the light client checks it on
        // mainnet: the agreement must be of this chain's cutoff.
        let own = self.cutoff(day)?;
        if (own.number, own.hash.0, own.timestamp)
            != (header.cutoff_number, header.cutoff_hash, header.cutoff_timestamp)
        {
            return Err(PortError::Refused(format!(
                "the agreed cycle {day}'s cutoff block {} is not this node's B_{day} {}",
                header.cutoff_number, own.number
            )));
        }
        let logs = self.anchored_logs(day, agreed.history, &import.bundle)?;
        let held = || -> Result<bool, PortError> {
            let j = self.joined.lock().map_err(|_| PortError::Io("a poisoned lock".into()))?;
            Ok(j.as_ref().is_some_and(|j| j.confirmed))
        };
        if held()? {
            return Err(PortError::Refused("the history is already held".into()));
        }
        let joined = Joined {
            day,
            cycle_root: agreed.cycle_root,
            through: header.cutoff_number,
            logs: Arc::new(logs),
            confirmed: false,
        };
        // Written with no lock held: the status reads the history state
        // every pass, and a recorded bundle is about 130 MB.
        self.keep(&joined, agreed.history, Some(&import.bundle));
        let mut j = self.joined.lock().map_err(|_| PortError::Io("a poisoned lock".into()))?;
        if j.as_ref().is_some_and(|j| j.confirmed) {
            return Err(PortError::Refused("the history is already held".into()));
        }
        *j = Some(joined);
        if let Ok(mut m) = self.inputs.lock() {
            m.clear();
        }
        Ok(())
    }

    fn confirm_agreed(&self, day: u32, reproduced: &B32) -> Result<(), ConfirmError> {
        let mut j = self.joined.lock().map_err(|_| ConfirmError::Store { detail: "a poisoned lock".into() })?;
        let Some(held) = j.as_mut() else {
            return Err(ConfirmError::NoAgreement { detail: "no imported agreement".into() });
        };
        if held.day != day {
            return Err(ConfirmError::OtherCycle { held: held.day, day });
        }
        if held.cycle_root != *reproduced {
            *j = None;
            self.forget();
            if let Ok(mut m) = self.inputs.lock() {
                m.clear();
            }
            return Err(ConfirmError::NotTheAgreedRoot { day });
        }
        if !held.confirmed {
            held.confirmed = true;
            if let Some(history) = self.kept_history() {
                self.keep(held, history, None);
            }
        }
        Ok(())
    }

    fn status(&self) -> DataStatus {
        let anchor = self.latest_finalized().ok();
        let outage = self.latest_released().filter(|d| self.faults.source_outage_days.contains(d));
        let error = outage.map(|d| format!("no answer for cycle {d} (devnet fault source-outage)"));
        DataStatus {
            anchor,
            anchor_unix: self.latest_released().map(|d| self.release_time(d)),
            anchor_block_unix: None,
            failing: None,
            history: self.history_state(),
            servers: vec![
                ServerStatus {
                    name: PRIMARY.into(),
                    role: "execution".into(),
                    state: if error.is_none() { SERVER_OK } else { SERVER_FAILING }.into(),
                    via_tor: false,
                    last_error: error,
                },
                ServerStatus {
                    name: MIRROR.into(),
                    role: "execution".into(),
                    state: SERVER_OK.into(),
                    via_tor: false,
                    last_error: None,
                },
            ],
            class: anchor.map(|_| SourceClass::Verified),
        }
    }

    fn history_page(&self, history: &History, from_leaf: u64, max_leaves: u32) -> Result<(Vec<u8>, bool), PortError> {
        served::check_request(history, from_leaf, max_leaves)?;
        if self.store_serving && !self.network_history {
            return self.page_from_store(history, from_leaf, max_leaves);
        }
        self.pages_of(history)?.page(from_leaf, max_leaves)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::ManualClock;
    use protocol::reports::AgreedHistory;

    const FIRST: u32 = 20_745;

    fn genesis() -> DevnetGenesis {
        DevnetGenesis::parse(&format!(
            r#"
format = 1
name = "replaytest"
epoch_real_unix_ms = 0
first_day = {FIRST}
last_day = {}
cycle_seconds = 120
lead_seconds = 3600
finality_delay_seconds = 900
groups = []
[bundles]
kind = "synthetic"
seed = 6529
[[identities]]
wallets = ["0x1111111111111111111111111111111111111111"]
rank = 1
[[nodes]]
name = "node-0"
listen = "/ip4/127.0.0.1/tcp/47000"
peer_id = "12D3KooWPV73WbhAVvdzHbs8NM2QCbbBQgfX6pUFB2D9FjM7isL3"
ui_bind = "127.0.0.1:46000"
bootstrap = true
"#,
            FIRST + 3
        ))
        .unwrap()
    }

    fn clock_at(day: u32) -> Arc<ManualClock> {
        Arc::new(ManualClock::at(u64::from(day) * 86_400 + 3_600))
    }

    /// The pages of a history, put together as `sync/history`'s client
    /// does: the first starts with the bundle's header, the last ends at its
    /// last leaf, and the trailing hash closes the bundle.
    fn fetch(server: &ReplaySource, h: &History, max: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut leaf = 0u64;
        let mut pages = 0;
        loop {
            let (entries, more) = server.history_page(h, leaf, max).unwrap();
            let mut at = if leaf == 0 { served::BUNDLE_HEADER_LEN } else { 0 };
            while at < entries.len() {
                let len = u32::from_be_bytes(entries[at..at + 4].try_into().unwrap()) as usize;
                at += 4 + len;
                leaf += 1;
            }
            assert_eq!(at, entries.len(), "whole leaves only");
            bytes.extend_from_slice(&entries);
            pages += 1;
            if !more {
                break;
            }
        }
        assert_eq!(leaf, h.count);
        assert!(pages > 1 || u64::from(max) >= h.count);
        let hash = keys::keccak256(&bytes);
        bytes.extend_from_slice(&hash);
        bytes
    }

    /// A late joiner: nothing until the agreement; the agreed cycle from the
    /// bundle (never signable), confirmed by its root; then every later cycle
    /// the bundle's logs and its own blocks, with the replay's roots.
    #[test]
    fn a_late_joiner_takes_the_history_from_a_peers_pages() {
        let day = FIRST + 1;
        let clock = clock_at(FIRST + 3);
        let server = ReplaySource::new(genesis(), clock.clone());
        let joiner = ReplaySource::new(genesis(), clock).with_network_history(true);
        assert_eq!(joiner.history_state(), HistoryState::AwaitingAgreement);
        assert!(matches!(joiner.cycle_input(day), Err(DataError::Waiting(WaitReason::WaitingHistory, _))));

        let served = server.cycle_input(day).unwrap();
        let CycleData::Replay(ci) = served.input.as_ref() else { panic!("a replay") };
        let h = history_of(ci.history());
        let bundle = fetch(&server, &h, 7);
        assert!(HistoryBundle::decode(&bundle).is_ok());

        let net = genesis().network().unwrap();
        let none = crate::faults::Perturb::None;
        let header = crate::dual::dual_run(ci, day, &net.network_id, net.sinks(), none, None).unwrap().core.header;
        let root = header.root(&net.network_id);
        let agreed = AgreedHistory {
            cycle_day: day,
            cycle_root: root,
            roster_root: [0; 32],
            history: h,
            peers_agreed: 2,
            peers_asked: 2,
        };
        // A bundle with one leaf changed does not hash to the agreed history.
        let mut bad = HistoryBundle::decode(&bundle).unwrap();
        bad.logs[0].log_index += 1_000;
        let nid = net.network_id;
        let bad_import = AgreedImport { agreed, header: header.clone(), bundle: bad.encode(), network_id: nid };
        assert!(matches!(joiner.import_agreed(bad_import), Err(PortError::Refused(_))));
        joiner.import_agreed(AgreedImport { agreed, header: header.clone(), bundle, network_id: nid }).unwrap();
        assert_eq!(joiner.history_state(), HistoryState::Imported { day });

        let m = joiner.cycle_input(day).unwrap();
        assert!(matches!(m.input.as_ref(), CycleData::ReplayAgreedBundle(_)));
        assert_eq!(m.kind, HistoryKind::NetworkAgreed);
        assert!(matches!(joiner.cycle_input(day + 1), Err(DataError::Waiting(WaitReason::WaitingHistory, _))));
        assert!(matches!(joiner.cycle_input(day - 1), Err(DataError::Waiting(WaitReason::WaitingHistory, _))));
        assert!(joiner.confirm_agreed(day, &[9; 32]).is_err(), "another root drops the bundle");
        assert_eq!(joiner.history_state(), HistoryState::AwaitingAgreement);

        let bundle = fetch(&server, &h, 8_192);
        let agreed = AgreedHistory {
            cycle_day: day,
            cycle_root: root,
            roster_root: [0; 32],
            history: h,
            peers_agreed: 2,
            peers_asked: 2,
        };
        joiner.import_agreed(AgreedImport { agreed, header, bundle, network_id: net.network_id }).unwrap();
        joiner.confirm_agreed(day, &root).unwrap();
        assert!(matches!(joiner.history_state(), HistoryState::Held { kind: HistoryKind::NetworkAgreed, .. }));

        // The next cycle: the bundle, then the joiner's own blocks; the same
        // input, so the same root, as the replay's.
        let next = joiner.cycle_input(day + 1).unwrap();
        let CycleData::ReplayNetworkAgreed(ji) = next.input.as_ref() else { panic!("network agreed") };
        let theirs = server.cycle_input(day + 1).unwrap();
        let CycleData::Replay(si) = theirs.input.as_ref() else { panic!("a replay") };
        assert_eq!(ji.history(), si.history());
        let a = crate::dual::dual_run(ji, day + 1, &net.network_id, net.sinks(), none, None).unwrap().core.header;
        let b = crate::dual::dual_run(si, day + 1, &net.network_id, net.sinks(), none, None).unwrap().core.header;
        assert_eq!(a.root(&net.network_id), b.root(&net.network_id));
        // The joiner serves the history it now holds too.
        let again = fetch(&joiner, &history_of(ji.history()), 8_192);
        assert_eq!(HistoryBundle::decode(&again).unwrap().logs, ji.raw_logs());
    }

    /// D168 on a devnet: a node that joins after the switch takes chain 2's
    /// agreement, whose root commits to chain 2's NETWORK_ID (rc.11 checked
    /// it against chain 1's and refused it); chain 1's is still taken.
    #[test]
    fn a_joiner_takes_the_history_on_either_chain() {
        let day = FIRST + 1;
        let clock = clock_at(FIRST + 3);
        let server = ReplaySource::new(genesis(), clock.clone());
        let one = genesis().network().unwrap();
        let two = one.clone().switching_at(day).next_chain().unwrap();
        for net in [one, two] {
            let joiner = ReplaySource::new(genesis(), clock.clone()).with_network_history(true);
            let (import, root) = agreed_import_on(&server, day, &net);
            joiner.import_agreed(import).unwrap_or_else(|e| panic!("chain {}: {e}", net.chain));
            joiner.confirm_agreed(day, &root).unwrap();
            assert!(matches!(joiner.history_state(), HistoryState::Held { kind: HistoryKind::NetworkAgreed, .. }));
        }
    }

    /// What a joiner imports for `day`, served by `server`, and its root.
    fn agreed_import(server: &ReplaySource, day: u32) -> (AgreedImport, B32) {
        agreed_import_on(server, day, &genesis().network().unwrap())
    }

    /// What a joiner on the chain `net` imports for `day`, served by
    /// `server`, and its root.
    fn agreed_import_on(server: &ReplaySource, day: u32, net: &node_api::NetworkParams) -> (AgreedImport, B32) {
        let served = server.cycle_input(day).unwrap();
        let CycleData::Replay(ci) = served.input.as_ref() else { panic!("a replay") };
        let h = history_of(ci.history());
        let header = crate::dual::dual_run(ci, day, &net.network_id, net.sinks(), crate::faults::Perturb::None, None)
            .unwrap()
            .core
            .header;
        let root = header.root(&net.network_id);
        let agreed = AgreedHistory {
            cycle_day: day,
            cycle_root: root,
            roster_root: [0; 32],
            history: h,
            peers_agreed: 2,
            peers_asked: 2,
        };
        (AgreedImport { agreed, header, bundle: fetch(server, &h, 8_192), network_id: net.network_id }, root)
    }

    fn state_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("replay-kept-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// Round 2: a devnet joiner took the whole history from peers again after
    /// every restart (about 130 MB on recorded cycles), and showed "rebuilding
    /// day one" for days it had signed. The history it took is kept, and a
    /// restart holds it again: checked, confirmed or not, without a peer.
    #[test]
    fn a_late_joiner_keeps_the_history_it_took_across_restarts() {
        let day = FIRST + 1;
        let clock = clock_at(FIRST + 3);
        let server = ReplaySource::new(genesis(), clock.clone());
        let dir = state_dir("restart");
        let joiner = || ReplaySource::new(genesis(), clock.clone()).with_network_history(true).with_state_dir(&dir);

        let first = joiner();
        first.start().unwrap();
        assert_eq!(first.history_state(), HistoryState::AwaitingAgreement, "nothing kept yet");
        let (import, root) = agreed_import(&server, day);
        first.import_agreed(import).unwrap();
        assert!(dir.join(AGREED_FILE).exists() && dir.join(AGREED_BUNDLE_FILE).exists());

        // Restarted before the agreed root was reproduced: the agreement is
        // held again, still to reproduce.
        let second = joiner();
        assert_eq!(second.history_state(), HistoryState::AwaitingAgreement, "before start");
        second.start().unwrap();
        assert_eq!(second.history_state(), HistoryState::Imported { day });
        assert!(matches!(second.cycle_input(day).unwrap().input.as_ref(), CycleData::ReplayAgreedBundle(_)));
        second.confirm_agreed(day, &root).unwrap();

        // Restarted after: the history is held, and the next cycle is the
        // replay's own, with no peer asked.
        let third = joiner();
        third.start().unwrap();
        assert!(matches!(third.history_state(), HistoryState::Held { kind: HistoryKind::NetworkAgreed, .. }));
        let next = third.cycle_input(day + 1).unwrap();
        let CycleData::ReplayNetworkAgreed(ji) = next.input.as_ref() else { panic!("network agreed") };
        let theirs = server.cycle_input(day + 1).unwrap();
        let CycleData::Replay(si) = theirs.input.as_ref() else { panic!("a replay") };
        assert_eq!(ji.history(), si.history());

        // A kept bundle that no longer checks is forgotten: the node takes
        // the history from peers again.
        let mut b = std::fs::read(dir.join(AGREED_BUNDLE_FILE)).unwrap();
        let n = b.len();
        b[n / 2] ^= 1;
        std::fs::write(dir.join(AGREED_BUNDLE_FILE), b).unwrap();
        let fourth = joiner();
        fourth.start().unwrap();
        assert_eq!(fourth.history_state(), HistoryState::AwaitingAgreement);
        assert!(!dir.join(AGREED_FILE).exists() && !dir.join(AGREED_BUNDLE_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A bundle whose root did not reproduce is dropped from the disk too.
    #[test]
    fn a_dropped_bundle_is_not_kept() {
        let day = FIRST + 1;
        let clock = clock_at(FIRST + 3);
        let server = ReplaySource::new(genesis(), clock.clone());
        let dir = state_dir("dropped");
        let joiner = ReplaySource::new(genesis(), clock.clone()).with_network_history(true).with_state_dir(&dir);
        joiner.start().unwrap();
        let (import, _) = agreed_import(&server, day);
        joiner.import_agreed(import).unwrap();
        assert!(joiner.confirm_agreed(day, &[9; 32]).is_err());
        assert!(!dir.join(AGREED_FILE).exists() && !dir.join(AGREED_BUNDLE_FILE).exists());
        let again = ReplaySource::new(genesis(), clock).with_network_history(true).with_state_dir(&dir);
        again.start().unwrap();
        assert_eq!(again.history_state(), HistoryState::AwaitingAgreement);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// S17's node: `serve_history_from_store` keeps the replayed history in
    /// a store of the mainnet format and serves `sync/history` from it
    /// through the code mainnet's source serves with. A late joiner takes
    /// the history from those pages and reproduces the agreed root; a
    /// restart opens the same store; a store of another chain is replaced.
    #[test]
    fn a_node_serving_from_its_store_serves_the_mainnet_way() {
        let day = FIRST + 1;
        let clock = clock_at(FIRST + 3);
        let dir = state_dir("store-serving");
        let faults = DevnetFaults { serve_history_from_store: true, ..Default::default() };
        let server = || ReplaySource::new(genesis(), clock.clone()).with_faults(faults.clone()).with_state_dir(&dir);
        let s = server();
        s.start().unwrap();
        let served = s.cycle_input(day).unwrap();
        let CycleData::Replay(ci) = served.input.as_ref() else { panic!("a replay") };
        let h = history_of(ci.history());
        // Nothing to serve before the first poll writes the store.
        assert!(matches!(s.history_page(&h, 0, 8_192), Err(PortError::Refused(_))));
        s.poll(0).unwrap();
        let commits = {
            let k = s.kept.lock().unwrap();
            let store = k.store.as_ref().unwrap();
            assert_eq!(store.first_block(), Some(eth::contracts::HISTORY_START));
            assert_eq!(k.written.len(), 5, "cycles {}-{}, a segment each", FIRST - 1, FIRST + 3);
            assert_eq!(
                store.log_count(),
                s.cycle_input(FIRST + 3)
                    .map(|p| {
                        let CycleData::Replay(i) = p.input.as_ref() else { panic!() };
                        i.raw_logs().len() as u64
                    })
                    .unwrap()
            );
            store.commits().len()
        };
        assert!(dir.join(STORE_DIR).join("ingest.log").exists());
        let bundle = fetch(&s, &h, 8_192);
        let b = HistoryBundle::decode(&bundle).unwrap();
        assert_eq!(b.logs, ci.raw_logs());
        assert_eq!((b.through, b.through_hash), (ci.cutoff().number(), ci.cutoff().hash()));
        assert_eq!(s.served.held().map(|(x, d, _)| (x, d)), Some((h, day)), "served by the store's code");
        assert!(s.pages.lock().unwrap().is_none(), "and not from memory");
        assert!(matches!(s.history_page(&History { root: [7; 32], ..h }, 0, 1), Err(PortError::Refused(_))));

        // A late joiner takes those pages against the agreed root.
        let joiner = ReplaySource::new(genesis(), clock.clone()).with_network_history(true);
        let net = genesis().network().unwrap();
        let header = crate::dual::dual_run(ci, day, &net.network_id, net.sinks(), crate::faults::Perturb::None, None)
            .unwrap()
            .core
            .header;
        let root = header.root(&net.network_id);
        let agreed = AgreedHistory {
            cycle_day: day,
            cycle_root: root,
            roster_root: [0; 32],
            history: h,
            peers_agreed: 2,
            peers_asked: 2,
        };
        joiner.import_agreed(AgreedImport { agreed, header, bundle, network_id: net.network_id }).unwrap();
        let m = joiner.cycle_input(day).unwrap();
        let CycleData::ReplayAgreedBundle(mi) = m.input.as_ref() else { panic!("the agreed bundle") };
        let again =
            crate::dual::dual_run(mi, day, &net.network_id, net.sinks(), crate::faults::Perturb::None, None).unwrap();
        assert_eq!(again.core.header.root(&net.network_id), root, "the agreed root reproduced");
        joiner.confirm_agreed(day, &root).unwrap();
        drop(s);

        // Restarted: the same store, nothing written again.
        let s = server();
        s.start().unwrap();
        s.poll(0).unwrap();
        assert_eq!(s.kept.lock().unwrap().store.as_ref().unwrap().commits().len(), commits);
        assert_eq!(HistoryBundle::decode(&fetch(&s, &h, 8_192)).unwrap().logs, ci.raw_logs());
        drop(s);

        // A store this replay did not write (another seed) is replaced.
        let other = DevnetGenesis::parse(&genesis().to_toml().replace("seed = 6529", "seed = 7")).unwrap();
        let o = ReplaySource::new(other, clock).with_faults(faults).with_state_dir(&dir);
        o.poll(0).unwrap();
        let k = o.kept.lock().unwrap();
        assert_eq!(k.written.len(), 5);
        assert!(k.error.is_none(), "{:?}", k.error);
        drop(k);
        drop(o);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_replay_node_refuses_an_import_and_unknown_histories() {
        let s = ReplaySource::new(genesis(), clock_at(FIRST + 2));
        assert!(s.history_page(&History { root: [7; 32], count: 3 }, 0, 10).is_err());
        assert!(matches!(s.history_state(), HistoryState::Held { kind: HistoryKind::Replay, .. }));
    }

    #[test]
    fn an_outage_day_comes_from_the_mirror() {
        let faults = DevnetFaults { source_outage_days: vec![FIRST + 1], ..Default::default() };
        let s = ReplaySource::new(genesis(), clock_at(FIRST + 1)).with_faults(faults);
        let p = s.cycle_input(FIRST).unwrap();
        assert_eq!(p.source.servers, vec![PRIMARY.to_string()]);
        let p = s.cycle_input(FIRST + 1).unwrap();
        assert_eq!(p.source.servers, vec![MIRROR.to_string()]);
        let st = s.status();
        assert!(
            !st.servers[0].healthy() && st.servers[0].last_error.is_some(),
            "the first server is down: {:?}",
            st.servers
        );
        assert!(st.servers[1].healthy());
        // The same input either way.
        let plain = ReplaySource::new(genesis(), clock_at(FIRST + 1));
        let a = plain.cycle_input(FIRST + 1).unwrap();
        let (CycleData::Replay(x), CycleData::Replay(y)) = (a.input.as_ref(), p.input.as_ref()) else { panic!() };
        assert_eq!(x.history(), y.history());
        assert_eq!(x.floors_hash(), y.floors_hash());
    }

    /// A replayed cycle once more for the chain: no clock read (asked
    /// before the day is final here), only as the kind it replays as, and
    /// worked out again to the cycle the daily path computed, its
    /// delegation events kept, with nothing to sign.
    #[test]
    fn a_past_replayed_cycle_is_worked_out_again_to_the_daily_paths_cycle() {
        use node_api::ports::{Compute, ComputeOutcome};
        let day = FIRST + 1;
        let early = ReplaySource::new(genesis(), clock_at(FIRST));
        assert!(early.cycle_input(day).is_err(), "not final yet for the daily path");
        let past = early.past_input(day, HistoryKind::Replay).expect("no clock read");
        assert!(matches!(
            early.past_input(day, HistoryKind::FullCheck),
            Err(DataError::Port(PortError::Refused(why))) if why.contains("replays as")
        ));
        assert!(matches!(
            early.past_input(FIRST + 1_000, HistoryKind::Replay),
            Err(DataError::Port(PortError::Refused(_)))
        ));
        let net = genesis().network().unwrap();
        let again = crate::recompute(&past, &net).expect("worked out again");
        let ctx = node_api::ports::ComputeContext { network: net.clone(), faults: Default::default(), python: None };
        let live = ReplaySource::new(genesis(), clock_at(FIRST + 3)).cycle_input(day).unwrap();
        let ComputeOutcome::Computed(daily) = crate::DualCompute.compute(&live, &ctx) else { panic!("computed") };
        assert_eq!(again.cycle_root, daily.cycle.cycle_root);
        assert_eq!((again.history.root, again.history.count), (daily.cycle.history.root, daily.cycle.history.count));
        assert_eq!(again.header, daily.cycle.header);
        assert_eq!(again.prev_history, daily.cycle.prev_history);
        assert_eq!(again.diagnostics, daily.cycle.diagnostics, "B_(N-1) and the logs as the daily path had them");
        assert_eq!(
            format!("{:?}", again.records.delegation_events.as_deref()),
            format!("{:?}", daily.cycle.records.delegation_events.as_deref()),
            "the chain's delegation events, as the daily path kept them"
        );
        assert_eq!(crate::DualCompute.recompute(&past, &ctx).map(|c| c.cycle_root), Ok(again.cycle_root));
        // Never signable: the daily path's compute gives a past input no
        // result, and recompute takes nothing but a past input.
        assert!(matches!(crate::DualCompute.compute(&past, &ctx), ComputeOutcome::NoResult(..)));
        assert!(crate::recompute(&live, &net).unwrap_err().contains("daily path's"));
        // Programs that disagree give no day.
        let split = crate::recompute_with(&past, &net, crate::faults::Perturb::ProgramB).unwrap_err();
        assert!(split.contains("different results"), "{split}");
        // Only on the network that counts the day.
        let other = node_api::NetworkParams::mainnet_2();
        assert!(crate::recompute(&past, &other).unwrap_err().contains("isn't"));
    }

    /// rc.25: `[devnet] eth_horizon_ms` at the start of day H. Cycle H's
    /// B_N + 1 is stamped t_H (the synthetic chain's), at the horizon, so
    /// the replay serves cycles up to H - 1 and none from H on, to the daily
    /// path or to the chain's backfill, as a mainnet build reads no block at
    /// or past its horizon and so can't confirm day H's cutoff (eth's
    /// `the_day_whose_cutoff_is_at_the_horizon_does_not_complete`). The
    /// cycles it serves are the replay's own.
    #[test]
    fn no_cycle_at_or_past_the_eth_horizon_is_served() {
        let h = FIRST + 2;
        let t_h_ms = u64::from(h) * 86_400_000;
        assert_eq!(ReplaySource::new(genesis(), clock_at(h)).cutoff(h).unwrap().next_timestamp * 1_000, t_h_ms);
        let clock = clock_at(FIRST + 3);
        let s = ReplaySource::new(genesis(), clock.clone()).with_eth_horizon_ms(Some(t_h_ms));
        assert_eq!(s.eth_horizon_ms(), Some(t_h_ms));
        // The cycle just before the horizon: served, as without one.
        let before = s.cycle_input(h - 1).expect("cycle H - 1 is served");
        let plain = ReplaySource::new(genesis(), clock.clone()).cycle_input(h - 1).unwrap();
        let (CycleData::Replay(a), CycleData::Replay(b)) = (before.input.as_ref(), plain.input.as_ref()) else {
            panic!("replays")
        };
        assert_eq!((a.history(), a.floors_hash()), (b.history(), b.floors_hash()));
        assert!(s.past_input(h - 1, HistoryKind::Replay).is_ok());
        // H and after: a wait for the source that says why, never an input.
        for d in [h, h + 1] {
            let e = s.cycle_input(d).expect_err("not served");
            assert!(
                matches!(&e, DataError::Waiting(WaitReason::WaitingSource, why) if why.contains("eth_horizon_ms")),
                "cycle {d}: {e:?}"
            );
            let e = s.past_input(d, HistoryKind::Replay).expect_err("not worked out again");
            assert!(matches!(e, DataError::Waiting(WaitReason::WaitingSource, _)), "cycle {d}: {e:?}");
        }
        // Before B_H + 1 is final the wait is finality's, as on mainnet.
        let early = ReplaySource::new(genesis(), Arc::new(ManualClock::at(u64::from(h) * 86_400 + 60)))
            .with_eth_horizon_ms(Some(t_h_ms));
        let e = early.cycle_input(h).expect_err("not final yet");
        assert!(matches!(e, DataError::Waiting(WaitReason::WaitingFinality, _)), "{e:?}");
        // A millisecond later the horizon is after B_H + 1's stamp: cycle H
        // is served and H + 1 is not.
        let later = ReplaySource::new(genesis(), clock).with_eth_horizon_ms(Some(t_h_ms + 1));
        assert!(later.cycle_input(h).is_ok());
        assert!(later.past_input(h, HistoryKind::Replay).is_ok());
        assert!(later.cycle_input(h + 1).is_err());
    }

    /// Absent, the horizon changes nothing; off a devnet (mainnet's kind, or
    /// either of mainnet's NETWORK_IDs) it is never honoured, whatever is set.
    #[test]
    fn the_eth_horizon_does_nothing_absent_or_off_a_devnet() {
        let none = ReplaySource::new(genesis(), clock_at(FIRST + 3)).with_eth_horizon_ms(None);
        assert_eq!(none.eth_horizon_ms(), None);
        for d in FIRST..=FIRST + 3 {
            assert!(none.cycle_input(d).is_ok(), "cycle {d}");
        }
        assert!(none.past_input(FIRST + 3, HistoryKind::Replay).is_ok());

        let devnet = genesis().network().unwrap();
        assert_eq!(devnet_eth_horizon(&devnet, Some(1)), Some(1));
        assert_eq!(devnet_eth_horizon(&devnet, None), None);
        for net in [NetworkParams::mainnet(), NetworkParams::mainnet_2()] {
            assert_eq!(devnet_eth_horizon(&net, Some(1)), None, "{}", net.chain_id);
        }
        let mut mainnet_id = devnet.clone();
        mainnet_id.network_id = NetworkParams::mainnet().network_id;
        assert_eq!(devnet_eth_horizon(&mainnet_id, Some(1)), None, "a devnet with mainnet's NETWORK_ID");
        let mut mainnet_kind = devnet;
        mainnet_kind.kind = NetworkKind::Mainnet;
        assert_eq!(devnet_eth_horizon(&mainnet_kind, Some(1)), None, "mainnet's kind");
    }
}
