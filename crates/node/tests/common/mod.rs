//! A deterministic in-process network of nodes (ARCHITECTURE.md §13's
//! scenarios, without processes or sockets).
//!
//! - **Time** is one `ManualClock` all nodes share; the harness moves it.
//! - **The network** is a bus: a node's publish is queued, and the harness
//!   delivers queued messages between ticks, through each receiver's own
//!   `InboundValidator`, flooding what it accepts to its links (gossip's
//!   forwarding). Sync requests call the peer's `SyncServer` directly.
//!   Links can be cut and joined (partitions); a node can be stopped and a
//!   new one started over the same data directory (crashes).
//! - **Ethereum** is [`SimSource`]: B_N + 1 final at `t_N + 15 min`, unless a
//!   fault withholds it; every block canonical.
//! - **Compute** is [`SimCompute`]: a header per cycle from the day (a
//!   fault perturbs it: another root), the identities' fixed TDH as the
//!   next cycle's weights, the dual run agreed unless a fault says
//!   otherwise, and the gate's `SignableRoot::devnet_replay`.
//!
//! Every wallet and key is generated from a label: no real address.

#![allow(dead_code)]

use keys::bls::SecretKey;
use keys::digests::SourceClass;
use keys::{eip712, keccak256, Address, B32};
use node::{FileStore, KeystoreSigner, Node, NodeParams, Ports};
use node_api::ports::{
    AgreedImport, Compute, ComputeContext, ComputeOutcome, Computed, DataError, DataSource, DataStatus, HistoryState,
    InboundValidator, NetEvent, NetStatus, Network, PeerRef, Prepared, SyncServer, TopicKind, Verdict,
};
use node_api::status::CycleRecord;
use node_api::sync::{SyncAnswer, SyncRequest};
use node_api::types::{
    ComputedCycle, ComputedRecords, Cutoff, CycleHeader, DualRunReport, HistoryKind, IdentityWeights, SourceEvidence,
    WaitReason,
};
use node_api::{Clock, Config, DataDir, ManualClock, NetworkParams, PortError, SignableRoot};
use protocol::ce::TopLevel;
use protocol::messages::implementations::{PROGRAM_B, RUST_CORE};
use protocol::messages::{boundary, Diagnostics, DualRun, Grant, GrantKey, History, Message, NotSignedReason};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The first cycle the simulations sign: 2026-10-14.
pub const D0: u32 = 20_740;

/// B_N's number in the simulation.
pub fn cutoff_number(day: u32) -> u64 {
    1_000_000 + u64::from(day) * 7_200
}

fn block_hash(n: u64) -> B32 {
    keccak256(format!("sim block {n}").as_bytes())
}

// ----------------------------------------------------------------- source

/// What a simulated cycle's input is.
#[derive(Debug)]
pub struct SimInput {
    pub day: u32,
}

/// [`SimSource::first_seen`]: day, `(stamp, raw)`.
pub type FirstSeen = Arc<Mutex<BTreeMap<u32, (u64, bool)>>>;

/// When B_N + 1 is stamped seen final by `clock`: the time it vouches for,
/// or its own reading, raw.
fn stamp(clock: &dyn Clock) -> (u64, bool) {
    match clock.stamp_now() {
        Some(t) => (t, false),
        None => (clock.now(), true),
    }
}

/// A joining source's history: `(agreed day, confirmed)` once a bundle is
/// imported.
pub type Joined = Arc<Mutex<Option<(u32, bool)>>>;

/// Ethereum, simulated.
pub struct SimSource {
    clock: Arc<dyn Clock>,
    withhold: Vec<u32>,
    pub finality_delay: u64,
    /// `finalized_unix` is when this node first saw B_N + 1 final (as
    /// `EthSource` stamps it), not when the chain finalized it.
    pub observe: bool,
    /// Days whose blocks stalled: B_N + 1 is stamped at `t_N + 19 h`, and
    /// final [`SimSource::finality_delay`] after that.
    pub stalled: Vec<u32>,
    /// A joining node (D130): no history until a bundle is imported and
    /// the agreed cycle's root confirmed. `(agreed day, confirmed)`, kept
    /// across restarts of the node (as `EthSource` keeps its store and
    /// `agreement-pending.json`).
    joining: Option<Joined>,
    /// The next confirmation finds another root than the agreed one: the
    /// bundle is dropped (as `EthSource` and the replay do).
    pub mismatch_once: Arc<std::sync::atomic::AtomicBool>,
    /// What an earlier run kept on disk, taken back at `start` (as the
    /// replay reads `devnet-agreed-history.json`).
    pub kept: Joined,
    /// While set, the light client has no finalized anchor yet: no final
    /// block to name, and no block can be checked (B132, B135).
    pub unanchored: Arc<std::sync::atomic::AtomicBool>,
    /// Run at the start of each poll: a test's beacon heads for the node's
    /// clock, as `EthSource` feeds it.
    pub on_poll: Option<OnPoll>,
    /// When set, the chain's own time: B_N + 1 is final by it, and the
    /// node first sees it final at the first poll after that, stamped by
    /// the node's clock, as `EthSource::note_finality` does, whatever the
    /// days' time does meanwhile. (Otherwise the node's clock says when it
    /// is final, at the input's own ask.)
    pub chain: Option<Arc<ManualClock>>,
    /// The days whose B_N + 1 a poll saw final: the time the node's clock
    /// vouched for then ([`Clock::stamp_now`]), and whether it was the
    /// clock's own reading because nothing vouched (raw). Kept across a
    /// restart, as `EthSource` keeps its stamps on disk.
    pub first_seen: FirstSeen,
    /// While set, the input waits for the source (as a floor read that
    /// fails would), though B_N + 1 is final and stamped: a test's gap
    /// between the stamp and the input.
    pub hold_input: Arc<std::sync::atomic::AtomicBool>,
    /// The Ethereum fork horizon in force, as `EthSource` reads by it: a
    /// day whose B_N + 1 is stamped at or after it waits for finality.
    /// `None`: no horizon (a devnet's own Ethereum).
    pub horizon: Option<node_api::EthHorizon>,
    /// Run at each check of a block (`block_is_canonical`, a submitted
    /// grant's reference block): a test's way to hold a submission there.
    pub on_check: Option<OnPoll>,
    /// [`DataSource::trouble`]'s answer, set by a test.
    pub trouble: Arc<Mutex<Option<String>>>,
    /// While set, each poll fails with this error, as a check that failed
    /// for a reason waiting doesn't fix (a test's).
    pub fail_poll: Arc<Mutex<Option<String>>>,
    /// Since when the polls have failed in a row.
    pub failing_since: Arc<Mutex<Option<u64>>>,
    /// Each day's consolidation source (P26 §6.0), as `EthSource` asks the
    /// 6529 chain's identity switch: the events up to B_N without one.
    pub consolidations: Option<Arc<dyn node_api::ports::Consolidations>>,
}

/// [`SimSource::on_poll`].
pub type OnPoll = Arc<dyn Fn() + Send + Sync>;

/// The bundle a history's leaves would make, in the simulation.
pub fn sim_bundle(h: &History) -> Vec<u8> {
    let mut b = b"sim bundle ".to_vec();
    b.extend_from_slice(&h.root);
    b.extend_from_slice(&h.count.to_be_bytes());
    b
}

impl SimSource {
    /// The poll's answer, without its feed.
    fn answer(&self, now: u64) -> Result<DataStatus, PortError> {
        self.anchored()?;
        let n = cutoff_number((now / 86_400) as u32);
        Ok(DataStatus {
            anchor: Some((n, block_hash(n))),
            anchor_unix: Some(now.saturating_sub(900)),
            anchor_block_unix: Some(now.saturating_sub(1_200)),
            history: HistoryState::Held { kind: HistoryKind::Replay, through: n },
            servers: vec![node_api::ports::ServerStatus {
                name: "sim".into(),
                role: "execution".into(),
                state: node_api::status::SERVER_OK.into(),
                via_tor: false,
                last_error: None,
            }],
            class: Some(SourceClass::Verified),
            ..DataStatus::default()
        })
    }

    pub fn new(clock: Arc<dyn Clock>, withhold: Vec<u32>) -> Self {
        SimSource {
            clock,
            withhold,
            finality_delay: 900,
            observe: false,
            stalled: vec![],
            joining: None,
            mismatch_once: Arc::default(),
            kept: Arc::default(),
            unanchored: Arc::default(),
            on_poll: None,
            chain: None,
            first_seen: Arc::default(),
            hold_input: Arc::default(),
            horizon: None,
            on_check: None,
            trouble: Arc::default(),
            fail_poll: Arc::default(),
            failing_since: Arc::default(),
            consolidations: None,
        }
    }

    pub fn joining(clock: Arc<dyn Clock>, held: Joined) -> Self {
        SimSource {
            clock,
            withhold: vec![],
            finality_delay: 900,
            observe: false,
            stalled: vec![],
            joining: Some(held),
            mismatch_once: Arc::default(),
            kept: Arc::default(),
            unanchored: Arc::default(),
            on_poll: None,
            chain: None,
            first_seen: Arc::default(),
            hold_input: Arc::default(),
            horizon: None,
            on_check: None,
            trouble: Arc::default(),
            fail_poll: Arc::default(),
            failing_since: Arc::default(),
            consolidations: None,
        }
    }

    fn anchored(&self) -> Result<(), PortError> {
        if self.unanchored.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(PortError::Unavailable("no finalized anchor yet".into()));
        }
        Ok(())
    }

    fn held_from(&self) -> Result<Option<u32>, String> {
        match &self.joining {
            None => Ok(None),
            Some(m) => match *m.lock().unwrap() {
                None => Err("no history yet".into()),
                Some((d, _)) => Ok(Some(d)),
            },
        }
    }

    fn final_at(&self, day: u32) -> u64 {
        if self.stalled.contains(&day) {
            return stalled_next_timestamp(day) + self.finality_delay;
        }
        boundary(day) + if self.withhold.contains(&day) { 20 * 3600 } else { self.finality_delay }
    }

    fn cutoff_of(&self, day: u32) -> Cutoff {
        let mut c = cutoff(day);
        if self.stalled.contains(&day) {
            c.next_timestamp = stalled_next_timestamp(day);
        }
        c
    }
}

/// B_N + 1's stamp on a day whose blocks stalled: `t_N + 19 h`.
pub fn stalled_next_timestamp(day: u32) -> u64 {
    boundary(day) + 19 * 3600
}

pub fn cutoff(day: u32) -> Cutoff {
    let n = cutoff_number(day);
    Cutoff {
        day,
        number: n,
        hash: block_hash(n),
        timestamp: boundary(day) - 1,
        next_hash: block_hash(n + 1),
        next_timestamp: boundary(day) + 11,
    }
}

impl DataSource for SimSource {
    type Input = SimInput;

    fn start(&self) -> Result<(), PortError> {
        if let (Some(m), Some(kept)) = (&self.joining, self.kept.lock().unwrap().take()) {
            *m.lock().unwrap() = Some(kept);
        }
        Ok(())
    }

    fn poll(&self, now: u64) -> Result<DataStatus, PortError> {
        if let Some(feed) = &self.on_poll {
            feed();
        }
        if let Some(why) = self.fail_poll.lock().unwrap().clone() {
            self.failing_since.lock().unwrap().get_or_insert(now);
            return Err(PortError::Invalid(why));
        }
        *self.failing_since.lock().unwrap() = None;
        if let Some(chain) = &self.chain {
            let today = (chain.now() / 86_400) as u32;
            let mut seen = self.first_seen.lock().unwrap();
            for day in today.saturating_sub(1)..=today {
                if chain.now() >= self.final_at(day) {
                    seen.entry(day).or_insert_with(|| stamp(self.clock.as_ref()));
                }
            }
        }
        self.answer(now)
    }

    fn status(&self) -> DataStatus {
        // What it holds now: no final block while it has none; while its
        // polls fail, since when, as `EthSource` says it.
        let mut st = self.answer(self.clock.now()).unwrap_or_default();
        st.failing = self.failing_since.lock().unwrap().map(|t| (t, "a check that failed".to_string()));
        st
    }

    fn trouble(&self) -> Option<String> {
        self.trouble.lock().unwrap().clone()
    }

    /// A store in trouble is not open, as the real source's.
    fn store_ready(&self) -> bool {
        self.trouble.lock().unwrap().is_none()
    }

    fn cycle_input(&self, day: u32) -> Result<Prepared<SimInput>, DataError> {
        match self.held_from() {
            Err(e) => return Err(DataError::Waiting(WaitReason::WaitingHistory, e)),
            Ok(Some(m)) if day < m => {
                return Err(DataError::Waiting(WaitReason::WaitingHistory, format!("history from {m}")))
            }
            _ => {}
        }
        if self.hold_input.load(Ordering::SeqCst) {
            return Err(DataError::Waiting(WaitReason::WaitingSource, "the test holds the input".into()));
        }
        if self.horizon.as_ref().is_some_and(|h| self.cutoff_of(day).next_timestamp >= h.at(self.clock.now())) {
            return Err(DataError::Waiting(WaitReason::WaitingFinality, format!("B_{day} + 1 is past the horizon")));
        }
        let at = self.final_at(day);
        let final_now = match &self.chain {
            Some(chain) => chain.now() >= at,
            None => self.clock.now() >= at,
        };
        if !final_now {
            return Err(DataError::Waiting(WaitReason::WaitingFinality, format!("B_{day} + 1 not final")));
        }
        let seen = self
            .chain
            .as_ref()
            .map(|_| *self.first_seen.lock().unwrap().entry(day).or_insert_with(|| stamp(self.clock.as_ref())));
        let observed = (seen.is_none() && self.observe).then(|| stamp(self.clock.as_ref()));
        let consolidation = match &self.consolidations {
            None => Default::default(),
            Some(p) => p.source_of(day).map_err(|why| DataError::Waiting(WaitReason::WaitingSource, why))?,
        };
        Ok(Prepared {
            day,
            input: Arc::new(SimInput { day }),
            kind: HistoryKind::Replay,
            cutoff: self.cutoff_of(day),
            previous_cutoff: Some(self.cutoff_of(day - 1)),
            source: SourceEvidence {
                class: SourceClass::Verified,
                source_text: "replay".into(),
                anchor_number: cutoff_number(day) + 64,
                anchor_hash: block_hash(cutoff_number(day) + 64),
                servers: vec!["sim".into()],
            },
            finalized_unix: seen.or(observed).map_or(at, |(t, _)| t),
            finality_raw: seen.or(observed).is_some_and(|(_, raw)| raw),
            consolidation,
        })
    }

    fn block_is_canonical(&self, _number: u64, _hash: &B32) -> Result<bool, PortError> {
        if let Some(f) = &self.on_check {
            f();
        }
        self.anchored()?;
        Ok(true)
    }

    fn latest_finalized(&self) -> Result<(u64, B32), PortError> {
        self.anchored()?;
        let n = cutoff_number((self.clock.now() / 86_400) as u32) + 100;
        Ok((n, block_hash(n)))
    }

    fn history_state(&self) -> HistoryState {
        match &self.joining {
            Some(m) => match *m.lock().unwrap() {
                None => HistoryState::Empty,
                Some((d, false)) => HistoryState::Imported { day: d },
                Some((_, true)) => HistoryState::Held { kind: HistoryKind::NetworkAgreed, through: 0 },
            },
            None => HistoryState::Held { kind: HistoryKind::Replay, through: 0 },
        }
    }

    fn check_history_bundle(&self, history: &History, _: &CycleHeader, bytes: &[u8]) -> Result<(), PortError> {
        if bytes != sim_bundle(history) {
            return Err(PortError::Invalid("the bundle's leaves do not hash to the agreed history".into()));
        }
        Ok(())
    }

    fn import_agreed(&self, import: AgreedImport) -> Result<(), PortError> {
        let Some(m) = &self.joining else { return Err(PortError::Refused("the history is held".into())) };
        self.check_history_bundle(&import.agreed.history, &import.header, &import.bundle)?;
        if import.header.cycle_day != import.agreed.cycle_day {
            return Err(PortError::Invalid("the header is of another cycle".into()));
        }
        *m.lock().unwrap() = Some((import.agreed.cycle_day, false));
        Ok(())
    }

    fn confirm_agreed(&self, day: u32, _reproduced: &B32) -> Result<(), node_api::ConfirmError> {
        if let Some(m) = &self.joining {
            let mut g = m.lock().unwrap();
            if self.mismatch_once.swap(false, Ordering::SeqCst) {
                *g = None;
                return Err(node_api::ConfirmError::NotTheAgreedRoot { day });
            }
            match *g {
                Some((d, _)) if d == day => *g = Some((d, true)),
                Some((held, _)) => return Err(node_api::ConfirmError::OtherCycle { held, day }),
                None => return Err(node_api::ConfirmError::NoAgreement { detail: "no imported agreement".into() }),
            }
        }
        Ok(())
    }

    fn history_page(&self, history: &History, from_leaf: u64, _max: u32) -> Result<(Vec<u8>, bool), PortError> {
        if self.joining.is_some() || from_leaf != 0 {
            return Err(PortError::Refused("not held".into()));
        }
        Ok((sim_bundle(history), false))
    }
}

// ---------------------------------------------------------------- compute

/// TDH, simulated: the identities' TDH is fixed.
/// Every set of records the nodes computed: (node, cycle, a weak
/// reference), to see how long a node keeps them.
pub type Made = Arc<Mutex<Vec<(usize, u32, std::sync::Weak<ComputedRecords>)>>>;

pub struct SimCompute {
    pub identities: Arc<Vec<Identity>>,
    /// Cycles whose computation panics (a program error).
    pub panic_days: Vec<u32>,
    /// Each of them panics only the first time (the alerts' clear on
    /// success): the days that already did.
    pub panic_once: Option<Arc<Mutex<BTreeSet<u32>>>>,
    /// This node's index, and every set of records it computed: (node,
    /// cycle, a weak reference), to see how long the node keeps them.
    pub node: usize,
    pub made: Made,
    /// How long each computation takes (real time).
    pub delay: Duration,
    /// The cycle header is the one the records' export gives, as a real
    /// computation's is, so the chain's TDH day bridge can derive the day
    /// (`Spec::chain_header`). Otherwise the header is `header`'s, which no
    /// export gives.
    pub chain_header: bool,
    /// About how many bytes each day's records hold ([`Spec::records_bytes`]).
    pub records_bytes: usize,
}

/// A day's records, of about `bytes` bytes: that many bytes' worth of one
/// transfer, as a mainnet day's records hold every transfer since the
/// contracts' deployment (some 220-290 MB in all).
fn records(bytes: usize) -> Arc<ComputedRecords> {
    let registry = tdh_core::registry::Registry::v1_0();
    let output = tdh_core::snapshot::compute(&tdh_core::snapshot::CycleInput::default(), &registry).unwrap();
    let one = tdh_core::types::Transfer {
        block: 1,
        tx_index: 0,
        log_index: 0,
        batch_pos: 0,
        timestamp: 1,
        tx_hash: [7; 32],
        collection: tdh_core::types::Collection::Memes,
        token: tdh_core::bignum::U256([1; 32]),
        from: tdh_core::types::Address([2; 20]),
        to: tdh_core::types::Address([3; 20]),
        amount: 1,
    };
    let transfers = vec![one; bytes / std::mem::size_of::<tdh_core::types::Transfer>()];
    // An empty event list, as a checked day with no consolidation events
    // carries: the chain bridge's feed queues such a day (chain_days.rs).
    Arc::new(ComputedRecords { output, transfers, registry, delegation_events: Some(Arc::new(Vec::new())) })
}

pub fn header(day: u32, wrong: bool, total: u64) -> CycleHeader {
    let salt = if wrong { "wrong" } else { "right" };
    let c = cutoff(day);
    CycleHeader {
        cycle_day: day,
        boundary: boundary(day),
        tdh_rule_id: keccak256(b"sim rule"),
        cutoff_number: c.number,
        cutoff_hash: c.hash,
        cutoff_timestamp: c.timestamp,
        wallet_root: keccak256(format!("sim wallet root {day} {salt}").as_bytes()),
        wallet_count: 10,
        identity_count: 10,
        total_tdh: total,
        token_root: keccak256(format!("sim token root {day}").as_bytes()),
        token_count: 5,
    }
}

impl Compute for SimCompute {
    type Input = SimInput;

    fn compute(&self, p: &Prepared<SimInput>, ctx: &ComputeContext) -> ComputeOutcome {
        let day = p.input.day;
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        let again = self.panic_once.as_ref().is_some_and(|done| !done.lock().unwrap().insert(day));
        if self.panic_days.contains(&day) && !again {
            panic!("a program error computing cycle {day}");
        }
        let wrong = ctx.faults.wrong_root_days.contains(&day);
        let total: u64 = self.identities.iter().map(|i| i.tdh).sum();
        let r = records(self.records_bytes);
        // The day's rule: tdh-v1.5 for any source but the events up to B_N
        // (P26 §6.0), as the dual run stamps it.
        let switched = p.consolidation != tdh_core::consolidation::Source::Events;
        let rule = commit::tdh::rule_id(p.consolidation.rule_version(), &r.registry.registry_hash());
        let h = if self.chain_header {
            let export = commit::tdh::build_export(&r.output, &r.registry, ctx.network.sinks()).unwrap();
            let c = cutoff(day);
            CycleHeader::new(day, rule, (c.number, c.hash, c.timestamp), &export).unwrap()
        } else if switched {
            CycleHeader { tdh_rule_id: rule, ..header(day, wrong, total) }
        } else {
            header(day, wrong, total)
        };
        let root = h.root(&ctx.network.network_id);
        let mismatch = ctx.faults.dual_mismatch_days.contains(&day);
        let dual = DualRunReport {
            implementations: RUST_CORE | PROGRAM_B,
            outcome: if mismatch { DualRun::Mismatch } else { DualRun::Agreed },
            differences: if mismatch { vec!["walletRoot".into()] } else { vec![] },
            millis: [3, 4, 0],
        };
        let mut identity_tdh = BTreeMap::new();
        let mut identity_wallets = BTreeMap::new();
        for id in self.identities.iter().filter(|id| id.from <= day && !id.out.contains(&day)) {
            identity_tdh.insert(id.cid, id.tdh);
            identity_wallets.insert(id.cid, id.wallets_on(day));
        }
        // A sim network keeps a devnet's identity whatever kind a test marks
        // it (the horizon hold runs mainnet's horizon rules on it), so its
        // replay is a devnet's; mainnet's own NETWORK_ID is still refused.
        let replay_net = NetworkParams { kind: node_api::NetworkKind::Devnet, ..ctx.network.clone() };
        let signable = match SignableRoot::devnet_replay(&h, &p.source, &dual, &replay_net) {
            Ok(r) => Ok(r),
            Err(node_api::GateError::DualRun) => Err(Some(NotSignedReason::DualRunMismatch)),
            Err(_) => Err(None),
        };
        ComputeOutcome::Computed(Box::new(Computed {
            cycle: ComputedCycle {
                day,
                header: h.clone(),
                cycle_root: root,
                history_kind: p.kind,
                history: History {
                    root: keccak256(format!("sim history {day}").as_bytes()),
                    count: 1_000 + day as u64,
                },
                prev_history: None,
                diagnostics: Diagnostics {
                    accounting_root: [1; 32],
                    logs_root: [2; 32],
                    log_count: 3,
                    floors_hash: [4; 32],
                    prev_cutoff_number: cutoff_number(day - 1),
                },
                dual_run: dual,
                source: p.source.clone(),
                weights: IdentityWeights {
                    cycle_day: day,
                    weight_basis: root,
                    network_tdh: total,
                    identity_tdh,
                    identity_wallets,
                },
                compute_millis: 7,
                records: {
                    self.made.lock().unwrap().push((self.node, day, Arc::downgrade(&r)));
                    r
                },
            },
            signable,
        }))
    }
}

// ------------------------------------------------------------- comparator

/// The comparison with 6529.io, simulated: it takes the blind gate's token
/// first, as the real one must, and records whether the gate opened.
#[derive(Default)]
pub struct SimComparator {
    /// (cycle, whether the token was issued) per call.
    pub calls: Mutex<Vec<(u32, bool)>>,
    /// The first calls that find the gate shut whatever the view says, as a
    /// key set that changed between the driver's check and the token.
    pub shut_first: std::sync::atomic::AtomicU32,
    /// When set, the first comparison waits until it is true (two minutes
    /// at most): a comparison out a long while, as one through Tor is.
    pub hold_first: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// The cycle of the comparison `hold_first` held.
    pub held: Mutex<Option<u32>>,
    /// Comparisons under way now, and the most there were at once.
    pub running: std::sync::atomic::AtomicU32,
    pub most: std::sync::atomic::AtomicU32,
}

/// Counts a comparison as ended when dropped ([`SimComparator::running`]).
struct Running<'a>(&'a std::sync::atomic::AtomicU32);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl node_api::Comparator for SimComparator {
    fn compare(
        &self,
        ours: &node_api::ports::ComparisonInput,
        signer: &dyn compare::SignerStateView,
        _peer_uploads: &[node_api::ports::ReportedUpload],
    ) -> Result<node_api::ports::CompareOutcome, PortError> {
        use protocol::messages::{CompareReportBody, CompareStatus, LiveSource, RecordCounts};
        use std::sync::atomic::Ordering::SeqCst;
        let now_running = self.running.fetch_add(1, SeqCst) + 1;
        self.most.fetch_max(now_running, SeqCst);
        let _running = Running(&self.running);
        if let Some(gate) = &self.hold_first {
            let first = {
                let mut held = self.held.lock().unwrap();
                let first = held.is_none();
                held.get_or_insert(ours.day);
                first
            };
            let until = std::time::Instant::now() + Duration::from_secs(120);
            while first && !gate.load(SeqCst) && std::time::Instant::now() < until {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let shut = self
            .shut_first
            .fetch_update(std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst, |n| {
                n.checked_sub(1)
            })
            .is_ok();
        if shut {
            self.calls.lock().unwrap().push((ours.day, false));
            return Ok(node_api::ports::CompareOutcome::GateShut("the key set changed".into()));
        }
        let token = compare::BlindToken::issue(signer, ours.day);
        self.calls.lock().unwrap().push((ours.day, token.is_ok()));
        // As the real one: no key at all is recorded, a gate still shut is
        // tried again.
        match token {
            Ok(_) => {}
            Err(compare::BlindError::NoKeys) => {
                return Ok(node_api::ports::CompareOutcome::Skipped("no key to compare for".into()))
            }
            Err(_) => return Ok(node_api::ports::CompareOutcome::GateShut("the blind gate is shut".into())),
        }
        let counts = RecordCounts { compared: 10, matched: 10, differing: 0 };
        let body = CompareReportBody {
            status: CompareStatus::Compared,
            live_sources: vec![LiveSource { arweave_id: [ours.day as u8; 32], file_hash: [7; 32] }],
            identities: counts,
            wallets: counts,
            by_class: [0; 4],
            causes: vec![],
            diff_root: [0; 32],
            diff_count: 0,
            ours_with_sinks: ours.header.total_tdh,
            ours_without_sinks: ours.header.total_tdh,
            live_with_sinks: ours.header.total_tdh,
            live_without_sinks: ours.header.total_tdh,
        };
        let view = node_api::status::CompareView {
            status: "COMPARED".into(),
            identities_compared: 10,
            identities_differing: 0,
            wallets_compared: 10,
            wallets_differing: 0,
            by_class: [0; 4],
            totals: Some((ours.header.total_tdh, ours.header.total_tdh)),
            compared_unix: None,
            skip_reason: None,
        };
        Ok(node_api::ports::CompareOutcome::Compared(Box::new(node_api::ports::Compared { body, view })))
    }
}

// ----------------------------------------------------------------- the bus

struct Slot {
    validator: Option<Arc<dyn InboundValidator>>,
    sync: Option<Arc<dyn SyncServer>>,
    events: VecDeque<NetEvent>,
    seen: HashSet<B32>,
    alive: bool,
}

/// The simulated network.
pub struct Bus {
    clock: Arc<ManualClock>,
    slots: Mutex<Vec<Slot>>,
    queue: Mutex<VecDeque<(usize, TopicKind, Vec<u8>)>>,
    links: Mutex<Vec<Vec<bool>>>,
    /// Verdicts given, per topic: (accepted, ignored, rejected).
    pub verdicts: Mutex<BTreeMap<String, (u32, u32, u32)>>,
    /// Every message published by anyone, in order: (node, topic, bytes).
    pub log: Mutex<Vec<(usize, TopicKind, Vec<u8>)>>,
    /// Gossip of these topics never reaches these nodes (a mesh that lost
    /// them): (receiver, topic).
    pub deaf: Mutex<BTreeSet<(usize, TopicKind)>>,
    /// These nodes' sync requests fail.
    pub no_sync: Mutex<BTreeSet<usize>>,
    /// Every sync request asked: (from, to, request).
    pub requests: Mutex<Vec<(usize, usize, SyncRequest)>>,
    /// These nodes' publishes fail while they have no linked peer, as
    /// gossipsub's do (no peer subscribed to the topic).
    pub publish_needs_peer: Mutex<BTreeSet<usize>>,
    /// These nodes' publishes fail whatever their peers (gossip refusing
    /// them); their sync answers still go out.
    pub publish_fails: Mutex<BTreeSet<usize>>,
    /// These nodes' Tor is stuck (`Network::tor_stuck`): offline, a
    /// sign-in page, lost, blocked or failed.
    pub tor_stuck: Mutex<BTreeSet<usize>>,
    /// With no event, `next_event` waits this many milliseconds (at most
    /// its `max_wait`), as a real network does: `Node::run` then ticks at
    /// its pace and drains finished jobs in batches. 0: it returns at once.
    pub wait_ms: AtomicU64,
}

pub fn peer(i: usize) -> PeerRef {
    PeerRef(format!("peer-{i}"))
}

fn index(p: &PeerRef) -> usize {
    p.0.trim_start_matches("peer-").parse().unwrap()
}

fn msg_id(topic: TopicKind, ce: &[u8]) -> B32 {
    let mut b = format!("{topic:?}").into_bytes();
    b.extend_from_slice(ce);
    keccak256(&b)
}

impl Bus {
    pub fn new(clock: Arc<ManualClock>, n: usize) -> Arc<Self> {
        Arc::new(Bus {
            clock,
            slots: Mutex::new(
                (0..n)
                    .map(|_| Slot {
                        validator: None,
                        sync: None,
                        events: VecDeque::new(),
                        seen: HashSet::new(),
                        alive: false,
                    })
                    .collect(),
            ),
            queue: Mutex::new(VecDeque::new()),
            links: Mutex::new(vec![vec![true; n]; n]),
            verdicts: Mutex::new(BTreeMap::new()),
            log: Mutex::new(Vec::new()),
            deaf: Mutex::new(BTreeSet::new()),
            no_sync: Mutex::new(BTreeSet::new()),
            requests: Mutex::new(Vec::new()),
            publish_needs_peer: Mutex::new(BTreeSet::new()),
            publish_fails: Mutex::new(BTreeSet::new()),
            tor_stuck: Mutex::new(BTreeSet::new()),
            wait_ms: AtomicU64::new(0),
        })
    }

    fn linked(&self, a: usize, b: usize) -> bool {
        a != b && self.links.lock().unwrap()[a][b]
    }

    /// Cuts (`false`) or joins the link between two groups of nodes.
    pub fn set_links(&self, a: &[usize], b: &[usize], up: bool) {
        {
            let mut l = self.links.lock().unwrap();
            for &x in a {
                for &y in b {
                    l[x][y] = up;
                    l[y][x] = up;
                }
            }
        }
        let mut slots = self.slots.lock().unwrap();
        for &x in a {
            for &y in b {
                let (ex, ey) = if up {
                    (NetEvent::PeerConnected(peer(y)), NetEvent::PeerConnected(peer(x)))
                } else {
                    (NetEvent::PeerDisconnected(peer(y)), NetEvent::PeerDisconnected(peer(x)))
                };
                if slots[x].alive {
                    slots[x].events.push_back(ex);
                }
                if slots[y].alive {
                    slots[y].events.push_back(ey);
                }
            }
        }
    }

    /// Puts a validator and a sync server at slot `i`, alive, and tells the
    /// linked live nodes it connected (a node's start; a test's own peer).
    pub fn register(&self, i: usize, v: Arc<dyn InboundValidator>, s: Arc<dyn SyncServer>) {
        let mut slots = self.slots.lock().unwrap();
        slots[i].validator = Some(v);
        slots[i].sync = Some(s);
        slots[i].alive = true;
        slots[i].seen.clear();
        slots[i].events.clear();
        let n = slots.len();
        for j in 0..n {
            if self.linked(i, j) {
                slots[i].events.push_back(NetEvent::PeerConnected(peer(j)));
                if slots[j].alive {
                    slots[j].events.push_back(NetEvent::PeerConnected(peer(i)));
                }
            }
        }
    }

    pub fn kill(&self, i: usize) {
        let mut slots = self.slots.lock().unwrap();
        slots[i].alive = false;
        slots[i].validator = None;
        slots[i].sync = None;
        slots[i].events.clear();
    }

    /// Delivers every queued message, and what the receivers forward.
    pub fn deliver(&self) {
        loop {
            let Some((from, topic, ce)) = self.queue.lock().unwrap().pop_front() else { break };
            let n = self.slots.lock().unwrap().len();
            for j in 0..n {
                if !self.linked(from, j) || self.deaf.lock().unwrap().contains(&(j, topic)) {
                    continue;
                }
                let id = msg_id(topic, &ce);
                let validator = {
                    let mut slots = self.slots.lock().unwrap();
                    if !slots[j].alive || !slots[j].seen.insert(id) {
                        continue;
                    }
                    slots[j].validator.clone()
                };
                let Some(validator) = validator else { continue };
                let Ok(m) = Message::decode(&ce) else { continue };
                let v = validator.validate(topic, &m, &peer(from), self.clock.now());
                {
                    let mut vs = self.verdicts.lock().unwrap();
                    let e = vs.entry(format!("{topic:?}")).or_default();
                    match v {
                        Verdict::Accept => e.0 += 1,
                        Verdict::Ignore => e.1 += 1,
                        Verdict::Reject => e.2 += 1,
                    }
                }
                if v == Verdict::Accept {
                    let inb = node_api::ports::Inbound {
                        topic,
                        message: m,
                        ce: ce.clone(),
                        from: peer(from),
                        receipt_unix: self.clock.now(),
                    };
                    self.slots.lock().unwrap()[j].events.push_back(NetEvent::Accepted(Box::new(inb)));
                    self.queue.lock().unwrap().push_back((j, topic, ce.clone()));
                } else if v == Verdict::Ignore {
                    // A later copy is judged afresh.
                    self.slots.lock().unwrap()[j].seen.remove(&id);
                }
            }
        }
    }
}

/// One node's view of the bus.
pub struct SimNet {
    pub i: usize,
    pub bus: Arc<Bus>,
}

impl Network for SimNet {
    fn start(&self, validator: Arc<dyn InboundValidator>, sync: Arc<dyn SyncServer>) -> Result<(), PortError> {
        self.bus.register(self.i, validator, sync);
        Ok(())
    }

    fn publish(&self, topic: TopicKind, ce: Vec<u8>) -> Result<(), PortError> {
        if self.bus.publish_needs_peer.lock().unwrap().contains(&self.i) && self.peers().is_empty() {
            return Err(PortError::Unavailable("no peer is subscribed to the topic".into()));
        }
        if self.bus.publish_fails.lock().unwrap().contains(&self.i) {
            return Err(PortError::Unavailable("gossip refused it".into()));
        }
        self.bus.slots.lock().unwrap()[self.i].seen.insert(msg_id(topic, &ce));
        self.bus.log.lock().unwrap().push((self.i, topic, ce.clone()));
        self.bus.queue.lock().unwrap().push_back((self.i, topic, ce));
        Ok(())
    }

    fn request(&self, p: &PeerRef, request: &SyncRequest, _timeout: Duration) -> Result<SyncAnswer, PortError> {
        let j = index(p);
        self.bus.requests.lock().unwrap().push((self.i, j, request.clone()));
        if !self.bus.linked(self.i, j) || self.bus.no_sync.lock().unwrap().contains(&self.i) {
            return Err(PortError::Unavailable("not linked".into()));
        }
        let sync = self.bus.slots.lock().unwrap()[j].sync.clone();
        match sync {
            Some(s) => Ok(s.answer(&peer(self.i), request)),
            None => Err(PortError::Unavailable("down".into())),
        }
    }

    fn peers(&self) -> Vec<PeerRef> {
        let n = self.bus.slots.lock().unwrap().len();
        (0..n).filter(|j| self.bus.linked(self.i, *j)).map(peer).collect()
    }

    fn tor_stuck(&self) -> bool {
        self.bus.tor_stuck.lock().unwrap().contains(&self.i)
    }

    fn next_event(&self, max_wait: Duration) -> Option<NetEvent> {
        let e = self.bus.slots.lock().unwrap()[self.i].events.pop_front();
        let wait = Duration::from_millis(self.bus.wait_ms.load(Ordering::SeqCst)).min(max_wait);
        if e.is_none() && !wait.is_zero() {
            std::thread::sleep(wait);
        }
        e
    }

    fn status(&self) -> NetStatus {
        NetStatus {
            peers: self.peers().len() as u32,
            tor_state: "OFF".into(),
            // The ID the other nodes know it by (a key names it, D156).
            peer_id: Some(peer(self.i).0),
            ..NetStatus::default()
        }
    }

    fn shutdown(&self) {}
}

// -------------------------------------------------------------- identities

/// A test identity: one wallet, its TDH, and wallets that join it later
/// (a consolidation on 6529.io: from the cycle given, its TDH counts them
/// in this account; before it, they are in no account).
#[derive(Clone, Debug)]
pub struct Identity {
    pub secret: [u8; 32],
    pub wallet: Address,
    pub cid: B32,
    pub tdh: u64,
    pub joined: Vec<(u32, Address)>,
    /// Wallets that leave the account from a cycle on (a consolidation
    /// revoked).
    pub left: Vec<(u32, Address)>,
    /// The first cycle the account is in the TDH (a wallet split off
    /// another account is one of its own from then).
    pub from: u32,
    /// Cycles the account is out of the TDH (no TDH that day), so its keys
    /// don't count then.
    pub out: Vec<u32>,
}

impl Identity {
    pub fn new(label: &str, tdh: u64) -> Self {
        let secret = keccak256(format!("sim wallet {label}").as_bytes());
        let wallet = eip712::address_of_secret(&secret).unwrap();
        Identity {
            secret,
            wallet,
            cid: commit::tdh::cid(&[wallet]).unwrap(),
            tdh,
            joined: Vec::new(),
            left: Vec::new(),
            from: 0,
            out: Vec::new(),
        }
    }

    pub fn wallets(&self) -> Vec<Address> {
        vec![self.wallet]
    }

    /// Its wallets in cycle `day`'s TDH.
    pub fn wallets_on(&self, day: u32) -> Vec<Address> {
        let mut w = self.wallets();
        w.extend(self.joined.iter().filter(|(from, _)| *from <= day).map(|(_, a)| *a));
        w.retain(|a| !self.left.iter().any(|(from, l)| *from <= day && l == a));
        w
    }
}

pub fn bls(label: &str) -> SecretKey {
    SecretKey::from_ikm(&keccak256(format!("sim bls {label}").as_bytes())).unwrap()
}

/// A grant signed by `id`'s wallet for `keys`, effective from the first
/// cycle whose B_N is at least `ref_block`.
pub fn grant(net: &NetworkParams, id: &Identity, auth: u64, ref_block: u64, keys: &[(&SecretKey, u16)]) -> Grant {
    let rd = net.registry_domain;
    let mut g = Grant {
        account: id.wallet,
        auth_version: auth,
        ref_block_number: ref_block,
        ref_block_hash: block_hash(ref_block),
        keys: keys
            .iter()
            .map(|(k, s)| GrantKey { pubkey: k.public_key(), share: *s, pop: k.sign_pop(&rd, &id.wallet) })
            .collect(),
        wallet_signature: [0; 65],
    };
    g.wallet_signature = eip712::sign(&id.secret, &g.grant_hash(&rd)).unwrap();
    g
}

// ------------------------------------------------------------------- nodes

/// How one node is set up.
#[derive(Clone)]
pub struct Spec {
    pub keys: Vec<SecretKey>,
    pub faults: String,
    pub withhold: Vec<u32>,
    pub joining: bool,
    pub home: bool,
    pub extra: String,
    pub compare: Option<Arc<SimComparator>>,
    /// The chain's TDH day bridge the node hands each computed day to.
    pub chain_days: Option<Arc<dyn node_api::ports::ChainDays>>,
    /// Its computations' headers are their records' export's
    /// ([`SimCompute::chain_header`]).
    pub chain_header: bool,
    pub panic_days: Vec<u32>,
    /// `panic_days` panic only once each.
    pub panic_once: bool,
    /// The source stamps finality when this node first saw it.
    pub observe: bool,
    /// Days whose blocks stalled ([`SimSource::stalled`]).
    pub stalled: Vec<u32>,
    /// The node starts without the seeded grants (it fetches what it needs).
    pub no_grants: bool,
    /// How long each of its computations takes (real time).
    pub compute_delay: Duration,
    /// About how many bytes each of its days' records hold: 0, or a weight
    /// for a test of what the node keeps in memory.
    pub records_bytes: usize,
    /// When B_N + 1 is final for it, after `t_N` (900 s).
    pub finality_delay: u64,
    /// The store it runs on, made from its `FileStore` (a test's wrapper);
    /// the `FileStore` itself when `None`.
    pub store: Option<WrapStore>,
    /// Wraps its network (a test's slow or silent peers, B101).
    pub wrap_net: Option<NetWrap>,
    /// While set, its source has no finalized anchor yet
    /// ([`SimSource::unanchored`]).
    pub unanchored: Arc<std::sync::atomic::AtomicBool>,
    /// Its own clock, in place of the simulation's (a clock that keeps a
    /// book of references, set wrong and right by a test).
    pub clock: Option<Arc<dyn Clock>>,
    /// [`SimSource::on_poll`].
    pub on_poll: Option<OnPoll>,
    /// [`SimSource::on_check`].
    pub on_check: Option<OnPoll>,
    /// [`SimSource::trouble`].
    pub trouble: Arc<Mutex<Option<String>>>,
    /// [`SimSource::fail_poll`].
    pub fail_poll: Arc<Mutex<Option<String>>>,
    /// What this node's clock says of itself, when set: the shared clock's
    /// time with its own health (a clock that can't be checked here only).
    pub health: Arc<Mutex<Option<node_api::ClockHealth>>>,
    /// How far this node's clock runs ahead of the shared one, in seconds
    /// (behind when negative).
    pub ahead: Arc<std::sync::atomic::AtomicI64>,
    /// Whether this node's clock vouches for the shared clock's time, as a
    /// clock does that carries its last reference by monotonic time.
    pub vouches: Arc<std::sync::atomic::AtomicBool>,
    /// Whether this node's clock has asked the beacon servers for their
    /// heads yet ([`Clock::servers_asked`]); `false` for a slow start.
    pub asked: Arc<std::sync::atomic::AtomicBool>,
    /// Its source sees B_N + 1 final by the chain's own time, and stamps it
    /// by this node's clock at the first poll after ([`SimSource::chain`]).
    pub chain_time: bool,
    /// How far from the shared clock the time this node's references vouch
    /// for stands, in seconds: a lone server's low head when negative.
    pub vouch_off: Arc<std::sync::atomic::AtomicI64>,
    /// Whether this node's references come from one source only.
    pub lone: Arc<std::sync::atomic::AtomicBool>,
    /// [`SimSource::first_seen`], kept across the node's restarts.
    pub first_seen: FirstSeen,
    /// [`SimSource::hold_input`].
    pub hold_input: Arc<std::sync::atomic::AtomicBool>,
    /// [`SimSource::horizon`].
    pub horizon: Option<node_api::EthHorizon>,
    /// [`SimSource::consolidations`].
    pub consolidations: Option<Arc<dyn node_api::ports::Consolidations>>,
    /// The node makes keys (`ControlCommand::GenerateKey`), with a
    /// keystore password as an installed node has (0.31.7 family tests).
    pub makes_keys: bool,
}

/// A test's wrapper around a node's `FileStore` ([`Spec::store`]).
pub type WrapStore = Arc<dyn Fn(Arc<FileStore>) -> Arc<dyn node_api::Store> + Send + Sync>;

/// [`Spec::wrap_net`]: the node's view of the bus, wrapped.
pub type NetWrap = Arc<dyn Fn(Arc<dyn Network>) -> Arc<dyn Network> + Send + Sync>;

impl Spec {
    pub fn keys(keys: Vec<SecretKey>) -> Self {
        Spec {
            keys,
            faults: String::new(),
            withhold: vec![],
            joining: false,
            home: false,
            extra: String::new(),
            compare: None,
            chain_days: None,
            chain_header: false,
            panic_days: vec![],
            panic_once: false,
            observe: false,
            stalled: vec![],
            no_grants: false,
            compute_delay: Duration::ZERO,
            records_bytes: 0,
            finality_delay: 900,
            store: None,
            wrap_net: None,
            unanchored: Arc::default(),
            clock: None,
            on_poll: None,
            on_check: None,
            trouble: Arc::default(),
            fail_poll: Arc::default(),
            health: Arc::default(),
            ahead: Arc::default(),
            vouches: Arc::default(),
            asked: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            chain_time: false,
            vouch_off: Arc::default(),
            lone: Arc::default(),
            first_seen: Arc::default(),
            hold_input: Arc::default(),
            horizon: None,
            consolidations: None,
            makes_keys: false,
        }
    }

    pub fn faults(mut self, toml: &str) -> Self {
        self.faults = toml.to_string();
        self
    }
}

pub type SimNode = Node<SimSource, SimCompute>;

pub struct Sim {
    pub clock: Arc<ManualClock>,
    pub bus: Arc<Bus>,
    /// Every set of records a node computed ([`SimCompute::made`]).
    pub made: Made,
    pub net: NetworkParams,
    pub specs: Vec<Spec>,
    pub dirs: Vec<DataDir>,
    pub nodes: Vec<Option<SimNode>>,
    pub identities: Arc<Vec<Identity>>,
    pub grants: Vec<Grant>,
    pub crashed: Vec<Arc<std::sync::atomic::AtomicBool>>,
    /// Nodes not started yet.
    pub later: BTreeSet<usize>,
    /// Each joining node's data source state, kept across its restarts.
    pub joined: Vec<Joined>,
    /// Each node's [`SimSource::mismatch_once`].
    pub mismatch_once: Vec<Arc<std::sync::atomic::AtomicBool>>,
    /// Each node's [`SimSource::kept`].
    pub kept: Vec<Joined>,
    /// A node's own network, in place of [`Sim::net`]: an rc.8 node beside
    /// rc.9 ones, or a node restarted on the next chain (D168).
    pub net_of: BTreeMap<usize, NetworkParams>,
    /// The folder of every node's data folder, removed when the simulation
    /// is dropped: after its nodes, which are dropped first. Keep this the
    /// last field: fields are dropped in order, and a folder removed under
    /// a live node fails no test on Unix.
    pub root: TempRoot,
}

/// A new folder for a test under the system's temporary folder (see
/// [`temp_name`]), which must be there already. Nothing removes it: a test
/// that keeps its folder only for its own life takes a [`TempRoot`].
pub fn temp_root(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(temp_name(tag));
    make_new(&d);
    d
}

/// `node-sim-{tag}-{16 random hex digits}`. A process ID and a count came
/// round again in later runs, and a folder an earlier run left behind was
/// found by a later one under its own name.
pub fn temp_name(tag: &str) -> String {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).expect("random bytes for a test folder's name");
    format!("node-sim-{tag}-{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

/// Makes `d`, which must not be there yet: one that is fails here, naming
/// it, and is never emptied or used.
pub fn make_new(d: &Path) {
    if let Err(e) = std::fs::create_dir(d) {
        panic!("the test folder {} couldn't be made new: {e}", d.display());
    }
}

/// A test's own folder ([`temp_root`]), removed when dropped. A folder that
/// can't be removed is named on standard error and fails no test: a
/// stopped node's thread may still be closing its files then.
pub struct TempRoot(PathBuf);

impl TempRoot {
    pub fn new(tag: &str) -> TempRoot {
        TempRoot(temp_root(tag))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl std::ops::Deref for TempRoot {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TempRoot {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        // A file a closing thread writes meanwhile: tried again for 2 s.
        let until = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            match std::fs::remove_dir_all(&self.0) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(e) if std::time::Instant::now() >= until => {
                    eprintln!("the test folder {} wasn't removed: {e}", self.0.display());
                    return;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }
}

/// How long [`wait_lock_free`] waits for a dropped node's data folder lock.
pub const LOCK_FREE_WAIT: Duration = Duration::from_secs(10);

/// Whether no node holds `data`'s lock (`node.lock`, an OS lock that goes
/// with the node that took it). No file: free.
pub fn lock_free(data: &DataDir) -> bool {
    let path = data.lock();
    match std::fs::OpenOptions::new().read(true).write(true).open(&path) {
        Ok(f) => probe_lock(&f, &path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

/// Whether `f`'s lock (at `path`) is free: taken, and let go with an unlock,
/// not by closing alone. A copy of the descriptor would keep a lock closing
/// leaves: one a child another thread is spawning holds until it execs, and
/// Windows frees a closed handle's lock only when it gets to it.
pub fn probe_lock(f: &std::fs::File, path: &Path) -> bool {
    match f.try_lock() {
        Ok(()) => {
            if let Err(e) = f.unlock() {
                panic!("{}: {e}", path.display());
            }
            true
        }
        Err(std::fs::TryLockError::WouldBlock) => false,
        Err(std::fs::TryLockError::Error(e)) => panic!("{}: {e}", path.display()),
    }
}

/// Waits until `data`'s lock is free after its node (`who`) was dropped:
/// [`LOCK_FREE_WAIT`] at most, then fails naming the folder. The node's own
/// lock goes when it is dropped, but a copy of its descriptor (a child
/// another thread is spawning, until it execs) or Windows' release of a
/// closed handle's lock can hold it a moment longer, and a node opened
/// there meanwhile is refused. A wait is said on standard error, with how
/// long it took, so a short one shows in a run that passes too.
pub fn wait_lock_free(data: &DataDir, who: &str) {
    let began = std::time::Instant::now();
    if lock_free(data) {
        return;
    }
    while !lock_free(data) {
        if began.elapsed() >= LOCK_FREE_WAIT {
            panic!(
                "{who}'s data folder {} is still locked {} s after the node was dropped",
                data.root().display(),
                LOCK_FREE_WAIT.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let ms = began.elapsed().as_millis();
    eprintln!("{who}'s data folder {} was free {ms} ms after the node was dropped", data.root().display());
}

impl Sim {
    /// `specs[i]` is node i; `identities` the accounts; `grants` seeded in
    /// every node's book before it starts. The clock stands at `t_D0 - 1 h`.
    pub fn new(tag: &str, specs: Vec<Spec>, identities: Vec<Identity>, grants: Vec<Grant>) -> Sim {
        let n = specs.len();
        let clock = Arc::new(ManualClock::at(boundary(D0) - 3600));
        let bus = Bus::new(clock.clone(), n);
        let root = TempRoot::new(tag);
        let dirs = (0..n).map(|i| DataDir::new(root.join(format!("node-{i}")))).collect();
        let mut s = Sim {
            clock,
            bus,
            made: Arc::default(),
            net: NetworkParams::devnet("sim").unwrap(),
            specs,
            dirs,
            nodes: (0..n).map(|_| None).collect(),
            identities: Arc::new(identities),
            grants,
            crashed: (0..n).map(|_| Arc::new(std::sync::atomic::AtomicBool::new(false))).collect(),
            later: BTreeSet::new(),
            joined: (0..n).map(|_| Arc::new(Mutex::new(None))).collect(),
            mismatch_once: (0..n).map(|_| Arc::default()).collect(),
            kept: (0..n).map(|_| Arc::default()).collect(),
            net_of: BTreeMap::new(),
            root,
        };
        for i in 0..n {
            if s.specs[i].joining {
                s.later.insert(i);
            } else {
                s.start(i);
            }
        }
        s
    }

    fn config(&self, i: usize) -> node_api::Validated {
        let mode = if self.specs[i].home { "home" } else { "rack" };
        let text = format!(
            "network = \"devnet\"\nmode = \"{mode}\"\n{}\n[devnet]\ngenesis = \"devnet.toml\"\nnode_index = {i}\n{}",
            self.specs[i].extra,
            if self.specs[i].faults.is_empty() {
                String::new()
            } else {
                format!("[devnet.faults]\n{}\n", self.specs[i].faults)
            }
        );
        Config::parse(&text).unwrap().validate().unwrap()
    }

    /// Starts node `i` (again, after a crash: same data directory).
    pub fn start(&mut self, i: usize) {
        let clock: Arc<dyn Clock> = self.specs[i].clock.clone().unwrap_or_else(|| {
            Arc::new(NodeClock {
                shared: self.clock.clone(),
                health: self.specs[i].health.clone(),
                ahead: self.specs[i].ahead.clone(),
                vouches: self.specs[i].vouches.clone(),
                vouch_off: self.specs[i].vouch_off.clone(),
                lone: self.specs[i].lone.clone(),
                last_vouched: Mutex::default(),
                asked: self.specs[i].asked.clone(),
            })
        });
        let data = self.dirs[i].clone();
        let file = Arc::new(FileStore::open(&data.store()).unwrap());
        let store: Arc<dyn node_api::Store> = match &self.specs[i].store {
            Some(wrap) => wrap(file),
            None => file,
        };
        let net = self.net_of.get(&i).cloned().unwrap_or_else(|| self.net.clone());
        let mut signer = KeystoreSigner::in_memory(&data, &net, self.specs[i].keys.clone()).unwrap();
        if self.specs[i].makes_keys {
            signer = signer.with_password("a sim node's keystore password".into()).unwrap();
        }
        let signer = Arc::new(signer);
        let ports = Ports {
            clock: clock.clone(),
            store,
            signer,
            data: if self.specs[i].joining {
                let mut s = SimSource::joining(clock.clone(), self.joined[i].clone());
                // A slow joiner: its own Ethereum view, and so its first
                // computed cycle, comes late.
                s.finality_delay = self.specs[i].finality_delay;
                s.mismatch_once = self.mismatch_once[i].clone();
                s.kept = self.kept[i].clone();
                s.trouble = self.specs[i].trouble.clone();
                s.unanchored = self.specs[i].unanchored.clone();
                s
            } else {
                let mut s = SimSource::new(clock.clone(), self.specs[i].withhold.clone());
                s.observe = self.specs[i].observe;
                s.finality_delay = self.specs[i].finality_delay;
                s.stalled = self.specs[i].stalled.clone();
                s.unanchored = self.specs[i].unanchored.clone();
                s.on_poll = self.specs[i].on_poll.clone();
                s.on_check = self.specs[i].on_check.clone();
                s.trouble = self.specs[i].trouble.clone();
                s.fail_poll = self.specs[i].fail_poll.clone();
                if self.specs[i].chain_time {
                    s.chain = Some(self.clock.clone());
                }
                s.first_seen = self.specs[i].first_seen.clone();
                s.hold_input = self.specs[i].hold_input.clone();
                s.horizon = self.specs[i].horizon.clone();
                s.consolidations = self.specs[i].consolidations.clone();
                s
            },
            compute: SimCompute {
                identities: self.identities.clone(),
                panic_days: self.specs[i].panic_days.clone(),
                panic_once: self.specs[i].panic_once.then(Default::default),
                node: i,
                made: self.made.clone(),
                delay: self.specs[i].compute_delay,
                chain_header: self.specs[i].chain_header,
                records_bytes: self.specs[i].records_bytes,
            },
            network: {
                let net: Arc<dyn Network> = Arc::new(SimNet { i, bus: self.bus.clone() });
                match &self.specs[i].wrap_net {
                    Some(wrap) => wrap(net),
                    None => net,
                }
            },
            comparator: self.specs[i].compare.clone().map(|c| c as Arc<dyn node_api::Comparator>),
            chain_days: self.specs[i].chain_days.clone(),
        };
        let params = NodeParams { network: net, config: self.config(i), data, devnet: None };
        let node = Node::new(params, ports).unwrap();
        let flag = self.crashed[i].clone();
        node.set_crash_hook(Box::new(move |_| flag.store(true, Ordering::SeqCst)));
        if !self.specs[i].no_grants {
            for g in &self.grants {
                node.import_grant(g).unwrap();
            }
        }
        node.start().unwrap();
        self.nodes[i] = Some(node);
    }

    /// Stops node `i` as if killed.
    pub fn kill(&mut self, i: usize) {
        self.bus.kill(i);
        self.nodes[i] = None;
        // The next node opened on the folder must not meet this one's lock
        // (wait_lock_free says what can hold it a moment longer); one held
        // for good is named here, not left to that open's refusal.
        wait_lock_free(&self.dirs[i], &format!("node {i}"));
    }

    pub fn node(&self, i: usize) -> &SimNode {
        self.nodes[i].as_ref().unwrap()
    }

    /// One step: every live node ticks once, messages delivered after each.
    pub fn step(&mut self) {
        self.bus.deliver();
        for i in 0..self.nodes.len() {
            if let Some(n) = &self.nodes[i] {
                match n.tick() {
                    Ok(_) => {}
                    Err(e) if n.crashed() => {
                        let _ = e;
                    }
                    Err(e) => panic!("node {i} at {}: {e}", self.clock.now()),
                }
            }
            self.bus.deliver();
        }
    }

    /// Runs until protocol time `t`, `step` seconds at a time.
    pub fn run_until(&mut self, t: u64, step: u64) {
        while self.clock.now() < t {
            self.clock.advance(step.min(t - self.clock.now()));
            self.step();
        }
    }

    pub fn record(&self, i: usize, day: u32) -> CycleRecord {
        self.node(i).status_api().cycle(day).unwrap().record
    }

    /// The votes of `key` for `day` every node published, distinct.
    pub fn published_votes(&self, key: &B32, day: u32) -> BTreeSet<Vec<u8>> {
        self.bus
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, t, _)| *t == TopicKind::Votes)
            .filter_map(|(_, _, ce)| {
                let v = protocol::messages::Vote::decode(ce).ok()?;
                (v.key_id == *key && v.cycle_day == day).then(|| ce.clone())
            })
            .collect()
    }

    pub fn published(&self, topic: TopicKind) -> Vec<(usize, Vec<u8>)> {
        self.bus.log.lock().unwrap().iter().filter(|(_, t, _)| *t == topic).map(|(i, _, ce)| (*i, ce.clone())).collect()
    }
}

/// `n` equal identities, one key each, granted from D0.
pub fn equal(n: usize, tdh: u64) -> (Vec<Spec>, Vec<Identity>, Vec<SecretKey>) {
    let ids: Vec<Identity> = (0..n).map(|i| Identity::new(&format!("id {i}"), tdh)).collect();
    let keys: Vec<SecretKey> = (0..n).map(|i| bls(&format!("key {i}"))).collect();
    let specs = keys.iter().map(|k| Spec::keys(vec![k.clone()])).collect();
    (specs, ids, keys)
}

pub fn grants_for(net: &NetworkParams, ids: &[Identity], keys: &[SecretKey]) -> Vec<Grant> {
    ids.iter().zip(keys).map(|(id, k)| grant(net, id, 1, cutoff_number(D0 - 1), &[(k, 1)])).collect()
}

pub fn devnet() -> NetworkParams {
    NetworkParams::devnet("sim").unwrap()
}

pub fn kid(k: &SecretKey) -> B32 {
    k.public_key().key_id()
}

/// The end of cycle `day`'s certification: `close + 30 min` and a minute.
pub fn after_final(day: u32) -> u64 {
    boundary(day) + 19 * 3600 + 1800 + 60
}

/// A node's view of the simulation's one clock: its time, ahead or behind
/// when the test sets it ([`Spec::ahead`]), its own health when the test
/// sets one ([`Spec::health`]), the time its references vouch for
/// ([`Spec::vouches`]), whether it has asked the beacon servers yet
/// ([`Spec::asked`]), and the shared clock as its monotonic time (setting
/// it ahead moves its wall clock only).
#[derive(Debug)]
pub struct NodeClock {
    pub shared: Arc<ManualClock>,
    pub health: Arc<Mutex<Option<node_api::ClockHealth>>>,
    pub ahead: Arc<std::sync::atomic::AtomicI64>,
    pub vouches: Arc<std::sync::atomic::AtomicBool>,
    pub vouch_off: Arc<std::sync::atomic::AtomicI64>,
    /// Its references come from one source only.
    pub lone: Arc<std::sync::atomic::AtomicBool>,
    /// The last vouched time, with the monotonic and wall seconds it was
    /// read at: carried by monotonic time as a clock book carries its
    /// references ([`node_api::sm::clock::carried`]). Gone with a restart.
    pub last_vouched: Mutex<Option<(u64, u64, u64)>>,
    pub asked: Arc<std::sync::atomic::AtomicBool>,
}

impl Clock for NodeClock {
    fn now_millis(&self) -> u64 {
        let ahead = self.ahead.load(Ordering::SeqCst).saturating_mul(1000);
        self.shared.now_millis().saturating_add_signed(ahead)
    }

    fn vouched_now(&self) -> Option<u64> {
        let off = self.vouch_off.load(Ordering::SeqCst);
        let v = self.vouches.load(Ordering::SeqCst).then(|| self.shared.now().saturating_add_signed(off))?;
        *self.last_vouched.lock().unwrap() = Some((v, self.shared.now(), self.now()));
        Some(v)
    }

    fn stamp_now(&self) -> Option<u64> {
        use node_api::sm::clock::{CARRY_SECS, CARRY_STEP_SECS};
        if matches!(self.health(), node_api::ClockHealth::Synchronized { .. }) {
            return Some(self.now());
        }
        // Later than the clock only with two sources or more, as the book's
        // rule (`node_api::sm::clock::stamp`).
        if let Some(v) = self.vouched_now() {
            return (v <= self.now() || !self.lone.load(Ordering::SeqCst)).then_some(v);
        }
        let (v, mono, wall) = (*self.last_vouched.lock().unwrap())?;
        let gone = self.shared.now().checked_sub(mono)?;
        let apart = (i128::from(self.now()) - i128::from(wall) - i128::from(gone)).unsigned_abs();
        (gone <= CARRY_SECS && apart <= u128::from(CARRY_STEP_SECS)).then(|| v + gone)
    }

    fn scale(&self) -> u32 {
        self.shared.scale()
    }

    fn sleep_until(&self, unix: u64, max_real: Duration) {
        self.shared.sleep_until(unix, max_real)
    }

    fn health(&self) -> node_api::ClockHealth {
        self.health.lock().unwrap().unwrap_or_else(|| self.shared.health())
    }

    fn note_reference(&self, reference_unix: u64, source: &str) {
        self.shared.note_reference(reference_unix, source)
    }

    fn mark(&self) -> Option<node_api::sm::clock::Now> {
        Some(node_api::sm::clock::Now { mono_ms: self.shared.now_millis(), wall_ms: self.now_millis() })
    }

    fn servers_asked(&self) -> bool {
        self.asked.load(Ordering::SeqCst)
    }
}

/// A `FileStore` whose writes of the settings fail while `fail` is set.
pub struct FailingStore {
    pub inner: Arc<node::FileStore>,
    pub fail: Arc<std::sync::atomic::AtomicBool>,
}

impl node_api::ports::Store for FailingStore {
    fn cycle(&self, day: u32) -> Result<Option<node_api::status::CycleRecord>, PortError> {
        self.inner.cycle(day)
    }
    fn put_cycle(&self, record: &node_api::status::CycleRecord) -> Result<(), PortError> {
        self.inner.put_cycle(record)
    }
    fn cycle_with_state(
        &self,
        day: u32,
    ) -> Result<Option<(node_api::status::CycleRecord, Option<serde_json::Value>)>, PortError> {
        self.inner.cycle_with_state(day)
    }
    fn put_cycle_with_state(
        &self,
        record: &node_api::status::CycleRecord,
        state: &node_api::sm::cycle::Cycle,
    ) -> Result<(), PortError> {
        self.inner.put_cycle_with_state(record, state)
    }
    fn cycle_days(&self) -> Result<Vec<u32>, PortError> {
        self.inner.cycle_days()
    }
    fn put_object(&self, day: u32, kind: node_api::ports::ObjectKind, ce: &[u8]) -> Result<bool, PortError> {
        self.inner.put_object(day, kind, ce)
    }
    fn objects(&self, day: u32, kind: node_api::ports::ObjectKind) -> Result<Vec<Vec<u8>>, PortError> {
        self.inner.objects(day, kind)
    }
    fn newest_objects(
        &self,
        day: u32,
        kind: node_api::ports::ObjectKind,
        max: usize,
    ) -> Result<Vec<Vec<u8>>, PortError> {
        self.inner.newest_objects(day, kind, max)
    }
    fn put_roster(&self, roster_root: &B32, ce: &[u8]) -> Result<(), PortError> {
        self.inner.put_roster(roster_root, ce)
    }
    fn roster(&self, roster_root: &B32) -> Result<Option<Vec<u8>>, PortError> {
        self.inner.roster(roster_root)
    }
    fn put_weights(&self, weights: &node_api::types::IdentityWeights) -> Result<(), PortError> {
        self.inner.put_weights(weights)
    }
    fn weights(&self, day: u32) -> Result<Option<node_api::types::IdentityWeights>, PortError> {
        self.inner.weights(day)
    }
    fn put_book(&self, book: node_api::ports::BookKind, bytes: &[u8]) -> Result<(), PortError> {
        if book == node_api::ports::BookKind::Settings && self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(PortError::Unavailable("the disk refused the write (a test's)".into()));
        }
        self.inner.put_book(book, bytes)
    }
    fn book(&self, book: node_api::ports::BookKind) -> Result<Option<Vec<u8>>, PortError> {
        self.inner.book(book)
    }
    fn prune(&self, keep_from: u32) -> Result<(), PortError> {
        self.inner.prune(keep_from)
    }
    fn drop_chain(&self, books: &[node_api::ports::BookKind]) -> Result<(), PortError> {
        self.inner.drop_chain(books)
    }
}
