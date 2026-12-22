//! Starting the engine beside the daily path (ENGINE.md 1), and what
//! status and the local API say of it.
//!
//! The chain runs on the `chain` thread the driver owns. The node gives it
//! its genesis, its store, its TDH days, its BLS, its clock and the ports
//! it has wired; [`start`] opens the engine on the store (from the anchor
//! on a new one, else a restart) and spawns the driver. Generic over the
//! store and the days, so a test runs the same path on memory.
//!
//! [`ChainOnNode`] is the chain as the rest of the node sees it: off, with
//! why, or running, with its driver's snapshot. [`ChainOnNode::info`] is
//! what the API's `GET /chain` takes from the node ([`ChainInfo`]); a
//! driver that ended (a Halt, 0xF001 among them, or a restart refused as
//! too old) shows its cause there, and [`ChainOnNode::stopped`] gives it to
//! the daily driver, which raises CHAIN_OFF ([`node_api::chain_off`]) for
//! the log, `validator status` and the page. The engine never starts again
//! until the validator does.

use std::sync::Arc;

use chain_api::ChainInfo;
use chain_node::driver::clock::{ScheduleClock, Time};
use chain_node::driver::ports::Follow;
use chain_node::driver::run::Snapshots;
use chain_node::driver::snapshot::{Cause, Off};
use chain_node::driver::{Caps, Core, Driver, Inboxes, Peer, Ports, Run, Snapshot};
use chain_node::engine::daily::Daily;
use chain_node::engine::{Engine, EngineError, NodeBls};
use chain_node::genesis::Genesis;
use chain_node::store::Store;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::Schedule;
use node_api::chain::{CatchUp, ChainReason, ChainState, Currency};
use node_api::chain_off::{ChainStop, Fix};
use node_api::{Clock, B32};

/// The engine as the node runs it: its peers the driver's.
pub type NodeChain<S> = Engine<S, Peer>;

/// The node's clock as the driver reads it: protocol time, trusted while
/// the node may sign (P53 13.2, CLOCK).
#[derive(Debug)]
pub struct NodeTime(pub Arc<dyn Clock>);

impl Time for NodeTime {
    fn now_ms(&self) -> u64 {
        self.0.now_millis()
    }

    fn may_sign(&self) -> bool {
        self.0.health().may_sign()
    }
}

/// What the engine starts from.
pub struct ChainStart<S: Store + Send + 'static> {
    pub genesis: Arc<Genesis>,
    /// The store under the genesis's folder ([`Genesis::store_dir`]).
    pub store: S,
    /// This node's TDH days, which blocks that apply a day wait for.
    pub daily: Arc<dyn Daily + Send + Sync>,
    pub bls: Arc<dyn NodeBls + Send + Sync>,
    pub time: Arc<dyn Time>,
    pub ports: Ports<NodeChain<S>>,
    pub caps: Caps,
    /// Run first on the `chain` thread: the validator lowers its priority
    /// below normal with it (ENGINE.md 1).
    pub on_thread: Option<OnThread>,
    /// The release's chain checkpoint and its chain, when the store holds
    /// it already (a restart): fork choice's restore takes it, and its
    /// slot's blocks are old days (`Core::set_release`). A first start's
    /// comes from sync's walk instead.
    pub release: Option<chain_node::sm::forkchoice::Release>,
    /// A devnet's own switch slot (`DevnetGenesis::chain_tdh_days_from_slot`),
    /// set on the engine once it opens; `None`, the release's.
    pub tdh_from: Option<u64>,
    /// Where the engine keeps each UTC day's membership for the daily TDH
    /// (`chain_node::membership`); `None` keeps none.
    pub membership: Option<chain_node::membership::Keeper>,
}

/// What a chain thread runs first: the validator's lowering of its
/// priority below the daily path's (ENGINE.md 1, review M5).
pub type OnThread = Arc<dyn Fn() + Send + Sync>;

/// Why the engine didn't start.
#[derive(Debug)]
pub enum StartError {
    /// The schedule doesn't make a slot clock.
    Clock(Vec<String>),
    /// The engine didn't open on the store: another anchor, a store fault.
    Engine(EngineError),
    /// The `chain` thread didn't spawn.
    Thread(std::io::Error),
}

impl core::fmt::Display for StartError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StartError::Clock(why) => write!(f, "the chain's schedule makes no clock: {}", why.join("; ")),
            StartError::Engine(e) => write!(f, "the chain's engine didn't open: {e}"),
            StartError::Thread(e) => write!(f, "the chain's thread didn't start: {e}"),
        }
    }
}

/// A started engine: its driver, and the driver's inboxes for what pushes
/// to them (the network's bridge, `ChainNet::attach`).
pub struct Started<S: Store + Send + 'static> {
    pub driver: Driver<NodeChain<S>>,
    pub inboxes: Arc<Inboxes<NodeChain<S>>>,
    /// Whether a duties port is wired: without one this node proposes no
    /// block, whatever keys it holds.
    pub proposer: bool,
}

/// Opens the engine and starts its driver.
pub fn start<S: Store + Send + 'static>(s: ChainStart<S>) -> Result<Started<S>, StartError> {
    let sched = s.genesis.schedule.clone();
    let clock = ScheduleClock::new(Arc::new(sched.clone())).map_err(StartError::Clock)?;
    let (mut engine, opened) =
        Engine::open(s.store, &s.genesis.anchor, sched, s.bls, s.daily, Peer::Own).map_err(StartError::Engine)?;
    // After the open's replay: a block it replays is one the store holds as
    // valid, which the switch never holds.
    if let Some(x) = s.tdh_from {
        engine.set_tdh_from(x);
    }
    if let Some(k) = s.membership {
        engine.keep_membership(k);
    }
    let proposer = s.ports.duties.is_some();
    let mut core = Core::new(engine, s.genesis.anchor.root, opened.into(), clock, s.time, s.ports, s.caps);
    if let Some(r) = s.release {
        core.set_release(r);
    }
    let inboxes = core.inboxes().clone();
    let on_start = s.on_thread.map(|f| Box::new(move || f()) as chain_node::driver::run::OnStart);
    let driver = Driver::spawn_with(core, on_start).map_err(StartError::Thread)?;
    Ok(Started { driver, inboxes, proposer })
}

/// What the node knows of itself for the chain's status.
#[derive(Clone, Debug)]
pub struct NodeFacts {
    pub registry_domain: B32,
    /// Whether this computer holds a key.
    pub has_keys: bool,
}

/// The chain on this computer, as status reads it. It holds the driver's
/// snapshot reader, never the driver: whoever reads it never keeps the
/// engine running nor waits for its end.
#[derive(Clone)]
pub enum ChainOnNode {
    /// No chain is open: this release carries no genesis, or a devnet was
    /// made without one. The API reads it as not open yet: no network, no
    /// start day.
    NoGenesis { detail: String },
    /// The genesis checked, its store, index and engine opening on the
    /// chain's own thread, after the daily path and the network started
    /// (the node review's H1). A restart's replay runs here. The API reads
    /// it as catching up (before the start day, before start), and it
    /// signs nothing.
    Opening { genesis: Arc<Genesis> },
    /// Not running: no genesis in this release, turned off, or a start
    /// that failed. `detail` is status's words.
    Off {
        reason: ChainReason,
        detail: String,
        genesis: Option<Arc<Genesis>>,
        /// Who fixes it ([`Fix`]): an open that failed on the store's lock
        /// or its disk is the holder's; anything else, a release's.
        fix: Fix,
    },
    Running {
        snapshots: Snapshots,
        genesis: Arc<Genesis>,
        /// A duties port is wired ([`Started::proposer`]).
        proposer: bool,
    },
}

impl ChainOnNode {
    /// The driver's snapshot, while there is a driver.
    pub fn snapshot(&self) -> Option<Arc<Snapshot>> {
        match self {
            ChainOnNode::Running { snapshots, .. } => Some(snapshots.read()),
            ChainOnNode::Off { .. } | ChainOnNode::NoGenesis { .. } | ChainOnNode::Opening { .. } => None,
        }
    }

    /// The genesis, once checked.
    pub fn genesis(&self) -> Option<&Arc<Genesis>> {
        match self {
            ChainOnNode::Opening { genesis } | ChainOnNode::Running { genesis, .. } => Some(genesis),
            ChainOnNode::Off { genesis, .. } => genesis.as_ref(),
            ChainOnNode::NoGenesis { .. } => None,
        }
    }

    /// Why the chain stopped on this computer, for CHAIN_OFF: a driver that
    /// ended for any cause but the validator's own stop, a restart refused
    /// as too old, or an open that failed. `None` while it starts or runs,
    /// with no genesis, or turned off in config.toml. A failed store write
    /// is the holder's to fix (the disk); every other stop, a fixed
    /// release's.
    pub fn stopped(&self) -> Option<ChainStop> {
        match self {
            ChainOnNode::NoGenesis { .. }
            | ChainOnNode::Opening { .. }
            | ChainOnNode::Off { reason: ChainReason::Config, .. } => None,
            ChainOnNode::Off { detail, fix, .. } => Some(ChainStop { code: None, fix: *fix, detail: detail.clone() }),
            ChainOnNode::Running { snapshots, .. } => stop_of_snapshot(&snapshots.read()),
        }
    }

    /// What `GET /chain` takes from the node: `peers` is how many peers
    /// that carry the chain are up, `catch_up` sync's progress while it
    /// catches up.
    pub fn info(&self, facts: &NodeFacts, peers: usize, catch_up: Option<CatchUp>) -> ChainInfo {
        let (genesis, run, proposer) = match self {
            ChainOnNode::NoGenesis { detail } => (None, Seen::NoGenesis { detail: detail.clone() }, false),
            ChainOnNode::Opening { genesis } => (Some(genesis), Seen::Opening, false),
            ChainOnNode::Off { reason, detail, genesis, .. } => {
                (genesis.as_ref(), Seen::Off { reason: *reason, detail: detail.clone() }, false)
            }
            ChainOnNode::Running { snapshots, genesis, proposer } => {
                (Some(genesis), Seen::Driver(snapshots.read()), *proposer)
            }
        };
        let schedule = genesis.map(|g| Arc::new(g.schedule.clone()));
        // The currency is entry 0's until a release carries the switch,
        // which reads the rules in force (rule versions 2 and 3 keep it).
        let rules = genesis.and_then(|g| g.schedule.rules(0).cloned());
        let chain = genesis.map(|g| (g.activation_ms(), &g.schedule));
        let (state, reason, off_detail) = state(&run, chain, peers, catch_up.is_some());
        ChainInfo {
            state,
            reason,
            off_detail,
            // Keys alone propose nothing: a duties port must be wired. A
            // home over Tor makes blocks in its turns as any validator does,
            // and did in rc.16 and rc.17, which said it didn't.
            proposes: proposer && facts.has_keys,
            proposes_why: None,
            network_id: genesis.map(|g| *g.network_id()),
            registry_domain: facts.registry_domain,
            start_day: genesis.map(|g| (g.activation_ms() / DAY_MS) as u32),
            start_ms: genesis.map(|g| g.activation_ms()),
            currency: currency(rules.as_ref()),
            switch: None,
            catch_up: catch_up.filter(|_| state == ChainState::CatchingUp),
            schedule,
            // The run's sync handle and the bridge fill it
            // ([`super::run::ChainRun::info`]).
            sync: None,
            // The run's board fills it ([`super::run::ChainRun::info`]).
            own_turns: Vec::new(),
            own_turns_day: None,
            refetch: None,
            // The chain's switch to TDH days, from the release's constant;
            // whether this computer follows, the run's backfill fills.
            tdh_days: genesis.and_then(|g| {
                let x = chain_node::tdh_from::switch_slot(g.network_id(), &g.schedule);
                (x != 0).then(|| node_api::chain::TdhDays {
                    from_ms: (x != chain_node::tdh_from::NEVER).then(|| g.schedule.slot_start_ms(x)).flatten(),
                    follows: None,
                    missing: None,
                })
            }),
        }
    }
}

/// The chain as status reads it: off before the driver, or the driver's
/// last snapshot.
enum Seen {
    NoGenesis {
        detail: String,
    },
    /// The store, index and engine opening: catching up, signing nothing.
    Opening,
    Off {
        reason: ChainReason,
        detail: String,
    },
    Driver(Arc<Snapshot>),
}

/// The state, its reason and status's words, from what was seen: T0 not
/// come yet is `before_start`; a driver that ended is off (with the code
/// of a halt) or stopped (too old to restart); no peer is `no_peers`; sync
/// behind is `catching_up`; nothing finalized for three times the usual
/// time is `stalled`.
fn state(
    run: &Seen,
    chain: Option<(u64, &Schedule)>,
    peers: usize,
    catching_up: bool,
) -> (ChainState, Option<ChainReason>, Option<String>) {
    let s = match run {
        Seen::NoGenesis { detail } => return (ChainState::BeforeStart, None, Some(detail.clone())),
        Seen::Opening => return (ChainState::CatchingUp, None, None),
        Seen::Off { reason, detail } => return (ChainState::Off, Some(*reason), Some(detail.clone())),
        Seen::Driver(s) => s,
    };
    match &s.run {
        Run::Off(off) => return (ChainState::Off, Some(ChainReason::Error), Some(off_words(off))),
        Run::TooOld { down_ms, bound_ms, .. } => {
            return (ChainState::Stopped, Some(ChainReason::ReleaseTooOld), Some(too_old_words(*down_ms, *bound_ms)));
        }
        Run::Starting | Run::Running => {}
    }
    // 8.7: the network follows blocks this release can't (P61 3.3); or the
    // release list's start of rules this release can't run (sync::rules).
    if let Follow::Stopped(words) = &s.follows {
        return (ChainState::Stopped, Some(ChainReason::ReleaseTooOld), Some(words.clone()));
    }
    if chain.is_some_and(|(t0, _)| s.now.ms < t0) {
        return (ChainState::BeforeStart, None, None);
    }
    if peers == 0 {
        return (ChainState::NoPeers, None, None);
    }
    if catching_up {
        return (ChainState::CatchingUp, None, None);
    }
    if chain.is_some_and(|(_, sched)| stalled(s, sched)) {
        return (ChainState::Stalled, None, None);
    }
    (ChainState::Live, None, None)
}

/// Whether `s` stopped as this release is too old to follow the chain:
/// the network follows blocks it can't (P61 3.3, 8.7), or a restart was
/// refused as too old. `GET /chain`'s `stopped`, `release_too_old`.
pub fn release_too_old(s: &Snapshot) -> bool {
    matches!(s.run, Run::TooOld { .. }) || matches!(s.follows, Follow::Stopped(_))
}

/// Why a driver's snapshot stops the chain on this computer, for
/// CHAIN_OFF: its run's end ([`stop_of`]), else 8.7's stop, when the
/// network follows blocks this release can't hold as valid (P61 3.3). The
/// stop is a release's to fix; daily TDH signing goes on, and the chain
/// follows again once it holds the block.
pub fn stop_of_snapshot(s: &Snapshot) -> Option<ChainStop> {
    stop_of(&s.run).or_else(|| match &s.follows {
        Follow::Stopped(words) => Some(ChainStop { code: None, fix: Fix::Release, detail: words.clone() }),
        Follow::CatchingUp | Follow::Following => None,
    })
}

/// Why a driver's run stopped, for CHAIN_OFF: `None` while it starts or
/// runs, or when the validator stopped it. A failed store write is the
/// holder's to fix (the disk); every other end, a fixed release's.
pub fn stop_of(run: &Run) -> Option<ChainStop> {
    match run {
        Run::Starting | Run::Running => None,
        Run::Off(off) if off.cause == Cause::Shutdown => None,
        Run::Off(off) => {
            let fix = if off.cause == Cause::Store { Fix::Disk } else { Fix::Release };
            Some(ChainStop { code: off.code, fix, detail: off_words(off) })
        }
        Run::TooOld { down_ms, bound_ms, .. } => {
            Some(ChainStop { code: None, fix: Fix::Release, detail: too_old_words(*down_ms, *bound_ms) })
        }
    }
}

/// The words for a restart refused as too old.
/// The words for a restart refused as too old, its release's checkpoint as
/// old (R2's restart half fetches the chain again from a younger one).
/// `down_ms` goes to the log; the holder reads the bound in days, 6 at
/// launch.
fn too_old_words(down_ms: u64, bound_ms: u64) -> String {
    tracing::debug!(down_h = down_ms / 3_600_000, bound_h = bound_ms / 3_600_000, "chain: a restart too old");
    let span = match bound_ms / 86_400_000 {
        0 => format!("{} hours", bound_ms / 3_600_000),
        1 => "a day".to_string(),
        d => format!("{d} days"),
    };
    format!("Your validator was off for more than {span}. It starts again with the next release.")
}

/// The words for an engine that turned off, its code first when it halted
/// (0xF001, INVARIANT, for the node's own fault).
fn off_words(off: &Off) -> String {
    let what = match off.cause {
        Cause::Panic => "the chain's engine stopped after a fault",
        Cause::Halt => "the chain's engine halted",
        Cause::Store => "the chain's store failed",
        Cause::Engine => "the chain's engine stopped after an error",
        Cause::Start => "the chain's engine didn't start",
        Cause::Shutdown => "the chain's engine stopped",
    };
    let code = off.code.map(|c| format!(" (0x{c:04X})")).unwrap_or_default();
    if off.detail.is_empty() {
        format!("{what}{code}")
    } else {
        format!("{what}{code}: {}", off.detail)
    }
}

/// Half epochs without a newer finalized checkpoint past which the chain
/// is `stalled`: three times the typical time to finality, two and a half
/// epochs (a block's epoch is final two epochs on, half an epoch after the
/// block on average), as the API's `final_after_ms` has it.
const STALLED_HALF_EPOCHS: u64 = 15;

/// Whether the finalized checkpoint is that far behind the clock's slot, in
/// the epochs of the slot's rule set. Before any checkpoint finalizes,
/// genesis's is the anchor's, epoch 0.
fn stalled(s: &Snapshot, sched: &Schedule) -> bool {
    let Some(epoch_slots) = sched.rules_at(s.now.slot).map(|r| u64::from(r.slots_per_epoch)) else { return false };
    let finalized_epoch = s.finalized.map_or(0, |f| f.epoch);
    let behind = s.now.slot.saturating_sub(finalized_epoch.saturating_mul(epoch_slots));
    behind.saturating_mul(2) > STALLED_HALF_EPOCHS.saturating_mul(epoch_slots)
}

/// The chain's currency in rule set `rules`: `$fake6529` in rule version 1,
/// a test asset; `$6529` once a release switches.
fn currency(rules: Option<&Rules>) -> Currency {
    let fake = chain_tx::ids::asset_fake6529();
    let asset = rules.map_or(fake, |r| r.currency_asset);
    let real = asset == chain_tx::ids::asset_6529();
    Currency {
        symbol: if real { "$6529" } else { "$fake6529" }.into(),
        asset_id: node_api::hex::h32(&asset),
        decimals: 18,
        test: !real,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use chain_block::anchor::GenesisFiles;
    use chain_block::testing::{self, Keyed, NID};
    use chain_node::engine::daily::GivenDays;
    use chain_node::genesis::from_files;
    use chain_node::sm::forkchoice::ChainCheckpoint;
    use chain_node::store::mem::MemStore;
    use chain_tx::schedule::encode_schedule_file;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    /// A clock a test sets.
    #[derive(Default)]
    struct TestTime {
        ms: AtomicU64,
        trusted: AtomicBool,
    }

    impl Time for TestTime {
        fn now_ms(&self) -> u64 {
            self.ms.load(Ordering::SeqCst)
        }
        fn may_sign(&self) -> bool {
            self.trusted.load(Ordering::SeqCst)
        }
    }

    /// The test chain's genesis, built as a devnet folder's would be.
    pub(crate) fn genesis() -> Arc<Genesis> {
        let sched = testing::sched(vec![]);
        let schedule = encode_schedule_file(&sched.entries()[..1]).unwrap();
        let roster = testing::roster_file();
        let files = GenesisFiles { reservations: None, roster: &roster, schedule: &schedule };
        Arc::new(from_files(&NID, &chain_tx::consensus::registry_domain(), &files, &Keyed).unwrap())
    }

    fn facts() -> NodeFacts {
        NodeFacts { registry_domain: [3; 32], has_keys: true }
    }

    fn until(what: &str, mut cond: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(20);
        while !cond() {
            assert!(Instant::now() < end, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The engine opens on a new store from the anchor and runs once the
    /// clock is trusted; before T0 the chain is `before_start`, after it
    /// `live` with a peer, `no_peers` without and `catching_up` while sync
    /// is behind. The validator's hook runs first on the `chain` thread
    /// (ENGINE.md 1: below normal priority).
    #[test]
    fn the_engine_starts_on_its_genesis_and_says_how_it_runs() {
        let g = genesis();
        let time = Arc::new(TestTime::default());
        time.ms.store(g.activation_ms().saturating_sub(5_000), Ordering::SeqCst);
        let ran_on: Arc<std::sync::Mutex<Vec<Option<String>>>> = Arc::default();
        let r = ran_on.clone();
        let hook: OnThread =
            Arc::new(move || r.lock().unwrap().push(std::thread::current().name().map(str::to_string)));
        let start_on = |store: MemStore| {
            start(ChainStart {
                genesis: g.clone(),
                store,
                daily: Arc::new(GivenDays::new()),
                bls: Arc::new(Keyed),
                time: time.clone(),
                ports: Ports::default(),
                caps: Caps::default(),
                on_thread: Some(hook.clone()),
                release: None,
                tdh_from: None,
                membership: None,
            })
            .unwrap()
        };
        let Started { driver, inboxes, proposer } = start_on(MemStore::new());
        assert!(!proposer, "no duties port wired");
        assert!(inboxes.api.is_open());
        until("a pass", || driver.snapshot().passes > 0);
        assert_eq!(*ran_on.lock().unwrap(), vec![Some("chain".to_string())], "the hook ran once, on `chain`");
        assert_eq!(driver.snapshot().run, Run::Starting, "fork choice waits for a trusted clock");
        time.trusted.store(true, Ordering::SeqCst);
        until("running", || driver.snapshot().run == Run::Running);
        // Keys alone propose nothing: the proposer follows the duties port.
        let unwired = ChainOnNode::Running { snapshots: driver.snapshots(), genesis: g.clone(), proposer: false };
        assert!(!unwired.info(&facts(), 1, None).proposes, "keys, but no duties wired");
        let on = ChainOnNode::Running { snapshots: driver.snapshots(), genesis: g.clone(), proposer: true };
        assert!(on.info(&facts(), 1, None).proposes);
        let info = on.info(&facts(), 1, None);
        assert_eq!((info.state, info.reason), (ChainState::BeforeStart, None));
        assert_eq!(info.start_day, Some((g.activation_ms() / DAY_MS) as u32));
        assert_eq!(info.network_id, Some(NID));
        assert_eq!(info.currency.symbol, "$fake6529");
        assert!(info.currency.test);
        assert!(info.schedule.is_some());
        time.ms.store(g.activation_ms() + 1_000, Ordering::SeqCst);
        until("a pass after T0", || driver.snapshot().now.ms > g.activation_ms());
        assert_eq!(on.info(&facts(), 1, None).state, ChainState::Live);
        assert!(on.stopped().is_none(), "running: no CHAIN_OFF");
        assert_eq!(on.info(&facts(), 0, None).state, ChainState::NoPeers);
        let behind = CatchUp { have: 1, target: 9, seconds_left: None };
        let info = on.info(&facts(), 1, Some(behind.clone()));
        assert_eq!((info.state, info.catch_up), (ChainState::CatchingUp, Some(behind)));
        driver.stop();
    }

    /// A release without a genesis isn't open yet: before its start, with
    /// no network and no start day, and status's words.
    #[test]
    fn no_genesis_is_not_open_yet() {
        let none: ChainOnNode = ChainOnNode::NoGenesis { detail: "no genesis in this release".into() };
        let info = none.info(&facts(), 2, None);
        assert_eq!((info.state, info.reason), (ChainState::BeforeStart, None));
        assert_eq!((info.network_id, info.start_day, info.schedule.is_none()), (None, None, true));
        assert_eq!(info.off_detail.as_deref(), Some("no genesis in this release"));
        assert!(none.snapshot().is_none());
    }

    /// A chain that is off says why, with no genesis or with one; a home
    /// over Tor doesn't propose and says why; a computer without keys
    /// proposes nothing.
    #[test]
    fn an_off_chain_says_why() {
        let off: ChainOnNode = ChainOnNode::Off {
            reason: ChainReason::Config,
            detail: "no genesis in this release".into(),
            genesis: None,
            fix: Fix::Release,
        };
        let info = off.info(&facts(), 3, None);
        assert_eq!((info.state, info.reason), (ChainState::Off, Some(ChainReason::Config)));
        assert_eq!(info.off_detail.as_deref(), Some("no genesis in this release"));
        assert_eq!((info.start_day, info.network_id, info.schedule.is_none()), (None, None, true));
        let keyless = NodeFacts { has_keys: false, ..facts() };
        assert!(!off.info(&keyless, 3, None).proposes);
    }

    /// The driver's end shows in the state: a halt is off with its code,
    /// a restart refused as too old is stopped.
    #[test]
    fn an_engine_that_ended_shows_its_cause() {
        let halted = Snapshot { run: Run::Off(Off::halt(Cause::Halt, "a broken invariant")), ..Snapshot::default() };
        let (seen, reason, words) = state(&Seen::Driver(Arc::new(halted)), None, 4, false);
        assert_eq!((seen, reason), (ChainState::Off, Some(ChainReason::Error)));
        assert_eq!(words.as_deref(), Some("the chain's engine halted (0xF001): a broken invariant"));
        let old = Snapshot {
            run: Run::TooOld { down_ms: 30 * 3_600_000, start_ms: None, clock_ms: 0, bound_ms: 24 * 3_600_000 },
            ..Snapshot::default()
        };
        let (seen, reason, words) = state(&Seen::Driver(Arc::new(old)), None, 4, false);
        assert_eq!((seen, reason), (ChainState::Stopped, Some(ChainReason::ReleaseTooOld)));
        assert_eq!(
            words.unwrap(),
            "Your validator was off for more than a day. It starts again with the next release."
        );
    }

    /// Nothing finalized for three times the usual time is `stalled`.
    #[test]
    fn a_chain_without_finality_for_long_is_stalled() {
        let g = genesis();
        let epoch = u64::from(g.schedule.rules(0).unwrap().slots_per_epoch);
        let at = |slot: u64, finalized_epoch: u64, catching_up: bool| {
            let mut s = Snapshot { run: Run::Running, ..Snapshot::default() };
            s.now.slot = slot;
            s.now.ms = g.activation_ms() + 1;
            s.finalized = Some(ChainCheckpoint { epoch: finalized_epoch, root: [0; 32] });
            state(&Seen::Driver(Arc::new(s)), Some((g.activation_ms(), &g.schedule)), 2, catching_up).0
        };
        assert_eq!(at(10 * epoch, 3, false), ChainState::Live, "7 epochs behind");
        let behind = 10 * epoch + epoch / 2 + 1;
        assert_eq!(at(behind, 3, true), ChainState::CatchingUp, "release walk still advancing");
        assert_eq!(at(behind, 3, false), ChainState::Stalled, "past 7.5 epochs without progress");
    }
}

#[cfg(test)]
mod stop_tests {
    use super::*;

    /// CHAIN_OFF's report (review M3): every end but the validator's own
    /// stop, with the halt's code; a failed store write is the holder's to
    /// fix, every other end a fixed release's.
    #[test]
    fn each_end_of_the_engine_is_a_stop_but_the_validators_own() {
        let halt = stop_of(&Run::Off(Off::halt(Cause::Halt, "a broken invariant"))).expect("a stop");
        assert_eq!((halt.code, halt.fix), (Some(0xF001), Fix::Release));
        assert_eq!(halt.detail, "the chain's engine halted (0xF001): a broken invariant");
        let panic = stop_of(&Run::Off(Off::halt(Cause::Panic, "a pass broke"))).expect("a stop");
        assert_eq!((panic.code, panic.fix), (Some(0xF001), Fix::Release));
        let disk = stop_of(&Run::Off(Off::new(Cause::Store, "no space left"))).expect("a stop");
        assert_eq!((disk.code, disk.fix), (None, Fix::Disk));
        for cause in [Cause::Engine, Cause::Start] {
            let s = stop_of(&Run::Off(Off::new(cause, "x"))).expect("a stop");
            assert_eq!(s.fix, Fix::Release, "{cause:?}");
        }
        let old = Run::TooOld { down_ms: 30 * 3_600_000, start_ms: None, clock_ms: 0, bound_ms: 24 * 3_600_000 };
        let old = stop_of(&old).expect("a stop");
        assert_eq!((old.code, old.fix), (None, Fix::Release));
        assert!(old.detail.starts_with("Your validator was off for more than a day."));
        for run in [Run::Starting, Run::Running, Run::Off(Off::new(Cause::Shutdown, ""))] {
            assert_eq!(stop_of(&run), None, "{run:?}");
        }
    }

    /// Before the driver: an open that failed is a stop; no genesis, or the
    /// chain turned off in config.toml, is none.
    #[test]
    fn an_open_that_failed_is_a_stop_and_no_chain_is_none() {
        let failed: ChainOnNode = ChainOnNode::Off {
            reason: ChainReason::Error,
            detail: "the chain's store: denied".into(),
            genesis: None,
            fix: Fix::Disk,
        };
        let s = failed.stopped().expect("a stop");
        assert_eq!((s.code, s.fix, s.detail.as_str()), (None, Fix::Disk, "the chain's store: denied"));
        let config: ChainOnNode = ChainOnNode::Off {
            reason: ChainReason::Config,
            detail: "turned off".into(),
            genesis: None,
            fix: Fix::Release,
        };
        assert_eq!(config.stopped(), None);
        let none: ChainOnNode = ChainOnNode::NoGenesis { detail: "no genesis".into() };
        assert_eq!(none.stopped(), None);
    }

    /// 8.7's stop (P61 3.3): a driver whose follow state is stopped shows
    /// the chain as stopped, the release too old, in the stop's words, and
    /// raises CHAIN_OFF as a release's to fix, so daily TDH signing goes on
    /// and the holder is told to update. The engine's own end comes first.
    #[test]
    fn the_stop_rule_shows_stopped_and_raises_chain_off() {
        let words = chain_node::sync::STOPPED;
        let stopped = Snapshot { run: Run::Running, follows: Follow::Stopped(words.into()), ..Snapshot::default() };
        let (seen, reason, detail) = state(&Seen::Driver(Arc::new(stopped.clone())), None, 4, false);
        assert_eq!(
            (seen, reason, detail.as_deref()),
            (ChainState::Stopped, Some(ChainReason::ReleaseTooOld), Some(words))
        );
        let stop = stop_of_snapshot(&stopped).expect("a stop");
        assert_eq!((stop.code, stop.fix, stop.detail.as_str()), (None, Fix::Release, words));
        for follows in [Follow::Following, Follow::CatchingUp] {
            assert_eq!(stop_of_snapshot(&Snapshot { follows, ..stopped.clone() }), None);
        }
        let halted = Snapshot { run: Run::Off(Off::halt(Cause::Halt, "x")), ..stopped };
        assert_eq!(stop_of_snapshot(&halted).map(|s| s.code), Some(Some(0xF001)), "the engine's end first");
    }

    /// While the store, index and engine open (after the daily path, H1),
    /// the chain is catching up and signs nothing, and isn't stopped.
    #[test]
    fn an_opening_chain_is_catching_up_and_not_stopped() {
        let g = super::tests::genesis();
        let opening = ChainOnNode::Opening { genesis: g.clone() };
        let facts = NodeFacts { registry_domain: [3; 32], has_keys: true };
        let info = opening.info(&facts, 3, None);
        assert_eq!((info.state, info.reason, info.proposes), (ChainState::CatchingUp, None, false));
        assert_eq!(info.network_id, Some(*g.network_id()));
        assert_eq!(opening.stopped(), None);
        assert!(opening.snapshot().is_none());
        assert!(opening.genesis().is_some());
    }
}
