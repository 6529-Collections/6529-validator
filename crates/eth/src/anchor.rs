//! The finalized anchor of the checked reads (D118, P53 §11.2): the
//! node's own beacon light client (`lightclient`), run from a configured
//! trusted checkpoint to a finalized execution block hash.
//!
//! Fail-closed rules, after P27 §3.2:
//!
//! 1. **The checkpoint is configured, and checked against several
//!    servers.** The trusted beacon block root comes from the operator's
//!    configuration (or this node's own earlier verified state, see
//!    [`AnchorState`]), never from the server that supplies the bootstrap.
//!    Before it is used, at least [`CheckpointConfig::min_confirmations`]
//!    beacon servers must report it canonical and finalized. A server that
//!    reports it non-canonical does not stop the bootstrap on its own, so
//!    one server cannot veto a checkpoint the others confirm; the
//!    contradiction is reported in the [`CheckpointCheck`] for the operator
//!    to look into. Agreement is not proof (P27 §3.1), but it catches a
//!    mistyped or stale checkpoint before the light client trusts it.
//! 2. **Only what the light client verified counts.** Bootstraps and
//!    updates are verified by `lightclient` (2/3 of the sync committee, no
//!    forced updates, unknown forks rejected); data that fails moves the
//!    request to the next server.
//! 3. **The freshest finality.** Every beacon server is asked for its
//!    latest finality update, and each that verifies is applied; the light
//!    client keeps the newest finalized header, so a stale server cannot
//!    hold the anchor back.
//! 4. **Weak subjectivity.** A store older than the period accepts nothing
//!    and the node needs a fresh checkpoint.
//!
//! The result is a [`FinalizedAnchor`]: an execution block number and hash
//! that every header the scan uses must link to.

use crate::beacon::BeaconClient;
use crate::error::{Error, Result};
use ethverify::B256;
use lightclient::config::{compute_sync_committee_period_at_slot, ForkEntry, MAINNET_GENESIS_TIME, SECONDS_PER_SLOT};
use lightclient::json::{parse_bootstrap, parse_finality_update, parse_updates};
use lightclient::{
    bootstrap_with_schedule, finalized_execution, process_finality_update, process_update, Fork, ForkSchedule, Root,
    Store, MAINNET_GENESIS_VALIDATORS_ROOT,
};
use std::path::Path;
use std::time::SystemTime;

/// Where a finalized anchor came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorSource {
    /// The node's own beacon light client: the finality source of the
    /// VERIFIED class (P53 §11.1).
    LightClient {
        /// The finalized beacon header's slot.
        beacon_slot: u64,
        /// The finalized beacon header's root.
        beacon_root: Root,
    },
    /// Assumed by the caller, for tests and offline replays of recorded
    /// data. A result built on it is never signable.
    Assumed,
}

/// A finalized execution block: the end every linked header chain must
/// reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalizedAnchor {
    number: u64,
    hash: B256,
    source: AnchorSource,
}

impl FinalizedAnchor {
    /// An anchor the caller vouches for: offline fixtures and tests. It is
    /// labelled [`AnchorSource::Assumed`], and nothing built on it can be
    /// signed.
    #[must_use]
    pub fn assumed(number: u64, hash: B256) -> Self {
        FinalizedAnchor { number, hash, source: AnchorSource::Assumed }
    }

    /// The block number.
    #[must_use]
    pub fn number(&self) -> u64 {
        self.number
    }

    /// The block hash.
    #[must_use]
    pub fn hash(&self) -> B256 {
        self.hash
    }

    /// Where it came from.
    #[must_use]
    pub fn source(&self) -> AnchorSource {
        self.source
    }

    /// Whether the node's own light client produced it.
    #[must_use]
    pub fn is_light_client(&self) -> bool {
        matches!(self.source, AnchorSource::LightClient { .. })
    }
}

/// The trusted checkpoint and how it is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointConfig {
    /// A finalized beacon block root, from the operator's configuration.
    pub root: Root,
    /// How many beacon servers must report it canonical and finalized.
    pub min_confirmations: usize,
}

/// The beacon chain a light client follows: its slot clock (genesis time,
/// seconds a slot), the root its sync committees sign under, and its fork
/// schedule. Mainnet's ([`BeaconNetwork::mainnet`]) on every live network;
/// a devnet's local proof-of-stake Ethereum gives its own (node-api
/// `[devnet.ethereum]`), refused on the live networks. The preset stays
/// mainnet's (`lightclient`'s 512-key sync committee, 32-slot epochs,
/// 256-epoch periods): a devnet runs the mainnet preset with short slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconNetwork {
    /// Unix seconds of slot 0.
    pub genesis_time: u64,
    /// Seconds a slot, at least 1.
    pub seconds_per_slot: u64,
    /// The `genesis_validators_root` every signing domain is computed with.
    pub genesis_validators_root: Root,
    /// The forks, the horizon for unknown ones and the weak-subjectivity
    /// period.
    pub forks: ForkSchedule,
}

impl BeaconNetwork {
    /// Ethereum mainnet.
    #[must_use]
    pub const fn mainnet() -> Self {
        BeaconNetwork {
            genesis_time: MAINNET_GENESIS_TIME,
            seconds_per_slot: SECONDS_PER_SLOT,
            genesis_validators_root: MAINNET_GENESIS_VALIDATORS_ROOT,
            forks: ForkSchedule::mainnet(),
        }
    }

    /// Ethereum mainnet with its fork horizon at Unix time `horizon` (the
    /// one in force, the 6529 chain's ethKnownUntil): the first epoch that
    /// starts at or after it is an unknown fork's, so no update signed from
    /// it on is taken. [`BeaconNetwork::mainnet`] at the fallback date.
    #[must_use]
    pub fn mainnet_until(horizon: u64) -> Self {
        let mut n = Self::mainnet();
        let epoch = lightclient::config::epoch_at_or_after_time(MAINNET_GENESIS_TIME, horizon);
        n.forks = n.forks.with_unknown_fork_epoch(epoch);
        n
    }

    /// A network of its own (a devnet's).
    ///
    /// # Errors
    ///
    /// [`Error::Config`] when `seconds_per_slot` is 0.
    pub fn new(
        genesis_time: u64,
        seconds_per_slot: u64,
        genesis_validators_root: Root,
        forks: ForkSchedule,
    ) -> Result<Self> {
        if seconds_per_slot == 0 {
            return Err(Error::Config("a beacon network's seconds_per_slot is at least 1".into()));
        }
        Ok(BeaconNetwork { genesis_time, seconds_per_slot, genesis_validators_root, forks })
    }

    /// A devnet's network from its configured values: each fork's version
    /// and activation epoch, phase 0 to Fulu ([`Fork::ALL`]'s order), and
    /// the epoch from which a fork this build does not know may be active
    /// ([`ForkSchedule::new`]).
    ///
    /// # Errors
    ///
    /// [`Error::Config`] for a schedule `lightclient` refuses (epochs that
    /// decrease, phase 0 not at 0) or a zero `seconds_per_slot`.
    pub fn devnet(
        genesis_time: u64,
        seconds_per_slot: u64,
        genesis_validators_root: Root,
        versions: [[u8; 4]; 7],
        epochs: [u64; 7],
        unknown_fork_epoch: u64,
    ) -> Result<Self> {
        let forks = std::array::from_fn(|i| ForkEntry { fork: Fork::ALL[i], version: versions[i], epoch: epochs[i] });
        let schedule = ForkSchedule::new(forks, unknown_fork_epoch)
            .map_err(|e| Error::Config(format!("a beacon network's fork schedule: {e:?}")))?;
        Self::new(genesis_time, seconds_per_slot, genesis_validators_root, schedule)
    }

    /// Whether this is mainnet, at any fork horizon.
    #[must_use]
    pub fn is_mainnet(&self) -> bool {
        let m = Self::mainnet();
        *self == BeaconNetwork { forks: m.forks.with_unknown_fork_epoch(self.forks.unknown_fork_epoch()), ..m }
    }

    /// The slot at `unix_seconds`.
    #[must_use]
    pub fn slot_at(&self, unix_seconds: u64) -> u64 {
        unix_seconds.saturating_sub(self.genesis_time) / self.seconds_per_slot.max(1)
    }

    /// The start of slot `slot` in Unix seconds, if it is a time a clock can
    /// hold (at most `i64::MAX`). A slot from an unchecked answer can be any
    /// `u64` (B109).
    #[must_use]
    pub fn slot_start(&self, slot: u64) -> Option<u64> {
        slot.checked_mul(self.seconds_per_slot)?.checked_add(self.genesis_time).filter(|&t| i64::try_from(t).is_ok())
    }
}

/// The slot of the mainnet beacon chain at `unix_seconds`.
#[must_use]
pub fn slot_at(unix_seconds: u64) -> u64 {
    BeaconNetwork::mainnet().slot_at(unix_seconds)
}

/// The start of mainnet beacon slot `slot` in Unix seconds, if it is a
/// time a clock can hold (at most `i64::MAX`). A slot from an unchecked
/// answer can be any `u64` (B109).
#[must_use]
pub fn slot_start(slot: u64) -> Option<u64> {
    BeaconNetwork::mainnet().slot_start(slot)
}

/// The current Unix time from the system clock (P53 §10.3: NTP-synchronized).
#[must_use]
pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The most updates the beacon API returns in one request
/// (`MAX_REQUEST_LIGHT_CLIENT_UPDATES`).
pub const MAX_UPDATES_PER_REQUEST: u64 = 128;

/// How far ahead of this node's clock an update's signature slot may be,
/// in seconds: the clock rule's 60 (P53 §13.2, `CLOCK_MAX_OFFSET_SECS`: a
/// node whose clock is off by more does not sign). A clock that is behind
/// by less still follows finality instead of refusing every fresh update.
///
/// The slot order stays checked: an update signed later than the clock
/// plus this is refused, and so is one whose slots are out of order. No
/// rule of P27 §3.2 depends on the clock: an update still needs 2/3 of the
/// sync committee, the finality branch and the next period in sequence,
/// and a sync committee signs only at its own slot.
pub const CLOCK_TOLERANCE_SECS: u64 = 60;

/// An answer refused for its slots (`InvalidSlotOrder`) that was signed
/// after this computer's clock, past [`CLOCK_TOLERANCE_SECS`]: the words
/// that say this clock is behind, and by at least how much. When the clock
/// is wrong every server's answer is refused the same way, and the log said
/// only "slots violate current >= signature > attested >= finalized" for
/// each (an Intel Mac with macOS 12, 2026-11-05). None for an answer the
/// clock is not behind: its slots are out of order by themselves.
#[must_use]
pub fn clock_behind(signature_slot: u64, clock_now: u64) -> Option<String> {
    clock_behind_on(&BeaconNetwork::mainnet(), signature_slot, clock_now)
}

/// [`clock_behind`] on `network`'s slot clock.
#[must_use]
pub fn clock_behind_on(network: &BeaconNetwork, signature_slot: u64, clock_now: u64) -> Option<String> {
    let signed = network.slot_start(signature_slot)?;
    if signed <= clock_now.saturating_add(CLOCK_TOLERANCE_SECS) {
        return None;
    }
    let behind = signed - clock_now;
    let how = if behind < 120 {
        format!("{behind} s")
    } else if behind < 2 * 3600 {
        format!("{} min", behind / 60)
    } else if behind < 2 * 86_400 {
        format!("{} h", behind / 3600)
    } else {
        format!("{} days", behind / 86_400)
    };
    Some(format!(
        "this computer's clock is at least {how} behind (the answer was signed at slot {signature_slot}, {how} after the time this clock shows); set the computer to set its clock automatically"
    ))
}

/// The slots of an answer, for the words of a refusal.
#[derive(Clone, Copy)]
struct Slots {
    signature: u64,
    attested: u64,
    finalized: u64,
}

/// A light-client refusal from `name`. A refusal for the slots' order
/// names the answer's slots and the latest this clock allows, so a log
/// tells a clock behind from an answer out of order; with
/// [`clock_behind`]'s words when the clock is why.
fn refusal(network: &BeaconNetwork, name: &str, error: lightclient::Error, slots: Slots, clock_now: u64) -> String {
    let order = matches!(error, lightclient::Error::InvalidSlotOrder);
    let refused = Error::LightClient { endpoint: Some(name.to_string()), error }.to_string();
    if !order {
        return refused;
    }
    let Slots { signature, attested, finalized } = slots;
    let latest = network.slot_at(clock_now.saturating_add(CLOCK_TOLERANCE_SECS));
    let refused = format!(
        "{refused} (signed at slot {signature}, attested {attested}, finalized {finalized}; this clock allows up to \
         slot {latest})"
    );
    match clock_behind_on(network, signature, clock_now) {
        Some(words) => format!("{refused}: {words}"),
        None => refused,
    }
}

/// Whether `error`, for an answer with `slots`, is this computer's clock
/// being behind: the slots' order refused, and [`clock_behind`] says why.
fn for_clock(network: &BeaconNetwork, error: &lightclient::Error, slots: Slots, clock_now: u64) -> bool {
    matches!(error, lightclient::Error::InvalidSlotOrder)
        && clock_behind_on(network, slots.signature, clock_now).is_some()
}

/// What the beacon servers said about a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointCheck {
    /// Servers that reported it canonical and finalized.
    pub confirmed: usize,
    /// Servers that reported it not canonical: a contradiction to report
    /// (a server on another chain, or a lying one), which on its own does
    /// not stop the bootstrap.
    pub conflicts: Vec<String>,
    /// Servers that did not confirm it for another reason (not finalized
    /// there yet, not known, unreachable).
    pub notes: Vec<String>,
}

/// Asks every beacon server about the checkpoint (rule 1).
///
/// # Errors
///
/// [`Error::Unavailable`] if fewer than `min_confirmations` (at least one)
/// servers report it canonical and finalized; every conflict and note is in
/// the error.
pub fn check_checkpoint(beacon: &BeaconClient, cfg: &CheckpointConfig) -> Result<CheckpointCheck> {
    let mut check = CheckpointCheck { confirmed: 0, conflicts: Vec::new(), notes: Vec::new() };
    let mut asked = std::collections::BTreeSet::new();
    for ep in 0..beacon.len() {
        let server = beacon.endpoint(ep);
        let name = &server.name;
        if !asked.insert(&server.url) {
            check.notes.push(format!("{name} repeats a beacon server already asked"));
            continue;
        }
        match beacon.header_status(ep, &cfg.root) {
            Ok((true, Some(true))) => check.confirmed += 1,
            // Canonical but not (yet) finalized there: no confirmation. A
            // fresh checkpoint can be finalized on one server a moment
            // before another.
            Ok((true, finalized)) => check.notes.push(format!("{name} reports it canonical, finalized {finalized:?}")),
            Ok((false, finalized)) => {
                check.conflicts.push(format!("{name} reports it not canonical (finalized {finalized:?})"));
            }
            Err(e) => check.notes.push(e.to_string()),
        }
    }
    let required = cfg.min_confirmations.max(1);
    if check.confirmed < required {
        let mut attempts = vec![format!("{} of the required {required} servers confirmed it", check.confirmed)];
        attempts.extend(check.conflicts.iter().cloned());
        attempts.extend(check.notes.iter().cloned());
        return Err(Error::Unavailable { what: format!("checkpoint 0x{}", crate::beacon::hex(&cfg.root)), attempts });
    }
    Ok(check)
}

/// The node's light client.
#[derive(Debug, Clone)]
pub struct LightClientAnchor {
    store: Store,
    checkpoint: Option<CheckpointCheck>,
    finality: Vec<String>,
    /// The beacon chain it follows (mainnet on every live network).
    network: BeaconNetwork,
    /// The wall clock a sync reads as answers arrive (`SystemTime::now`; a
    /// test sets its own with [`LightClientAnchor::with_wall_clock`]).
    wall: fn() -> SystemTime,
    /// The last sync refused an answer because this computer's clock is
    /// behind the time it was signed ([`LightClientAnchor::refused_for_clock`]).
    clock_refused: bool,
}

impl LightClientAnchor {
    /// Bootstraps from the configured checkpoint: checks it against the
    /// beacon servers (rule 1), then takes the first bootstrap that
    /// `lightclient` verifies against the root.
    ///
    /// # Errors
    ///
    /// [`Error::Unavailable`] when the checkpoint is not confirmed or no
    /// server's bootstrap verifies; [`Error::LightClient`] when the
    /// checkpoint is older than the weak-subjectivity period.
    pub fn bootstrap(beacon: &BeaconClient, cfg: &CheckpointConfig, now: u64) -> Result<Self> {
        Self::bootstrap_on(&BeaconNetwork::mainnet(), beacon, cfg, now)
    }

    /// [`LightClientAnchor::bootstrap`] on `network`.
    ///
    /// # Errors
    ///
    /// As [`LightClientAnchor::bootstrap`].
    pub fn bootstrap_on(
        network: &BeaconNetwork,
        beacon: &BeaconClient,
        cfg: &CheckpointConfig,
        now: u64,
    ) -> Result<Self> {
        let check = check_checkpoint(beacon, cfg)?;
        let mut lc = Self::bootstrap_unchecked_on(network, beacon, &cfg.root, now)?;
        lc.checkpoint = Some(check);
        Ok(lc)
    }

    /// The beacon chain this light client follows.
    #[must_use]
    pub fn network(&self) -> &BeaconNetwork {
        &self.network
    }

    /// What the servers said about the configured checkpoint, conflicts
    /// included ([`LightClientAnchor::bootstrap`] only).
    #[must_use]
    pub fn checkpoint_check(&self) -> Option<&CheckpointCheck> {
        self.checkpoint.as_ref()
    }

    /// Reads `wall` as the wall clock in [`LightClientAnchor::sync`]
    /// instead of the system's: for tests of a computer that sleeps.
    #[must_use]
    pub fn with_wall_clock(mut self, wall: fn() -> SystemTime) -> Self {
        self.wall = wall;
        self
    }

    /// Whether the last [`LightClientAnchor::sync`] refused an answer
    /// because this computer's clock is behind the slot it was signed in
    /// ([`clock_behind`]): then the clock, not the server, is why, and the
    /// node measures its clock all the same.
    #[must_use]
    pub fn refused_for_clock(&self) -> bool {
        self.clock_refused
    }

    /// The last finalized slot the light client verified, when the last
    /// [`LightClientAnchor::sync`] refused an answer because this computer's
    /// clock is behind ([`LightClientAnchor::refused_for_clock`]): the slot
    /// the node measures its clock from all the same.
    #[must_use]
    pub fn clock_behind_slot(&self) -> Option<u64> {
        self.clock_refused.then(|| self.store.finalized_header().beacon.slot)
    }

    /// What the last [`LightClientAnchor::sync`] heard from each server's
    /// finality update: applied, nothing new, or why it was refused.
    #[must_use]
    pub fn finality_reports(&self) -> &[String] {
        &self.finality
    }

    /// Bootstraps from `root` without asking the servers about it first:
    /// for a root this node verified itself earlier ([`AnchorState`]).
    ///
    /// # Errors
    ///
    /// As [`LightClientAnchor::bootstrap`].
    pub fn bootstrap_unchecked(beacon: &BeaconClient, root: &Root, now: u64) -> Result<Self> {
        Self::bootstrap_unchecked_on(&BeaconNetwork::mainnet(), beacon, root, now)
    }

    /// [`LightClientAnchor::bootstrap_unchecked`] on `network`.
    ///
    /// # Errors
    ///
    /// As [`LightClientAnchor::bootstrap`].
    pub fn bootstrap_unchecked_on(
        network: &BeaconNetwork,
        beacon: &BeaconClient,
        root: &Root,
        now: u64,
    ) -> Result<Self> {
        let schedule = network.forks;
        let mut attempts = Vec::new();
        for ep in beacon.order() {
            let name = beacon.endpoint(ep).name.clone();
            let attempt = beacon.bootstrap(ep, root).and_then(|text| {
                let data = parse_bootstrap(&text, &schedule)
                    .map_err(|error| Error::LightClient { endpoint: Some(name.clone()), error })?;
                bootstrap_with_schedule(schedule, root, &data)
                    .map_err(|error| Error::LightClient { endpoint: Some(name.clone()), error })
            });
            match attempt {
                Ok(store) => {
                    store
                        .check_weak_subjectivity(network.slot_at(now))
                        .map_err(|error| Error::LightClient { endpoint: None, error })?;
                    return Ok(LightClientAnchor {
                        store,
                        checkpoint: None,
                        finality: Vec::new(),
                        network: *network,
                        wall: SystemTime::now,
                        clock_refused: false,
                    });
                }
                Err(e) => attempts.push(e.to_string()),
            }
        }
        Err(Error::Unavailable { what: format!("bootstrap at 0x{}", crate::beacon::hex(root)), attempts })
    }

    /// The light-client store.
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Follows the chain to the latest finality the servers can show: one
    /// best update per sync-committee period up to the current one, then
    /// every server's latest finality update, of which the light client
    /// keeps the freshest that verifies. Data that fails verification never
    /// changes the store.
    ///
    /// `now` is the Unix time when the sync starts. Each answer is checked
    /// against the clock when it arrives (`now` plus the time the sync has
    /// taken so far), with [`CLOCK_TOLERANCE_SECS`]: over Tor a sync can
    /// take a minute, and an update signed after it began is not from the
    /// future.
    ///
    /// # Errors
    ///
    /// [`Error::LightClient`] with `WeakSubjectivityExpired` when the
    /// store is too old; [`Error::Unavailable`] when no server can advance
    /// the store to the current period.
    pub fn sync(&mut self, beacon: &BeaconClient, now: u64) -> Result<FinalizedAnchor> {
        self.clock_refused = false;
        let schedule = *self.store.schedule();
        let network = self.network;
        let current_slot = network.slot_at(now);
        self.store
            .check_weak_subjectivity(current_slot)
            .map_err(|error| Error::LightClient { endpoint: None, error })?;
        let current_period = compute_sync_committee_period_at_slot(current_slot);
        let gvr = &network.genesis_validators_root;
        // The latest slot an answer may be signed in, read when it arrives.
        // Time asleep counts (B151): an `Instant` stops while the computer
        // sleeps (macOS's CLOCK_UPTIME_RAW, Linux's CLOCK_MONOTONIC), so a
        // sync that spanned a sleep read its clock that much behind and
        // refused every fresh answer as signed in the future. The wall
        // clock's own advance since the start counts too; a wall clock set
        // back counts nothing. Each advance keeps its fraction of a second
        // and only the larger one's whole seconds count, so the clock never
        // runs ahead of the time that passed. Read as a difference of whole
        // Unix seconds, the wall clock counted a second 1 ms after a sync
        // began at x.999 s, and an update signed up to a second past the
        // tolerance was applied (the B65 test failed so on macOS CI).
        let started = std::time::Instant::now();
        let wall = self.wall;
        let wall_started = wall();
        let clock_now = || {
            let walled = wall().duration_since(wall_started).unwrap_or_default();
            now.saturating_add(started.elapsed().max(walled).as_secs())
        };
        let answer_slot = || network.slot_at(clock_now().saturating_add(CLOCK_TOLERANCE_SECS));

        // Periods: each round asks for the store's period onwards.
        loop {
            let period = self.store.finalized_period();
            if period >= current_period && self.store.next_sync_committee().is_some() {
                break;
            }
            let count = (current_period.saturating_sub(period) + 1).min(MAX_UPDATES_PER_REQUEST);
            let before = (period, self.store.next_sync_committee().is_some());
            let mut attempts = Vec::new();
            for ep in beacon.order() {
                let name = beacon.endpoint(ep).name.clone();
                let updates = match beacon.updates(ep, period, count).and_then(|t| {
                    parse_updates(&t, &schedule)
                        .map_err(|error| Error::LightClient { endpoint: Some(name.clone()), error })
                }) {
                    Ok(u) => u,
                    Err(e) => {
                        attempts.push(e.to_string());
                        continue;
                    }
                };
                let slot = answer_slot();
                for u in &updates {
                    match process_update(&mut self.store, u, slot, gvr) {
                        Ok(_) | Err(lightclient::Error::NotRelevant) => {}
                        Err(error) => {
                            let slots = Slots {
                                signature: u.signature_slot,
                                attested: u.attested_header.beacon.slot,
                                finalized: u.finalized_header.beacon.slot,
                            };
                            self.clock_refused |= for_clock(&network, &error, slots, clock_now());
                            attempts.push(refusal(&network, &name, error, slots, clock_now()));
                            break;
                        }
                    }
                }
                if (self.store.finalized_period(), self.store.next_sync_committee().is_some()) != before {
                    break;
                }
            }
            if (self.store.finalized_period(), self.store.next_sync_committee().is_some()) == before {
                if self.store.finalized_period() >= current_period {
                    // The current period's committee is known; the next one
                    // may not be published yet.
                    break;
                }
                if self.store.finalized_period() + 1 == current_period && self.store.next_sync_committee().is_some() {
                    // Just past a period's boundary no server can finalize
                    // into the new period yet, so none has its update (rc.5
                    // known issue 14: "light-client updates from period 1898
                    // to 1899" unavailable on every node for a while). The
                    // committee that signs the new period is the one the
                    // store already holds as next, so the finality updates
                    // below verify and move the store into it.
                    break;
                }
                return Err(Error::Unavailable {
                    what: format!("light-client updates from period {period} to {current_period}"),
                    attempts,
                });
            }
        }

        // The latest finality: every server is asked, and each update that
        // verifies is applied. The store only moves forward, so it ends at
        // the freshest one, and a stale server cannot hold it back.
        let mut reports = Vec::new();
        let mut verified = 0;
        for ep in 0..beacon.len() {
            let name = beacon.endpoint(ep).name.clone();
            let applied = beacon.finality_update(ep).map_err(|e| e.to_string()).and_then(|t| {
                let u = parse_finality_update(&t, &schedule)
                    .map_err(|error| Error::LightClient { endpoint: Some(name.clone()), error }.to_string())?;
                let slot = u.finalized_header.beacon.slot;
                match process_finality_update(&mut self.store, &u, answer_slot(), gvr) {
                    Ok(_) => Ok(format!("{name}: finalized slot {slot} applied")),
                    Err(lightclient::Error::NotRelevant) => Ok(format!("{name}: finalized slot {slot}, nothing new")),
                    Err(error) => {
                        let slots = Slots {
                            signature: u.signature_slot,
                            attested: u.attested_header.beacon.slot,
                            finalized: slot,
                        };
                        self.clock_refused |= for_clock(&network, &error, slots, clock_now());
                        Err(refusal(&network, &name, error, slots, clock_now()))
                    }
                }
            });
            match applied {
                Ok(note) => {
                    verified += 1;
                    reports.push(note);
                }
                Err(e) => reports.push(e),
            }
        }
        self.finality = reports;
        if verified == 0 {
            return Err(Error::Unavailable {
                what: "a light-client finality update".into(),
                attempts: self.finality.clone(),
            });
        }
        self.finalized()
    }

    /// The store's finalized execution block.
    ///
    /// # Errors
    ///
    /// [`Error::LightClient`] before Capella.
    pub fn finalized(&self) -> Result<FinalizedAnchor> {
        let (number, hash) =
            finalized_execution(&self.store).map_err(|error| Error::LightClient { endpoint: None, error })?;
        let beacon = &self.store.finalized_header().beacon;
        Ok(FinalizedAnchor {
            number,
            hash: B256::from(hash),
            source: AnchorSource::LightClient { beacon_slot: beacon.slot, beacon_root: beacon.hash_tree_root() },
        })
    }

    /// This node's verified state, to bootstrap from next time.
    #[must_use]
    pub fn state(&self) -> AnchorState {
        let beacon = &self.store.finalized_header().beacon;
        AnchorState {
            beacon_root: beacon.hash_tree_root(),
            beacon_slot: beacon.slot,
            genesis_validators_root: self.network.genesis_validators_root,
        }
    }
}

/// The last finalized beacon block this node's light client verified: a
/// checkpoint for the next start, valid within the weak-subjectivity
/// period. It is this node's own result, so it needs no servers' word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorState {
    /// The finalized beacon block root.
    pub beacon_root: Root,
    /// Its slot.
    pub beacon_slot: u64,
    /// The network's `genesis_validators_root` ([`BeaconNetwork`]): a state
    /// starts only a light client of the same network.
    pub genesis_validators_root: Root,
}

impl AnchorState {
    /// Writes the state as two lines of text, atomically, and a third with
    /// the network's root when it is not mainnet's (a mainnet file stays as
    /// every release before wrote it).
    ///
    /// # Errors
    ///
    /// [`Error::Store`] on an I/O failure.
    pub fn save(&self, path: &Path) -> Result<()> {
        let io = |e: std::io::Error| Error::store(format!("{}: {e}", path.display()));
        let tmp = path.with_extension("tmp");
        let mut text = format!("0x{}\n{}\n", crate::beacon::hex(&self.beacon_root), self.beacon_slot);
        if self.genesis_validators_root != MAINNET_GENESIS_VALIDATORS_ROOT {
            text.push_str(&format!("0x{}\n", crate::beacon::hex(&self.genesis_validators_root)));
        }
        std::fs::write(&tmp, text).map_err(io)?;
        std::fs::rename(&tmp, path).map_err(io)
    }

    /// Whether this state is of `network`: only then does it start its
    /// light client.
    #[must_use]
    pub fn is_of(&self, network: &BeaconNetwork) -> bool {
        self.genesis_validators_root == network.genesis_validators_root
    }

    /// Reads a saved state, if the file exists.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] on an I/O failure or a malformed file.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::store(format!("{}: {e}", path.display()))),
        };
        let mut lines = text.lines();
        let bad = || Error::store(format!("{} is not an anchor state", path.display()));
        let beacon_root = lightclient::json::hex_bytes::<32>(lines.next().ok_or_else(bad)?).map_err(|_| bad())?;
        let beacon_slot = lines.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
        // A file of two lines is mainnet's (every release before wrote two).
        let genesis_validators_root = match lines.next().map(str::trim).filter(|l| !l.is_empty()) {
            Some(l) => lightclient::json::hex_bytes::<32>(l).map_err(|_| bad())?,
            None => MAINNET_GENESIS_VALIDATORS_ROOT,
        };
        Ok(Some(AnchorState { beacon_root, beacon_slot, genesis_validators_root }))
    }
}
