//! The node's Ethereum source and computation (`docs/node/ARCHITECTURE.md`,
//! "Data source" and "Compute"): lane dual-checked.
//!
//! | Item | Port | Does |
//! | --- | --- | --- |
//! | [`EthSource`] | `DataSource<Input = CycleData>` | The eth crate's checked reads: the light client, the cutoff, the receipt scan, the floors, the history (the full check; or `eth_getLogs` on trust in the development mode), OWN_NODE when the own consensus client's finality matches the light client's |
//! | [`ReplaySource`] | `DataSource<Input = CycleData>` | A devnet's recorded (or synthetic) cycles on its accelerated clock |
//! | [`served`] | `DataSource::history_page` | `sync/history` pages of a history the node holds, from its store, for a joining node (D130) |
//! | [`DualCompute`] | `Compute<Input = CycleData>` | tdh-core and tdh-b on the same input, every value compared (D125), and the optional Python reference ([`python`]); the trees, the cycle root, the diagnostics, the weights; the gate |
//!
//! The eth transport (direct or Tor) is passed in: node-outbound builds it.
//!
//! # What can be signed
//!
//! A vote is signed only over a `node_api::SignableRoot`, and [`DualCompute`]
//! makes one only when both implementations agreed and the input's history
//! allows it:
//!
//! | Input | History | Gate |
//! | --- | --- | --- |
//! | [`CycleData::FullCheck`] | every block from A_N's deployment checked here (D118) | `SignableRoot::checked`, through `eth::SignableInput` |
//! | [`CycleData::NetworkAgreed`] | the network's agreed bundle (D130), the agreed root reproduced here, every later block checked | `SignableRoot::checked`, through `eth::SignableInput` |
//! | [`CycleData::AgreedBundle`] | the agreed cycle itself, from the bundle, before or after the root is reproduced | none: recorded, reported, never signed |
//! | [`CycleData::Replay`] | a devnet's recorded or synthetic cycle | `SignableRoot::devnet_replay`, refused on mainnet's NETWORK_ID |
//! | [`CycleData::ReplayAgreedBundle`] | a devnet late joiner's agreed cycle, from the bundle peers served | none: recorded, reported, never signed |
//! | [`CycleData::ReplayNetworkAgreed`] | a devnet late joiner's later cycle: the bundle, its agreed root reproduced, then its own replayed blocks | `SignableRoot::devnet_replay`, refused on mainnet's NETWORK_ID |
//! | [`CycleData::Unchecked`] | `eth_getLogs` on trust | none: recorded, reported, never signed |
//!
//! An unchecked input's type, `eth::CanonicalInput<eth::UncheckedHistory>`,
//! has no `signable()` method, so it cannot reach `SignableRoot::checked`:
//!
//! ```compile_fail
//! fn f(i: &eth::CanonicalInput<eth::UncheckedHistory>, h: &node_api::types::CycleHeader,
//!      s: &node_api::types::SourceEvidence, d: &node_api::types::DualRunReport,
//!      n: &node_api::NetworkParams) {
//!     let _ = node_api::SignableRoot::checked(i.signable(), h, s, d, n);
//! }
//! ```

#![forbid(unsafe_code)]

pub mod dual;
pub mod faults;
pub mod python;
pub mod recorded;
pub mod replay;
pub mod served;
pub mod sm;
pub mod source;
pub mod synthetic;

pub use replay::ReplaySource;

/// A store in the mainnet format for the tests (shared with the node's).
#[cfg(test)]
#[path = "../tests/support/mainnet_store.rs"]
mod mainnet_store;
pub use source::{light_retry_pause, EthParams, EthSource, LIGHT_RETRY_PAUSES};

use eth::history::History;
use eth::CanonicalInput;
use node_api::gate::GateError;
use node_api::ports::{Compute, ComputeContext, ComputeOutcome, Computed, Prepared};
use node_api::types::{ComputedCycle, ComputedRecords, CycleHeader, DualRunReport, HistoryKind, IdentityWeights};
use node_api::{SignableRoot, B32};
use protocol::messages::{Diagnostics, NotSignedReason};
use std::sync::Arc;
use std::time::Instant;

/// A cycle's input, from either source. Only `FullCheck` and
/// `NetworkAgreed` reach `SignableRoot::checked`; `Replay` reaches only
/// `SignableRoot::devnet_replay`; `AgreedBundle` and `Unchecked` reach
/// neither.
#[derive(Debug)]
pub enum CycleData {
    /// Every block checked (D118).
    FullCheck(eth::CanonicalInput<eth::FullCheck>),
    /// A cycle after the agreed one (D130): the agreed bundle, whose root
    /// this node reproduced, then every block checked here.
    NetworkAgreed(eth::CanonicalInput<eth::NetworkAgreed>),
    /// The agreed cycle M from the bundle alone: computed to reproduce the
    /// agreed root, never signed.
    AgreedBundle(eth::CanonicalInput<eth::ProofAnchored>),
    /// A devnet's recorded or synthetic cycle.
    Replay(eth::CanonicalInput<eth::UncheckedHistory>),
    /// A devnet's late joiner (D130): the agreed cycle M from the bundle
    /// peers served, computed to reproduce the agreed root, never signed
    /// (the devnet's `AgreedBundle`).
    ReplayAgreedBundle(eth::CanonicalInput<eth::UncheckedHistory>),
    /// A devnet's late joiner after it reproduced the agreed root: the
    /// bundle, then its own replayed blocks. Signable only through
    /// `SignableRoot::devnet_replay` (the devnet's `NetworkAgreed`).
    ReplayNetworkAgreed(eth::CanonicalInput<eth::UncheckedHistory>),
    /// `eth_getLogs` history on trust (development).
    Unchecked(eth::CanonicalInput<eth::UncheckedHistory>),
    /// A past cycle's input once more, for the 6529 chain's TDH day alone
    /// ([`node_api::ports::DataSource::past_input`]): the input it wraps,
    /// which never reaches a gate. Only [`recompute`] works it out;
    /// [`DualCompute`]'s `compute` gives it no result, so no key can sign it.
    Recomputed(Past),
}

/// The input a [`CycleData::Recomputed`] wraps. Its field is node-compute's
/// alone, so no caller outside can take the signable input back out of it.
#[derive(Debug)]
pub struct Past(pub(crate) Arc<CycleData>);

impl CycleData {
    /// How the history was obtained: from the input's own type, never from
    /// what a caller says.
    pub fn kind(&self) -> HistoryKind {
        match self {
            CycleData::FullCheck(_) => HistoryKind::FullCheck,
            CycleData::NetworkAgreed(_)
            | CycleData::AgreedBundle(_)
            | CycleData::ReplayAgreedBundle(_)
            | CycleData::ReplayNetworkAgreed(_) => HistoryKind::NetworkAgreed,
            CycleData::Replay(_) => HistoryKind::Replay,
            CycleData::Unchecked(_) => HistoryKind::Unchecked,
            CycleData::Recomputed(i) => i.0.kind(),
        }
    }

    /// The cycle day.
    pub fn day(&self) -> u64 {
        match self {
            CycleData::FullCheck(i) => i.day(),
            CycleData::NetworkAgreed(i) => i.day(),
            CycleData::AgreedBundle(i) => i.day(),
            CycleData::Replay(i)
            | CycleData::ReplayAgreedBundle(i)
            | CycleData::ReplayNetworkAgreed(i)
            | CycleData::Unchecked(i) => i.day(),
            CycleData::Recomputed(i) => i.0.day(),
        }
    }

    /// The label the daily job's files and the logs use: `CHECKED` only for
    /// a full check.
    pub fn label(&self) -> &'static str {
        match self {
            CycleData::FullCheck(_) => "CHECKED",
            CycleData::NetworkAgreed(_) | CycleData::ReplayNetworkAgreed(_) => "NETWORK_AGREED",
            CycleData::AgreedBundle(_) | CycleData::ReplayAgreedBundle(_) => "AGREED_BUNDLE",
            CycleData::Replay(_) => "REPLAY",
            CycleData::Unchecked(_) => "UNCHECKED",
            CycleData::Recomputed(_) => "RECOMPUTED",
        }
    }
}

/// TDH v1.4 twice: tdh-core (program A's code) and tdh-b (program B's),
/// every value compared (D125).
#[derive(Clone, Debug, Default)]
pub struct DualCompute;

/// What the gate refused, as the cycle record states it: a mismatch is
/// DUAL_RUN_MISMATCH; a replay off a devnet is never signable (no reason);
/// a header inconsistent with its input is INPUT_INVALID.
fn gate_reason(e: GateError) -> Option<NotSignedReason> {
    match e {
        GateError::DualRun => Some(NotSignedReason::DualRunMismatch),
        GateError::NotDevnet => None,
        GateError::BadSourceText => Some(NotSignedReason::WaitingSource),
        GateError::WrongCycle | GateError::CutoffMismatch => Some(NotSignedReason::InputInvalid),
    }
}

/// Day `day`'s consolidation source from `port` (P26 §6.0): the events up
/// to B_N without one (no 6529 chain on this node); a day whose source
/// isn't known yet waits (WAITING_SOURCE, its text starting with
/// [`node_api::types::CHAIN_WAIT`], then the port's words). A source asks
/// it before it builds the day's input, so a wait builds nothing.
///
/// # Errors
///
/// `DataError::Waiting` while the port can't say yet.
pub fn consolidation_of(
    port: Option<&Arc<dyn node_api::ports::Consolidations>>,
    day: u32,
) -> Result<tdh_core::consolidation::Source, node_api::ports::DataError> {
    match port {
        None => Ok(tdh_core::consolidation::Source::Events),
        Some(p) => p.source_of(day).map_err(|why| {
            node_api::ports::DataError::Waiting(
                node_api::types::WaitReason::WaitingSource,
                format!("{}{why}", node_api::types::CHAIN_WAIT),
            )
        }),
    }
}

/// A [`node_api::ports::Consolidations`] set once the 6529 chain's genesis
/// is read, after the data source is made: until then every day waits.
#[derive(Default)]
pub struct LateConsolidations {
    inner: std::sync::OnceLock<Arc<dyn node_api::ports::Consolidations>>,
}

impl LateConsolidations {
    /// Sets the port, once; a second call changes nothing.
    pub fn set(&self, port: Arc<dyn node_api::ports::Consolidations>) {
        let _ = self.inner.set(port);
    }
}

impl node_api::ports::Consolidations for LateConsolidations {
    fn source_of(&self, day: u32) -> Result<tdh_core::consolidation::Source, String> {
        match self.inner.get() {
            Some(p) => p.source_of(day),
            None => Err("the 6529 chain's identity schedule, read once the chain's genesis is checked".into()),
        }
    }
}

/// Every day's source is the events up to B_N: a node with no 6529 chain.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSwitch;

impl node_api::ports::Consolidations for NoSwitch {
    fn source_of(&self, _day: u32) -> Result<tdh_core::consolidation::Source, String> {
        Ok(tdh_core::consolidation::Source::Events)
    }
}

/// The delegation events the 6529 chain's pair and actor lists of the day
/// come from (P61 5.3): those the cycle's clusters come from (P26 §6.0).
/// All of them up to B_N; on day C those up to the freeze block B_T only;
/// none once the clusters are the chain's membership, whose days list no
/// pair and no actor.
pub fn chain_events_of(
    events: Vec<tdh_core::consolidation::DelegationEvent>,
    source: &tdh_core::consolidation::Source,
) -> Vec<tdh_core::consolidation::DelegationEvent> {
    use tdh_core::consolidation::Source;
    match source {
        Source::Events => events,
        Source::EventsThrough(f) => events.into_iter().filter(|e| e.position.0 <= *f).collect(),
        Source::Membership(_) => Vec::new(),
    }
}

/// `chain`: the input is one the 6529 chain may take its TDH day from (a
/// full check, the network's agreement, a devnet's replay), so the records
/// keep the day's delegation events for it when both programs agree. Only
/// the records gain them; nothing computed, compared or signed changes.
fn computed<H: History>(
    prepared: &Prepared<CycleData>,
    input: &CanonicalInput<H>,
    kind: HistoryKind,
    chain: bool,
    ctx: &ComputeContext,
    together: dual::Together,
    gate: impl FnOnce(&CycleHeader, &DualRunReport) -> Result<SignableRoot, GateError>,
) -> ComputeOutcome {
    let started = Instant::now();
    let day = prepared.day;
    if input.day() != u64::from(day) {
        return ComputeOutcome::NoResult(
            NotSignedReason::InputInvalid,
            format!("the input is of cycle {}, not {day}", input.day()),
        );
    }
    let perturb = faults::perturbation(ctx, day);
    let outcome = match dual::dual_run_as(
        input,
        day,
        &ctx.network.network_id,
        ctx.network.sinks(),
        &prepared.consolidation,
        perturb,
        ctx.python.as_ref(),
        together,
    ) {
        Ok(o) => o,
        Err(dual::NoResult(why)) => return ComputeOutcome::NoResult(NotSignedReason::InputInvalid, why),
    };
    let core = outcome.core;
    let header = core.header.clone();
    let cycle_root: B32 = header.root(&ctx.network.network_id);
    let signable = if outcome.report.agreed() {
        gate(&header, &outcome.report).map_err(gate_reason)
    } else {
        Err(Some(NotSignedReason::DualRunMismatch))
    };
    let h = input.history();
    let logs = input.cycle_logs();
    let diagnostics = Diagnostics {
        accounting_root: core.accounting_root,
        logs_root: logs.map_or([0; 32], |l| l.root.0),
        log_count: logs.map_or(0, |l| l.count),
        floors_hash: input.floors_hash().0,
        prev_cutoff_number: input.previous_cutoff().map_or(0, |p| p.number()),
    };
    let weights = IdentityWeights {
        cycle_day: day,
        weight_basis: cycle_root,
        network_tdh: header.total_tdh,
        identity_tdh: core.export.identity_tdh.clone(),
        identity_wallets: core.export.identity_wallets.clone(),
    };
    let chain_events = (chain && outcome.report.agreed())
        .then(|| Arc::new(chain_events_of(core.input.delegation_events, &core.input.consolidation)));
    let records = Arc::new(ComputedRecords {
        output: core.output,
        transfers: core.input.transfers,
        registry: input.registry().clone(),
        delegation_events: chain_events,
    });
    let cycle = ComputedCycle {
        day,
        header,
        cycle_root,
        history_kind: kind,
        history: protocol::messages::History { root: h.root.0, count: h.count },
        prev_history: input.prev_history().map(|p| protocol::messages::History { root: p.root.0, count: p.count }),
        diagnostics,
        dual_run: outcome.report,
        source: prepared.source.clone(),
        weights,
        compute_millis: u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX),
        records,
    };
    ComputeOutcome::Computed(Box::new(Computed { cycle, signable }))
}

impl Compute for DualCompute {
    type Input = CycleData;

    fn compute(&self, prepared: &Prepared<CycleData>, ctx: &ComputeContext) -> ComputeOutcome {
        let source = &prepared.source;
        let net = &ctx.network;
        match prepared.input.as_ref() {
            CycleData::FullCheck(i) => {
                computed(prepared, i, HistoryKind::FullCheck, true, ctx, dual::Together::AtOnce, |h, d| {
                    SignableRoot::checked(i.signable(), h, source, d, net)
                })
            }
            CycleData::NetworkAgreed(i) => {
                computed(prepared, i, HistoryKind::NetworkAgreed, true, ctx, dual::Together::AtOnce, |h, d| {
                    SignableRoot::checked(i.signable(), h, source, d, net)
                })
            }
            CycleData::AgreedBundle(i) => {
                computed(prepared, i, HistoryKind::NetworkAgreed, false, ctx, dual::Together::AtOnce, |_, _| {
                    Err(GateError::NotDevnet)
                })
            }
            CycleData::Replay(i) => {
                computed(prepared, i, HistoryKind::Replay, true, ctx, dual::Together::AtOnce, |h, d| {
                    SignableRoot::devnet_replay(h, source, d, net)
                })
            }
            CycleData::ReplayAgreedBundle(i) => {
                computed(prepared, i, HistoryKind::NetworkAgreed, false, ctx, dual::Together::AtOnce, |_, _| {
                    Err(GateError::NotDevnet)
                })
            }
            CycleData::ReplayNetworkAgreed(i) => {
                computed(prepared, i, HistoryKind::NetworkAgreed, true, ctx, dual::Together::AtOnce, |h, d| {
                    SignableRoot::devnet_replay(h, source, d, net)
                })
            }
            CycleData::Unchecked(i) => {
                computed(prepared, i, HistoryKind::Unchecked, false, ctx, dual::Together::AtOnce, |_, _| {
                    Err(GateError::NotDevnet)
                })
            }
            // A past cycle's input is the chain's alone: never computed here,
            // so never signed.
            CycleData::Recomputed(_) => ComputeOutcome::NoResult(
                NotSignedReason::InputInvalid,
                "a past cycle's input is for the 6529 chain's TDH day alone; it is never signed".into(),
            ),
        }
    }

    fn recompute(&self, prepared: &Prepared<CycleData>, ctx: &ComputeContext) -> Result<ComputedCycle, String> {
        recompute(prepared, &ctx.network)
    }
}

/// A past cycle worked out once more for the 6529 chain's TDH day (the
/// backfill of the TDH days the chain lacks), from
/// [`node_api::ports::DataSource::past_input`]'s input on `network`: both
/// programs one after the other on the caller's thread (it runs below the
/// chain's priority), every value compared, the Python reference off, no
/// devnet fault. Its gate refuses every kind, so no key can ever sign what
/// it gives; and the day's delegation events are kept for the chain.
///
/// # Errors
///
/// An input that isn't a past cycle's (the daily path's own, which only its
/// compute takes); a day `network` doesn't count (another chain's); a kind
/// the chain never takes its day from (an agreed bundle alone, an unchecked
/// history); no result; or the two programs disagreeing.
pub fn recompute(prepared: &Prepared<CycleData>, network: &node_api::NetworkParams) -> Result<ComputedCycle, String> {
    recompute_with(prepared, network, faults::Perturb::None)
}

/// [`recompute`] with a devnet's perturbation of the programs (tests: a
/// disagreement must give no day).
fn recompute_with(
    prepared: &Prepared<CycleData>,
    network: &node_api::NetworkParams,
    perturb: faults::Perturb,
) -> Result<ComputedCycle, String> {
    let day = prepared.day;
    if !network.counts_day(day) {
        return Err(format!(
            "cycle {day} isn't {}'s: its day is worked out on the chain that counts it",
            network.chain_id
        ));
    }
    let CycleData::Recomputed(Past(inner)) = prepared.input.as_ref() else {
        return Err(format!("cycle {day}'s input is the daily path's, not a past cycle's"));
    };
    // Faults are a devnet's alone (faults::perturbation); a test's
    // disagreement is asked of a devnet network.
    let mut devnet_faults = node_api::devnet::DevnetFaults::default();
    if perturb == faults::Perturb::ProgramB {
        devnet_faults.dual_mismatch_days = vec![day];
    }
    let ctx = ComputeContext { network: network.clone(), faults: devnet_faults, python: None };
    let never = |_: &CycleHeader, _: &DualRunReport| Err(GateError::NotDevnet);
    let in_turn = dual::Together::InTurn;
    let outcome = match inner.as_ref() {
        CycleData::FullCheck(i) => computed(prepared, i, HistoryKind::FullCheck, true, &ctx, in_turn, never),
        CycleData::NetworkAgreed(i) => computed(prepared, i, HistoryKind::NetworkAgreed, true, &ctx, in_turn, never),
        CycleData::Replay(i) => computed(prepared, i, HistoryKind::Replay, true, &ctx, in_turn, never),
        CycleData::ReplayNetworkAgreed(i) => {
            computed(prepared, i, HistoryKind::NetworkAgreed, true, &ctx, in_turn, never)
        }
        other => return Err(format!("a {} input is never worked out again for the chain", other.label())),
    };
    match outcome {
        ComputeOutcome::Computed(c) if c.cycle.dual_run.agreed() => Ok(c.cycle),
        ComputeOutcome::Computed(c) => Err(format!(
            "the two programs got different results ({})",
            c.cycle.dual_run.differences.first().map_or("no detail", String::as_str)
        )),
        ComputeOutcome::NoResult(reason, why) => Err(format!("no result ({reason:?}): {why}")),
    }
}
