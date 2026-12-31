//! The dual run (D125, P53 §4.5): TDH v1.4 by the Rust core (`tdh-core`,
//! program A's code, with `commit`'s trees) and by program B (`tdh-b`, a
//! clean-room implementation with its own decoder, arithmetic and trees) on
//! the same canonical input, every value both produce compared. The input
//! includes its consolidation source (P26 §6.0, tdh-v1.5 from the 6529
//! chain's identity switch): the events up to B_N, up to the freeze block
//! B_T only, or the chain's membership; each program takes it as given.
//!
//! Program B does not read the Rust core's decoded input: it decodes the
//! raw logs itself ([`eth::CanonicalInput::raw_logs`],
//! `tdh_b::CycleInput::add_logs`), with the same cutoff `(B, T)` and the same
//! `totalMax` reads. The comparison covers:
//!
//! - the whole cycle header (all twelve fields) and the cycle root under the
//!   node's NETWORK_ID, byte for byte;
//! - the registry hash;
//! - every wallet record and every identity record: the wallets, balance,
//!   raw, base, boost, final and daily rate, and per token the balance, raw,
//!   base, aged copies, rate and final;
//! - the totals.
//!
//! The accounting root (P28 §4.6) is a diagnostic only the Rust core
//! computes; program B has no accounting tree, so it is not compared.
//!
//! Any difference is a mismatch: no signature (DUAL_RUN_MISMATCH, AL2), the
//! first [`MAX_DIFFERENCES`] differences in the report.

use crate::faults::Perturb;
use commit::tdh::{CycleHeader, Export, Sinks};
use eth::history::History;
use eth::{CanonicalInput, IngestedLog};
use node_api::types::DualRunReport;
use node_api::B32;
use protocol::messages::implementations::{PROGRAM_B, RUST_CORE};
use protocol::messages::{DualRun, NotSignedReason};
use std::collections::BTreeMap;
use std::time::Instant;
use tdh_core::consolidation::Source;
use tdh_core::registry::Registry;
use tdh_core::snapshot::{CycleInput, CycleOutput};
use tdh_core::types::Collection;

/// The most differences a report lists.
pub const MAX_DIFFERENCES: usize = 16;

/// The Rust core's result: what the node signs, reports and weighs with.
#[derive(Debug)]
pub struct CoreResult {
    /// tdh-core's output.
    pub output: CycleOutput,
    /// The input it ran on (the canonical one, or a devnet's perturbed one).
    pub input: CycleInput,
    /// The export trees.
    pub export: Export,
    /// The cycle header.
    pub header: CycleHeader,
    /// P28 §4.6's accounting root (a diagnostic).
    pub accounting_root: B32,
    /// Milliseconds.
    pub millis: u32,
}

/// Program B's result, reduced to what is compared.
#[derive(Debug)]
pub struct ProgramBResult {
    /// tdh-b's result.
    pub result: tdh_b::CycleResult,
    /// Its header.
    pub header: tdh_b::commit::CycleHeader,
    /// Milliseconds.
    pub millis: u32,
}

/// Why a cycle has no result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoResult(pub String);

fn millis(since: Instant) -> u32 {
    u32::try_from(since.elapsed().as_millis()).unwrap_or(u32::MAX)
}

/// The Rust core on `input`'s decoded input (or on `logs` decoded again when
/// a devnet perturbs them).
///
/// # Errors
///
/// [`NoResult`] when the input has no TDH v1.4 result (P26 §3, §7.1, §8.7)
/// or a value does not fit its commitment.
pub fn run_core<H: History>(
    input: &CanonicalInput<H>,
    day: u32,
    perturbed: Option<&[IngestedLog]>,
    sinks: Sinks,
    source: &Source,
) -> Result<CoreResult, NoResult> {
    let started = Instant::now();
    let reg = input.registry();
    let cut = input.cutoff();
    let mut cycle_input = match perturbed {
        None => input.input().clone(),
        Some(logs) => {
            let d = eth::canonical::decode_logs(logs, (cut.number(), cut.timestamp()), reg)
                .map_err(|e| NoResult(e.to_string()))?;
            CycleInput {
                cutoff_block: cut.number(),
                cutoff_timestamp: cut.timestamp(),
                transfers: d.transfers,
                delegation_events: d.delegation_events,
                claim_total_max: input.input().claim_total_max.clone(),
                ignored_logs: d.ignored_logs,
                consolidation: Source::Events,
            }
        }
    };
    cycle_input.consolidation = source.clone();
    let output = tdh_core::snapshot::compute(&cycle_input, reg).map_err(NoResult)?;
    let export = commit::tdh::build_export(&output, reg, sinks).map_err(NoResult)?;
    // P26 §6.0: tdh-v1.4 for the events up to B_N, tdh-v1.5 otherwise.
    let rule = commit::tdh::rule_id(cycle_input.consolidation.rule_version(), &reg.registry_hash());
    let header =
        CycleHeader::new(day, rule, (cut.number(), cut.hash().0, cut.timestamp()), &export).map_err(NoResult)?;
    let accounting_root = commit::accounting::accounting_root(&cycle_input, reg).map_err(NoResult)?;
    Ok(CoreResult { output, input: cycle_input, export, header, accounting_root, millis: millis(started) })
}

/// A stored log as program B's decoder takes it.
pub fn raw_log(l: &IngestedLog) -> tdh_b::decode::RawLog {
    tdh_b::decode::RawLog {
        address: tdh_b::Address(l.address.0 .0),
        topics: l.topics.iter().map(|t| t.0).collect(),
        data: l.data.to_vec(),
        block: l.block_number,
        tx_index: l.tx_index,
        log_index: l.log_index,
        tx_hash: l.tx_hash.0,
        removed: false,
    }
}

/// The cycle's consolidation source (P26 §6.0) as program B takes it: the
/// same input, in program B's own types.
pub fn grouping_of(source: &Source) -> tdh_b::Grouping {
    match source {
        Source::Events => tdh_b::Grouping::ToCutoff,
        Source::EventsThrough(f) => tdh_b::Grouping::ToBlock(*f),
        Source::Membership(ids) => {
            tdh_b::Grouping::Chain(ids.iter().map(|id| id.iter().map(|w| tdh_b::Address(w.0)).collect()).collect())
        }
    }
}

/// Program B on the raw logs, with the input's cutoff, its consolidation
/// source and `totalMax` reads.
///
/// # Errors
///
/// [`NoResult`] when program B finds no result.
pub fn run_program_b<H: History>(
    input: &CanonicalInput<H>,
    day: u32,
    logs: &[IngestedLog],
    sinks: Sinks,
    source: &Source,
) -> Result<ProgramBResult, NoResult> {
    let started = Instant::now();
    let reg = tdh_b::Registry::tdh_v1_4();
    let cut = input.cutoff();
    let mut b = tdh_b::CycleInput {
        cutoff_block: cut.number(),
        cutoff_timestamp: cut.timestamp(),
        grouping: grouping_of(source),
        ..Default::default()
    };
    let raw: Vec<tdh_b::decode::RawLog> = logs.iter().map(raw_log).collect();
    let timestamps: BTreeMap<u64, u64> = logs.iter().map(|l| (l.block_number, l.block_timestamp)).collect();
    b.add_logs(&raw, &timestamps, &reg).map_err(|e| NoResult(format!("program B: {e}")))?;
    for e in input.floors().entries().iter().filter(|e| e.has_claim) {
        let max = u32::try_from(e.total_max)
            .map_err(|_| NoResult(format!("Meme {}: totalMax {} is not a uint32", e.meme_id, e.total_max)))?;
        b.claim_max.insert(tdh_b::U256::from_u64(e.meme_id), max);
    }
    let result = tdh_b::compute_cycle(&b, &reg).map_err(|e| NoResult(format!("program B: {e}")))?;
    let cutoff = tdh_b::commit::Cutoff { number: cut.number(), hash: cut.hash().0, timestamp: cut.timestamp() };
    let sinks = match sinks {
        Sinks::Left => tdh_b::commit::Sinks::Left,
        Sinks::Kept => tdh_b::commit::Sinks::Kept,
    };
    let (header, _) = tdh_b::commit::CycleHeader::new(day, &cutoff, &result, sinks)
        .map_err(|e| NoResult(format!("program B's header: {e:?}")))?;
    Ok(ProgramBResult { result, header, millis: millis(started) })
}

/// Differences, at most [`MAX_DIFFERENCES`] kept, all counted.
#[derive(Debug, Default)]
pub struct Differences {
    /// The first ones.
    pub first: Vec<String>,
    /// How many in all.
    pub count: usize,
}

impl Differences {
    pub(crate) fn note(&mut self, what: String) {
        self.count += 1;
        if self.first.len() < MAX_DIFFERENCES {
            self.first.push(what);
        }
    }

    pub(crate) fn eq<T: PartialEq + std::fmt::Debug>(&mut self, what: &str, a: T, b: T) {
        if a != b {
            self.note(format!("{what}: core {a:?}, program B {b:?}"));
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn core_token_key(reg: &Registry, k: &tdh_core::types::TokenKey) -> tdh_b::tdh::TokenKey {
    (tdh_b::Address(reg.address_of(k.0).0), tdh_b::U256::from_be_bytes(&k.1 .0))
}

fn collection_name(c: Collection) -> &'static str {
    c.name()
}

/// Compares one record of each.
fn compare_record(
    d: &mut Differences,
    what: &str,
    reg: &Registry,
    rates: &BTreeMap<tdh_core::types::TokenKey, u128>,
    a: &tdh_core::scores::Record,
    b: &tdh_b::tdh::Record,
) {
    let wallets_a: Vec<[u8; 20]> = a.wallets.iter().map(|w| w.0).collect();
    let wallets_b: Vec<[u8; 20]> = b.wallets.iter().map(|w| w.0).collect();
    d.eq(&format!("{what} wallets"), wallets_a, wallets_b);
    d.eq(&format!("{what} balance"), a.balance, b.balance);
    d.eq(&format!("{what} raw"), a.raw, b.raw);
    d.eq(&format!("{what} base"), a.base, b.base);
    d.eq(&format!("{what} boost"), a.beta, u128::from(b.beta));
    d.eq(&format!("{what} final"), a.final_tdh, u128::from(b.final_tdh));
    d.eq(&format!("{what} daily rate"), a.rate_e4, b.rate_e4);
    d.eq(&format!("{what} tokens"), a.tokens.len(), b.tokens.len());
    for (k, v) in &a.tokens {
        let label = format!("{what} {}#{}", collection_name(k.0), k.1);
        let Some(bv) = b.tokens.get(&core_token_key(reg, k)) else {
            d.note(format!("{label}: only in the core"));
            continue;
        };
        d.eq(&format!("{label} balance"), v.balance, bv.balance);
        d.eq(&format!("{label} raw"), v.raw, bv.raw);
        d.eq(&format!("{label} base"), v.base, bv.base);
        d.eq(&format!("{label} aged copies"), v.positive_copies, bv.aged);
        d.eq(&format!("{label} final"), a.token_finals.get(k).copied().unwrap_or(0), u128::from(bv.final_tdh));
        let rate = rates.get(k).copied().unwrap_or(0);
        d.eq(&format!("{label} rate"), rate, u128::from(bv.rate));
    }
}

/// Every value both implementations produce, compared.
pub fn compare(core: &CoreResult, b: &ProgramBResult, network_id: &B32, reg: &Registry) -> Differences {
    let mut d = Differences::default();
    let (h, bh) = (&core.header, &b.header);
    d.eq("cycleDay", h.cycle_day, bh.cycle_day);
    d.eq("boundary", h.boundary, bh.boundary);
    d.eq("tdhRuleId", hex(&h.tdh_rule_id), hex(&bh.tdh_rule_id));
    d.eq("cutNumber", h.cutoff_number, bh.cutoff_number);
    d.eq("cutHash", hex(&h.cutoff_hash), hex(&bh.cutoff_hash));
    d.eq("cutTimestamp", h.cutoff_timestamp, bh.cutoff_timestamp);
    d.eq("walletRoot", hex(&h.wallet_root), hex(&bh.wallet_root));
    d.eq("walletCount", h.wallet_count, bh.wallet_count);
    d.eq("identityCount", h.identity_count, bh.identity_count);
    d.eq("totalTDH", h.total_tdh, bh.total_tdh);
    d.eq("tokenRoot", hex(&h.token_root), hex(&bh.token_root));
    d.eq("tokenCount", h.token_count, bh.token_count);
    d.eq("cycleRoot", hex(&h.root(network_id)), hex(&bh.cycle_root(network_id)));
    d.eq("registryHash", hex(&reg.registry_hash()), hex(&b.result.registry_hash));
    let (t, bt) = (&core.output.totals, &b.result.totals);
    d.eq("totals final", t.final_tdh, u128::from(bt.final_tdh));
    d.eq("totals final excluding sinks", t.final_excluding_sinks, u128::from(bt.final_excluding_sinks));
    d.eq("totals base", t.base, bt.base);
    d.eq("totals raw", t.raw, bt.raw);
    let rates = &core.output.eligibility.rates;
    d.eq("wallet records", core.output.wallets.len(), b.result.wallets.len());
    for (w, rec) in &core.output.wallets {
        let what = format!("wallet 0x{}", hex(&w.0));
        match b.result.wallets.get(&tdh_b::Address(w.0)) {
            Some(brec) => compare_record(&mut d, &what, reg, rates, rec, brec),
            None => d.note(format!("{what}: only in the core")),
        }
    }
    for w in b.result.wallets.keys().filter(|w| !core.output.wallets.contains_key(&tdh_core::types::Address(w.0))) {
        d.note(format!("wallet 0x{}: only in program B", hex(&w.0)));
    }
    d.eq("identity records", core.output.identities.len(), b.result.identities.len());
    let mut seen = 0usize;
    for rec in core.output.identities.values() {
        let key: Vec<tdh_b::Address> = rec.wallets.iter().map(|w| tdh_b::Address(w.0)).collect();
        let what = format!("identity {}", rec.key);
        match b.result.identities.get(&key) {
            Some(brec) => {
                seen += 1;
                compare_record(&mut d, &what, reg, rates, rec, brec);
            }
            None => d.note(format!("{what}: only in the core")),
        }
    }
    if seen != b.result.identities.len() {
        d.note(format!("{} identities only in program B", b.result.identities.len() - seen));
    }
    d
}

/// The dual run's verdict.
#[derive(Debug)]
pub struct DualOutcome {
    /// The core's result.
    pub core: CoreResult,
    /// The report.
    pub report: DualRunReport,
    /// Every difference counted.
    pub difference_count: usize,
}

/// The optional Python model needs an interpreter, a directory
/// containing the TDH model and a timeout.
pub type PythonReference = (String, std::path::PathBuf, std::time::Duration);

/// Runs both implementations on `input` and compares them, then the
/// optional Python reference ([`crate::python`]). `perturb` is a devnet's
/// fault, honoured by the caller only on a devnet.
///
/// # Errors
///
/// [`NoResult`] when the Rust core finds no result. A result from just one
/// implementation is a mismatch. Only the core can supply a [`DualOutcome`].
pub fn dual_run<H: History>(
    input: &CanonicalInput<H>,
    day: u32,
    network_id: &B32,
    sinks: Sinks,
    perturb: Perturb,
    python: Option<&PythonReference>,
) -> Result<DualOutcome, NoResult> {
    dual_run_as(input, day, network_id, sinks, &Source::Events, perturb, python, Together::AtOnce)
}

/// How [`dual_run_as`] runs the two implementations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Together {
    /// At once, program B on a thread of its own: the daily path's way.
    AtOnce,
    /// One after the other on the caller's thread, at its priority: a past
    /// day worked out again behind the daily path (the backfill), which
    /// must never outrank the chain's own threads.
    InTurn,
}

/// [`dual_run`] with the cycle's consolidation source (P26 §6.0), the two
/// implementations run as `together` says.
///
/// # Errors
///
/// As [`dual_run`].
#[allow(clippy::too_many_arguments)]
pub fn dual_run_as<H: History>(
    input: &CanonicalInput<H>,
    day: u32,
    network_id: &B32,
    sinks: Sinks,
    source: &Source,
    perturb: Perturb,
    python: Option<&PythonReference>,
    together: Together,
) -> Result<DualOutcome, NoResult> {
    classified_run(input, day, network_id, sinks, source, perturb, python, together).map_err(|(_, error)| error)
}

// Without a core result there is no header to pass to the gate. Keep the
// reason for the node even when there is no DualOutcome to carry a report.
fn require_core<C, B>(core: Result<C, NoResult>, b: &Result<B, NoResult>) -> Result<C, (NotSignedReason, NoResult)> {
    match (core, b) {
        (Ok(core), _) => Ok(core),
        (Err(error), Ok(_)) => Err((NotSignedReason::DualRunMismatch, error)),
        (Err(error), Err(_)) => Err((NotSignedReason::InputInvalid, error)),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn classified_run<H: History>(
    input: &CanonicalInput<H>,
    day: u32,
    network_id: &B32,
    sinks: Sinks,
    source: &Source,
    perturb: Perturb,
    python: Option<&PythonReference>,
    together: Together,
) -> Result<DualOutcome, (NotSignedReason, NoResult)> {
    let perturbed = match perturb {
        Perturb::DropLastTransfer => {
            Some(crate::faults::drop_last_transfer(input).map_err(|error| (NotSignedReason::InputInvalid, error))?)
        }
        _ => None,
    };
    let logs: &[IngestedLog] = perturbed.as_deref().unwrap_or(input.raw_logs());
    // The two implementations share nothing but the input.
    let (core, b) = match together {
        Together::AtOnce => std::thread::scope(|s| {
            let b = s.spawn(|| run_program_b(input, day, logs, sinks, source));
            let core = run_core(input, day, perturbed.as_deref(), sinks, source);
            (core, b.join().unwrap_or_else(|_| Err(NoResult("program B panicked".into()))))
        }),
        Together::InTurn => {
            let core = run_core(input, day, perturbed.as_deref(), sinks, source);
            let b = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_program_b(input, day, logs, sinks, source)
            }))
            .unwrap_or_else(|_| Err(NoResult("program B panicked".into())));
            (core, b)
        }
    };
    let core = require_core(core, &b)?;
    let reg = input.registry();
    let (outcome, differences, count, b_millis) = match b {
        Ok(mut b) => {
            if perturb == Perturb::ProgramB {
                b.header.total_tdh = b.header.total_tdh.wrapping_add(1);
            }
            let d = compare(&core, &b, network_id, reg);
            let outcome = if d.count == 0 { DualRun::Agreed } else { DualRun::Mismatch };
            (outcome, d.first, d.count, b.millis)
        }
        Err(NoResult(why)) => (DualRun::Mismatch, vec![format!("the core has a result, {why}")], 1, 0),
    };
    let mut report = DualRunReport {
        implementations: RUST_CORE | PROGRAM_B,
        outcome,
        differences,
        millis: [core.millis, b_millis, 0],
    };
    let mut count = count;
    // The third check runs on the input as it is: a devnet's perturbation
    // is of the two built-in implementations only.
    if let (Some((interpreter, dir, timeout)), Perturb::None) = (python, perturb) {
        let ran = crate::python::run(interpreter, dir, *timeout, input, &core);
        if let crate::python::PythonOutcome::Failed(why) = &ran {
            // Its last line says why; the whole error output can be long.
            let last = why.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or_default().trim();
            tracing::warn!(
                cycle = day,
                "the Python check didn't run, so it doesn't count: {last}. Check [dual_run] python_bin, \
                 reference_dir and timeout_secs in config.toml and this computer's free memory, or turn \
                 [dual_run] python off"
            );
        }
        if let crate::python::PythonOutcome::Ran { differences, millis } = ran {
            report.implementations |= protocol::messages::implementations::PYTHON_REFERENCE;
            report.millis[2] = millis;
            if differences.count > 0 {
                report.outcome = DualRun::Mismatch;
                count += differences.count;
                for d in differences.first {
                    if report.differences.len() < MAX_DIFFERENCES {
                        report.differences.push(format!("Python reference: {d}"));
                    }
                }
            }
        }
    }
    Ok(DualOutcome { core, report, difference_count: count })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_core_result_depends_on_program_b() {
        let error = NoResult("core rejected the synthetic input".into());
        let core: Result<(), NoResult> = Err(error.clone());
        let b: Result<(), NoResult> = Err(NoResult("program B rejected the synthetic input".into()));
        assert_eq!(require_core(core.clone(), &Ok(())), Err((NotSignedReason::DualRunMismatch, error.clone())));
        assert_eq!(require_core(core, &b), Err((NotSignedReason::InputInvalid, error)));
    }

    #[test]
    fn a_core_result_reaches_the_comparison_for_either_program_b_outcome() {
        let b: Result<(), NoResult> = Err(NoResult("program B rejected the synthetic input".into()));
        assert_eq!(require_core(Ok(7), &b), Ok(7));
        assert_eq!(require_core(Ok(7), &Ok(())), Ok(7));
    }
}
