//! The dual run and the gate (D125, docs/node/ARCHITECTURE.md §3.2, §3.4),
//! on a devnet's synthetic cycles: what is signed, what is not, and the
//! faults.
//!
//! `NODE_COMPUTE_RECORDED=<dir>` adds the daily job's recorded cycles (real
//! data, kept outside every repository): each `<dir>/<day>/` with
//! `canonical-input.jsonl.gz` and `summary.json` is replayed, both
//! implementations must agree, and the header must equal the one the daily
//! job recorded. `NODE_COMPUTE_PYTHON_REFERENCE=<directory-containing-tdh_v1.py>`
//! adds the network's Python reference as the third implementation, on the
//! synthetic cycles and on the recorded ones (`NODE_COMPUTE_PYTHON` names
//! the interpreter, `python3` by default).

use node_api::devnet::{Bundles, DevnetFaults, DevnetGenesis, DevnetIdentity, DevnetNode, DEVNET_FORMAT};
use node_api::ports::{Compute, ComputeContext, ComputeOutcome, DataError, DataSource, HistoryState};
use node_api::types::{HistoryKind, WaitReason};
use node_api::{ManualClock, NetworkParams};
use node_compute::{CycleData, DualCompute, ReplaySource};
use protocol::messages::{DualRun, NotSignedReason};
use std::sync::Arc;

const FIRST: u32 = 20_745;
const LAST: u32 = 20_748;

fn genesis(seed: u64) -> DevnetGenesis {
    DevnetGenesis {
        format: DEVNET_FORMAT,
        name: "t".into(),
        epoch_real_unix_ms: 0,
        first_day: FIRST,
        last_day: LAST,
        cycle_seconds: 720,
        lead_seconds: 3600,
        finality_delay_seconds: 900,
        chain_tdh_days_from_slot: None,
        champion_keys: None,
        bundles: Bundles::Synthetic { seed },
        identities: vec![DevnetIdentity { wallets: vec![format!("0x{}", "11".repeat(20))], rank: 1 }],
        groups: vec![],
        nodes: vec![DevnetNode {
            name: "node-0".into(),
            listen: "/ip4/127.0.0.1/tcp/47000".into(),
            peer_id: "x".into(),
            ui_bind: "127.0.0.1:46000".into(),
            bootstrap: true,
        }],
    }
}

fn ctx(network: NetworkParams, faults: DevnetFaults) -> ComputeContext {
    ComputeContext { network, faults, python: None }
}

/// The Python reference, when the environment names one.
fn python() -> Option<(String, std::path::PathBuf, std::time::Duration)> {
    let dir = std::env::var("NODE_COMPUTE_PYTHON_REFERENCE").ok()?;
    let interpreter = std::env::var("NODE_COMPUTE_PYTHON").unwrap_or_else(|_| "python3".into());
    Some((interpreter, dir.into(), std::time::Duration::from_secs(1_800)))
}

/// The optional third implementation: its failure to run is not a
/// mismatch; when it runs (opt-in), it agrees, and the report says it ran.
#[test]
fn the_python_reference_is_optional_and_its_failure_to_run_is_no_mismatch() {
    use protocol::messages::implementations::{PROGRAM_B, PYTHON_REFERENCE, RUST_CORE};
    let r = replay(23, DevnetFaults::default());
    let p = r.cycle_input(FIRST).unwrap();
    let missing = std::env::temp_dir().join(format!("node-compute-no-such-reference-{}", std::process::id()));
    for interpreter in ["python3", "no-such-interpreter"] {
        let mut c = ctx(devnet(), DevnetFaults::default());
        c.python = Some((interpreter.into(), missing.clone(), std::time::Duration::from_secs(60)));
        let out = computed(DualCompute.compute(&p, &c));
        assert_eq!(out.cycle.dual_run.outcome, DualRun::Agreed, "{interpreter}");
        assert_eq!(out.cycle.dual_run.implementations, RUST_CORE | PROGRAM_B);
        assert!(out.signable.is_ok());
    }
    let Some(py) = python() else {
        eprintln!("NODE_COMPUTE_PYTHON_REFERENCE is not set: the reference itself is not run");
        return;
    };
    for day in FIRST..=LAST {
        let p = r.cycle_input(day).unwrap();
        let mut c = ctx(devnet(), DevnetFaults::default());
        c.python = Some(py.clone());
        let out = computed(DualCompute.compute(&p, &c));
        assert_eq!(out.cycle.dual_run.implementations, RUST_CORE | PROGRAM_B | PYTHON_REFERENCE, "day {day}");
        assert_eq!(out.cycle.dual_run.outcome, DualRun::Agreed, "day {day}: {:?}", out.cycle.dual_run);
        eprintln!("day {day}: three implementations agree, {:?} ms", out.cycle.dual_run.millis);
    }
}

fn devnet() -> NetworkParams {
    NetworkParams::devnet("t").unwrap()
}

/// A replay whose clock stands after every cycle's finality.
fn replay(seed: u64, faults: DevnetFaults) -> ReplaySource {
    let clock = Arc::new(ManualClock::at(u64::from(LAST + 1) * 86_400));
    let r = ReplaySource::new(genesis(seed), clock).with_faults(faults);
    r.start().unwrap();
    r
}

fn computed(o: ComputeOutcome) -> Box<node_api::ports::Computed> {
    match o {
        ComputeOutcome::Computed(c) => c,
        ComputeOutcome::NoResult(r, why) => panic!("no result: {r:?} {why}"),
    }
}

#[test]
fn a_replayed_cycle_waits_for_its_finality_then_is_signable_on_a_devnet_only() {
    let clock = Arc::new(ManualClock::at(u64::from(FIRST) * 86_400 + 899));
    let r = ReplaySource::new(genesis(7), clock.clone());
    r.start().unwrap();
    assert!(matches!(r.cycle_input(FIRST), Err(DataError::Waiting(WaitReason::WaitingFinality, _))));
    assert!(matches!(r.cycle_input(LAST + 1), Err(DataError::Waiting(WaitReason::WaitingSource, _))));
    // The day before the first is served too: the first weights.
    assert!(r.cycle_input(FIRST - 1).is_ok());
    clock.advance(1);
    let p = r.cycle_input(FIRST).unwrap();
    assert_eq!((p.day, p.kind, p.finalized_unix), (FIRST, HistoryKind::Replay, u64::from(FIRST) * 86_400 + 900));
    assert_eq!(p.source.source_text, "replay");
    assert!(matches!(r.history_state(), HistoryState::Held { kind: HistoryKind::Replay, .. }));
    let (n, h) = r.latest_finalized().unwrap();
    assert_eq!((n, h), (p.cutoff.number + 1, p.cutoff.next_hash));
    assert!(r.block_is_canonical(p.cutoff.number, &p.cutoff.hash).unwrap());
    assert!(!r.block_is_canonical(p.cutoff.number, &[9; 32]).unwrap());

    let c = computed(DualCompute.compute(&p, &ctx(devnet(), DevnetFaults::default())));
    assert!(c.cycle.dual_run.agreed(), "{:?}", c.cycle.dual_run);
    assert_eq!(c.cycle.dual_run.outcome, DualRun::Agreed);
    assert!(c.cycle.dual_run.differences.is_empty());
    let root = c.signable.as_ref().expect("signable on a devnet");
    assert_eq!(*root.root(), c.cycle.cycle_root);
    assert_eq!(c.cycle.cycle_root, c.cycle.header.root(&devnet().network_id));
    assert_eq!(c.cycle.history_kind, HistoryKind::Replay);
    assert_eq!(c.cycle.weights.network_tdh, c.cycle.header.total_tdh);
    assert_eq!(c.cycle.weights.weight_basis, c.cycle.cycle_root);
    assert_eq!(c.cycle.weights.identity_tdh.len() as u32, c.cycle.header.identity_count);
    assert!(c.cycle.header.total_tdh > 0);
    assert_eq!(c.cycle.diagnostics.prev_cutoff_number, p.previous_cutoff.unwrap().number);

    // The same input on mainnet's network is never signable.
    let c = computed(DualCompute.compute(&p, &ctx(NetworkParams::mainnet(), DevnetFaults::default())));
    assert!(c.cycle.dual_run.agreed());
    assert_eq!(c.signable.err(), Some(None));
}

/// The devnet knob `block-compute`: while its file exists every cycle
/// waits for finality, and once it is gone the cycle is served as before.
#[test]
fn the_compute_block_knob_holds_every_cycle_while_its_file_exists() {
    let dir = std::env::temp_dir().join(format!("node-compute-block-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let flag = dir.join("block-compute");
    let clock = Arc::new(ManualClock::at(u64::from(FIRST) * 86_400 + 900));
    let r = ReplaySource::new(genesis(7), clock).with_compute_block(&flag);
    r.start().unwrap();
    assert!(r.cycle_input(FIRST).is_ok(), "no file: served");
    std::fs::write(&flag, "").unwrap();
    assert!(matches!(r.cycle_input(FIRST), Err(DataError::Waiting(WaitReason::WaitingFinality, _))));
    assert!(matches!(r.cycle_input(FIRST - 1), Err(DataError::Waiting(WaitReason::WaitingFinality, _))));
    std::fs::remove_file(&flag).unwrap();
    assert_eq!(r.cycle_input(FIRST).unwrap().day, FIRST, "the file gone: served again");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_dual_run_mismatch_is_never_signed() {
    let faults = DevnetFaults { dual_mismatch_days: vec![FIRST + 1], ..Default::default() };
    let r = replay(11, faults.clone());
    let p = r.cycle_input(FIRST + 1).unwrap();
    let c = computed(DualCompute.compute(&p, &ctx(devnet(), faults.clone())));
    assert_eq!(c.cycle.dual_run.outcome, DualRun::Mismatch);
    assert!(!c.cycle.dual_run.agreed());
    assert!(c.cycle.dual_run.differences.iter().any(|d| d.starts_with("totalTDH")), "{:?}", c.cycle.dual_run);
    assert_eq!(c.signable.err(), Some(Some(NotSignedReason::DualRunMismatch)));
    // Other days are untouched.
    let p = r.cycle_input(FIRST + 2).unwrap();
    assert!(computed(DualCompute.compute(&p, &ctx(devnet(), faults.clone()))).signable.is_ok());
    // On mainnet the fault is ignored, whatever the configuration says.
    let p = r.cycle_input(FIRST + 1).unwrap();
    let c = computed(DualCompute.compute(&p, &ctx(NetworkParams::mainnet(), faults)));
    assert_eq!(c.cycle.dual_run.outcome, DualRun::Agreed);
}

#[test]
fn a_wrong_root_fault_gives_another_valid_root_that_both_implementations_agree_on() {
    let faults = DevnetFaults { wrong_root_days: vec![FIRST], ..Default::default() };
    let r = replay(13, faults.clone());
    let p = r.cycle_input(FIRST).unwrap();
    let right = computed(DualCompute.compute(&p, &ctx(devnet(), DevnetFaults::default())));
    let wrong = computed(DualCompute.compute(&p, &ctx(devnet(), faults)));
    assert!(wrong.cycle.dual_run.agreed(), "{:?}", wrong.cycle.dual_run);
    assert!(wrong.signable.is_ok());
    assert_ne!(wrong.cycle.cycle_root, right.cycle.cycle_root);
    // The input's own commitments are unchanged: only the result differs.
    assert_eq!(wrong.cycle.history, right.cycle.history);
}

#[test]
fn an_unchecked_input_is_computed_and_reported_but_never_signed() {
    let r = replay(17, DevnetFaults::default());
    let p = r.cycle_input(FIRST).unwrap();
    // The same logs, as the development mode's eth_getLogs history.
    let CycleData::Replay(ci) = p.input.as_ref() else { panic!("a replay") };
    let rec = node_compute::recorded::RecordedInput {
        header: node_compute::recorded::header_of(ci, "UNCHECKED"),
        header_line: String::new(),
        logs: ci.raw_logs().to_vec(),
        content_sha256: String::new(),
    };
    let unchecked = node_api::ports::Prepared {
        day: p.day,
        input: Arc::new(CycleData::Unchecked(rec.to_input().unwrap())),
        kind: HistoryKind::Unchecked,
        cutoff: p.cutoff,
        previous_cutoff: p.previous_cutoff,
        source: p.source.clone(),
        finalized_unix: p.finalized_unix,
        finality_raw: false,
        consolidation: Default::default(),
    };
    for net in [devnet(), NetworkParams::mainnet()] {
        let c = computed(DualCompute.compute(&unchecked, &ctx(net, DevnetFaults::default())));
        assert!(c.cycle.dual_run.agreed());
        assert_eq!(c.cycle.history_kind, HistoryKind::Unchecked);
        assert_eq!(c.signable.err(), Some(None), "an unchecked history has no way to a signature");
    }
    // A kind that says otherwise does not change what the input is.
    let lying = node_api::ports::Prepared { kind: HistoryKind::FullCheck, ..unchecked };
    let c = computed(DualCompute.compute(&lying, &ctx(devnet(), DevnetFaults::default())));
    assert_eq!((c.cycle.history_kind, c.signable.err()), (HistoryKind::Unchecked, Some(None)));
}

#[test]
fn an_input_of_another_cycle_has_no_result() {
    let r = replay(19, DevnetFaults::default());
    let mut p = r.cycle_input(FIRST).unwrap();
    p.day = FIRST + 1;
    assert!(matches!(
        DualCompute.compute(&p, &ctx(devnet(), DevnetFaults::default())),
        ComputeOutcome::NoResult(NotSignedReason::InputInvalid, _)
    ));
}

/// The daily job's recorded days, replayed: both implementations agree, and
/// the header is the one `validator compute` recorded (opt-in, real data).
#[test]
fn recorded_days_replay_to_the_daily_jobs_header() {
    let Ok(dir) = std::env::var("NODE_COMPUTE_RECORDED") else {
        eprintln!("NODE_COMPUTE_RECORDED is not set: skipped");
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let mut days: Vec<u32> =
        std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect();
    days.sort_unstable();
    assert!(!days.is_empty(), "no recorded days in {}", dir.display());
    for day in days {
        let summary: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join(day.to_string()).join("summary.json")).unwrap())
                .unwrap();
        let rec = node_compute::recorded::read(&node_compute::replay::recorded_file(&dir, day)).unwrap();
        let started = std::time::Instant::now();
        let input = rec.to_input().unwrap();
        // Written again from what was read, the file's text is the same, byte
        // for byte: the SHA-256 the daily job recorded.
        let label = rec.header["mode"].as_str().unwrap().to_string();
        let text = node_compute::recorded::text(&node_compute::recorded::header_of(&input, &label), input.raw_logs());
        let sha: String = sha2::Digest::finalize(<sha2::Sha256 as sha2::Digest>::new_with_prefix(&text))
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(sha, rec.content_sha256, "day {day}");
        assert_eq!(summary["files"]["canonical-input.jsonl.gz"]["content_sha256"], sha, "day {day}");
        let prepared = node_api::ports::Prepared {
            day,
            kind: HistoryKind::Replay,
            cutoff: node_api::types::Cutoff {
                day,
                number: input.cutoff().number(),
                hash: input.cutoff().hash().0,
                timestamp: input.cutoff().timestamp(),
                next_hash: input.cutoff().next_hash().0,
                next_timestamp: input.cutoff().next_timestamp(),
            },
            previous_cutoff: None,
            source: node_api::types::SourceEvidence {
                class: keys::digests::SourceClass::Verified,
                source_text: "replay".into(),
                anchor_number: 0,
                anchor_hash: [0; 32],
                servers: vec![],
            },
            finalized_unix: 0,
            finality_raw: false,
            input: Arc::new(CycleData::Replay(input)),
            consolidation: Default::default(),
        };
        let mut context = ctx(NetworkParams::mainnet(), DevnetFaults::default());
        context.python = python();
        let c = computed(DualCompute.compute(&prepared, &context));
        if context.python.is_some() {
            assert_eq!(c.cycle.dual_run.implementations, protocol::messages::implementations::ALL, "day {day}");
        }
        let m = &summary["commitments"];
        let hex = |b: &[u8; 32]| format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
        eprintln!(
            "day {day}: {} logs, dual run {:?} in {:?} ms (core, B, Python), whole cycle {:.1} s, cycleRoot {}",
            rec.logs.len(),
            c.cycle.dual_run.outcome,
            c.cycle.dual_run.millis,
            started.elapsed().as_secs_f64(),
            hex(&c.cycle.cycle_root)
        );
        assert!(c.cycle.dual_run.agreed(), "day {day}: {:?}", c.cycle.dual_run);
        assert_eq!(c.signable.err(), Some(None), "a recorded day on mainnet is never signable");
        let h = &c.cycle.header;
        assert_eq!(m["walletRoot"], hex(&h.wallet_root), "day {day}");
        assert_eq!(m["tokenRoot"], hex(&h.token_root), "day {day}");
        assert_eq!(m["totalTDH"], h.total_tdh, "day {day}");
        assert_eq!(m["walletCount"], h.wallet_count, "day {day}");
        assert_eq!(m["identityCount"], h.identity_count, "day {day}");
        assert_eq!(m["tokenCount"], h.token_count, "day {day}");
        assert_eq!(m["tdhRuleId"], hex(&h.tdh_rule_id), "day {day}");
        assert_eq!(m["cycleRoot"], hex(&c.cycle.cycle_root), "day {day}");
        assert_eq!(m["historyRoot"], hex(&c.cycle.history.root), "day {day}");
        assert_eq!(m["historyCount"], c.cycle.history.count, "day {day}");
        assert_eq!(m["floorsHash"], hex(&c.cycle.diagnostics.floors_hash), "day {day}");
        assert_eq!(m["logsRoot"], hex(&c.cycle.diagnostics.logs_root), "day {day}");
    }
}
