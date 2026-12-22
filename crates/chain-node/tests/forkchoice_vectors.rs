//! Fork choice against its traces (CHAIN-SPEC 8.8 and 8.9).
//!
//! - CHAIN-SPEC 8.9's `forkChoice` vectors are the conformance test: every
//!   step of every trace must give exactly what it expects, restarts from a
//!   damaged store, a schedule entry that changes the boost, 2.7's age at
//!   a restart at slot precision, the persisted equivocators, account-wide
//!   marks, evidence read in dropped lists, held bundles and their day
//!   unions, a union's account marks across a restart, option (b)'s release
//!   exemption, the release chain and the restart under a release
//!   included, and from rule version 4 the backup's rank (8.2). They are
//!   copied from the network (the release) into
//!   vectors/forkchoice/chain-spec-vectors.json
//!   (the chain-node tests).
//! - The Lean model's traces (vectors/sm/forkchoice/forkchoice.json,
//!   version 13, the Lean lane's draft B) are a second set: 8.9's
//!   87 traces as the model replays them, with the same steps
//!   as 8.9's, and seven of its own, three of the backup's. Every step must
//!   agree too.
//! - The trace writer writes CHAIN-SPEC's traces back so that this reader
//!   reads them the same.

mod forkchoice_common;

use chain_node::sm::forkchoice::trace;
use forkchoice_common::{cases, chain_spec, read, Runner};
use serde_json::Value;

/// Runs every case; returns the steps that differ, as (case, step index,
/// expected, got).
fn replay(file: &Value) -> (usize, Vec<(String, usize, Value, Value)>) {
    let mut steps = 0;
    let mut diffs = Vec::new();
    for c in cases(file) {
        let mut run = Runner::new(&c, c.options);
        for (i, (s, expect)) in c.steps.iter().enumerate() {
            let got = run.run(s);
            steps += 1;
            if &got != expect {
                diffs.push((c.id.clone(), i, expect.clone(), got));
            }
        }
    }
    (steps, diffs)
}

fn show(diffs: &[(String, usize, Value, Value)]) -> String {
    diffs
        .iter()
        .take(6)
        .map(|(id, i, want, got)| {
            let keys: Vec<&String> =
                want.as_object().unwrap().keys().filter(|k| want[k.as_str()] != got[k.as_str()]).collect();
            let fields: Vec<String> =
                keys.iter().map(|k| format!("  {k}: want {} got {}", want[k.as_str()], got[k.as_str()])).collect();
            format!("{id} step {i}:\n{}", fields.join("\n"))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn fork_choice_section() -> Value {
    let v = chain_spec();
    let mut fc = v["8"]["forkChoice"].clone();
    fc["machine"] = Value::from("forkchoice");
    fc
}

#[test]
fn chain_spec_fork_choice_traces() {
    // CHAIN-SPEC 8.9 `forkChoice` as the node's copy,, holds it:
    // 87 traces of 592 steps, every one exact, the nine backup traces of
    // rule version 4 among them.
    let file = fork_choice_section();
    assert_eq!(file["cases"].as_array().unwrap().len(), 87);
    for id in NEW_SINCE_2530E93.iter().chain(&RELEASE_SINCE_912D8DB).chain(&BACKUP_TRACES).chain(&[
        "evidence/account-keys",
        "store/restart-marks-persisted",
        "vote/epoch-zero",
        "store/release-long-range",
        "store/restart-too-old",
        "store/restart-release-recent",
    ]) {
        assert!(file["cases"].as_array().unwrap().iter().any(|c| c["id"] == *id), "{id}");
    }
    let (steps, diffs) = replay(&file);
    assert_eq!(steps, 592);
    assert!(diffs.is_empty(), "{} of {steps} steps differ:\n{}", diffs.len(), show(&diffs));
}

/// 8.9's traces new since draft D: ten, U1's day unions' at
/// draft F, and a union's account marks across a restart.
const NEW_SINCE_2530E93: [&str; 12] = [
    "evidence/list-dropped-one",
    "evidence/list-dropped-both",
    "evidence/list-held-both",
    "evidence/account-two-lists",
    "evidence/repeat-during-stall",
    "release/exemption-after-restart",
    "release/exemption-keeps-self-ok",
    "release/exemption-off-finalized",
    "evidence/bundle-held",
    "store/restart-bundle-held",
    "evidence/bundle-union",
    "evidence/bundle-union-account",
];

#[test]
fn chain_spec_vectors_name_their_release() {
    let v = chain_spec();
    assert_eq!(v["source"]["release"], "0.31.18");
    assert_eq!(v["8"]["forkChoice"]["format"], "6529-sm-vectors/1");
}

#[test]
fn the_lean_models_traces() {
    // vectors/sm/forkchoice version 13 (fork A, draft B), every
    // step exact, nothing skipped: 94 traces of 642 steps, 8.9's 87 at
    // the reference and the model's own seven: the justified-branch
    // alert, the restart behind the store's clock, U1's two day unions and
    // a union beside a network mark; and from rule version 4 a restart
    // that keeps no boost, the boost taken back once, and a backup's copy
    // held before its slot. A second backup's block that takes no boost,
    // the model's first, is 8.9's now, with the same steps. Each of 8.9's
    // 87, the node's copy, is there with 8.9's steps and expectations,
    // without the reference's mutations, which the model runs on its own
    // side.
    let spec = fork_choice_section();
    let spec = spec["cases"].as_array().unwrap();
    let file = read("../../vectors/sm/forkchoice/forkchoice.json");
    assert_eq!(file["version"], 13);
    let cases = file["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 94);
    assert!(cases.iter().all(|c| c["kind"] == "trace" && c.get("mutations").is_none()));
    for c in spec {
        let model = cases.iter().find(|x| x["id"] == c["id"]);
        let model = model.unwrap_or_else(|| panic!("8.9's {} is not among the model's", c["id"]));
        assert_eq!(model["steps"], c["steps"], "{}: the model's steps are 8.9's", c["id"]);
    }
    let own: Vec<&Value> =
        cases.iter().filter(|c| !spec.iter().any(|x| x["id"] == c["id"])).map(|c| &c["id"]).collect();
    assert_eq!(
        own,
        [
            "evidence/justified-branch-alert",
            "store/restart-clock-behind",
            "evidence/union-two-days",
            "evidence/union-and-network",
            "backup/restart-no-boost",
            "backup/takeover-once",
            "backup/buffered-before-slot"
        ]
    );
    assert!(!std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm/forkchoice/marks.json").exists());
    let (steps, diffs) = replay(&file);
    assert_eq!(steps, 642);
    assert!(diffs.is_empty(), "{} of {steps} steps differ:\n{}", diffs.len(), show(&diffs));
}

/// 8.9's traces of rule version 4's backup (8.2, 8.8): the
/// boost's floor at `backupDelayMs - blockSendMs`, a proposer's block
/// taking the boost from a backup's and never the reverse, and the ties.
const BACKUP_TRACES: [&str; 9] = [
    "backup/early-not-boosted",
    "backup/floor-edge",
    "backup/primary-takes-boost",
    "backup/primary-added-after-backup",
    "backup/late-primary-loses",
    "backup/primary-first",
    "backup/both-late-tie",
    "backup/four-blocks",
    "backup/second-backup-no-takeover",
];

/// 8.9's traces new since the node's previous copy,: reason 6
/// only while finalized's block is before the release block's slot, the
/// restart's release check and drop, and `releaseFinOk`, finalized kept at
/// the release chain's checkpoint.
const RELEASE_SINCE_912D8DB: [&str; 7] = [
    "store/release-passed",
    "store/restart-off-release",
    "store/restart-drops-off-release",
    "store/restart-finalized-off-release",
    "store/restart-lost-blocks",
    "store/restart-keeps-before-slot",
    "store/finalized-not-the-release-checkpoint",
];

#[test]
fn the_writer_writes_chain_specs_traces_back() {
    // Each CHAIN-SPEC trace, run and written by trace::Recorder, reads back
    // as the same steps: the same expectations, and events that run the
    // same.
    let file = fork_choice_section();
    let mut written = Vec::new();
    for c in cases(&file) {
        let mut run = Runner::new(&c, c.options);
        for (s, _) in &c.steps {
            run.run(s);
        }
        written.push(run.case_json());
    }
    let back: Value = serde_json::from_str(&trace::file(&written)).expect("the writer writes JSON");
    let (originals, copies) = (cases(&file), cases(&back));
    assert_eq!(originals.len(), copies.len());
    for (a, b) in originals.iter().zip(&copies) {
        assert_eq!(
            (&a.id, &a.clock, &a.anchor, a.start_ms, &a.release),
            (&b.id, &b.clock, &b.anchor, b.start_ms, &b.release)
        );
        assert_eq!(a.rosters, b.rosters, "{}", a.id);
        let want: Vec<&Value> = a.steps.iter().map(|(_, e)| e).collect();
        let got: Vec<&Value> = b.steps.iter().map(|(_, e)| e).collect();
        assert_eq!(want, got, "{}", a.id);
    }
    let (steps, diffs) = replay(&back);
    assert_eq!(steps, 592);
    assert!(diffs.is_empty(), "the written traces replay differently:\n{}", show(&diffs));
}
