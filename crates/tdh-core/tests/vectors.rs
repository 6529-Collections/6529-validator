//! Check both TDH versions against the examples in `vectors/tdh` and
//! `vectors/tdh-v15`. The files in `vectors/tdh-no-vector` and
//! `vectors/tdh-v15-no-vector` must fail the format check.

use std::path::Path;
use tdh_core::vectors;

#[test]
fn all_tdh_vectors_pass() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/tdh");
    let files = vectors::vector_files(&dir).expect("vector directory");
    assert_eq!(files.len(), 117, "expected 117 calculation examples under vectors/tdh");
    let mut checks = 0;
    let mut failures = Vec::new();
    for f in &files {
        let rep = vectors::run_file(f, false);
        checks += rep.checks;
        if !rep.passed() {
            failures.push(format!("{}: {:?}", rep.name, rep.failures));
        }
    }
    assert!(failures.is_empty(), "failing vectors:\n{}", failures.join("\n"));
    assert_eq!(checks, 1589, "check count changed from the upstream run");
}

/// The runner must flag each file in `vectors/tdh-no-vector` as a format
/// error before reading any values. A calculation that rejects an input
/// at a later step does not satisfy this check.
#[test]
fn every_no_vector_file_fails_as_no_vector() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/tdh-no-vector");
    let files = vectors::vector_files(&dir).expect("no-vector directory");
    assert_eq!(files.len(), 17, "expected 17 format error cases under vectors/tdh-no-vector");
    let mut wrong = Vec::new();
    for f in &files {
        let rep = vectors::run_file(f, false);
        // the one failure is the vector error, found before any check ran
        let as_no_vector = rep.failures.len() == 1 && rep.failures[0].starts_with("vector error: ");
        if rep.passed() || !as_no_vector || rep.checks != 1 {
            wrong.push(format!("{}: {} checks, {:?}", rep.name, rep.checks, rep.failures));
        }
        if vectors::load_cycle(f).is_ok() {
            wrong.push(format!("{}: load_cycle did not refuse it as no vector", rep.name));
        }
    }
    assert!(wrong.is_empty(), "files not refused as no vector:\n{}", wrong.join("\n"));
}

/// Examples 108 through 118 and 127 cover the fixed cutoff for links and supplied
/// membership in `tdh-v1.5`.
#[test]
fn the_consolidation_source_vectors_pass() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/tdh-v15");
    let files = vectors::vector_files(&dir).expect("vector directory");
    assert_eq!(files.len(), 12, "expected 12 grouping examples under vectors/tdh-v15");
    let mut failures = Vec::new();
    let mut checks = 0;
    for f in &files {
        let rep = vectors::run_file(f, false);
        checks += rep.checks;
        if !rep.passed() {
            failures.push(format!("{}: {:?}", rep.name, rep.failures));
        }
    }
    assert!(failures.is_empty(), "failing vectors:\n{}", failures.join("\n"));
    assert!(checks >= 11, "every vector checked something ({checks})");
}

/// tdh-v1.5's no-vector files: a `consolidation` member the format doesn't
/// name, and a membership identity that is no list. Each is no vector.
#[test]
fn the_consolidation_source_no_vector_files_fail_as_no_vector() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/tdh-v15-no-vector");
    let files = vectors::vector_files(&dir).expect("no-vector directory");
    assert_eq!(files.len(), 2);
    for f in &files {
        let rep = vectors::run_file(f, false);
        let as_no_vector = rep.failures.len() == 1 && rep.failures[0].starts_with("vector error: ");
        assert!(!rep.passed() && as_no_vector, "{}: {:?}", rep.name, rep.failures);
        assert!(vectors::load_cycle(f).is_err(), "{}: load_cycle refuses it", rep.name);
    }
}
