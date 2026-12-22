//! Run the TDH examples in a directory with `tdh-vectors <dir> [--verbose]`.

use std::path::Path;
use std::process::ExitCode;
use tdh_core::vectors;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let verbose = args.iter().any(|a| a == "--verbose");
    let positional: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    if positional.len() != 1 {
        eprintln!("usage: tdh-vectors <dir> [--verbose]");
        return ExitCode::from(2);
    }
    let files = match vectors::vector_files(Path::new(positional[0])) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(2);
        }
    };
    if files.is_empty() {
        eprintln!("no *.json vectors in {}", positional[0]);
        return ExitCode::from(2);
    }
    let mut passed = 0;
    let mut checks = 0;
    for f in &files {
        let rep = vectors::run_file(f, verbose);
        checks += rep.checks;
        let status = if rep.passed() { "PASS" } else { "FAIL" };
        println!("{}  {:<32} {:>4} checks", status, rep.name, rep.checks);
        for msg in &rep.failures {
            println!("      FAIL: {}", msg);
        }
        for note in &rep.notes {
            println!("      note: {}", note);
        }
        for line in &rep.dump {
            println!("      {}", line);
        }
        if rep.passed() {
            passed += 1;
        }
    }
    let failed = files.len() - passed;
    println!("Summary: {} of {} vectors passed, {} failed ({} checks).", passed, files.len(), failed, checks);
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
