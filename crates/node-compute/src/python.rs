//! The optional third implementation of the dual run (D125, `[dual_run]
//! python`): the network's Python reference on the same canonical input,
//! under a timeout.
//!
//! The node writes the input in the daily job's format (`recorded`) and a
//! small driver (`python_reference.py`, compiled into the binary) to a
//! temporary directory, runs `python -I driver --reference DIR`, and
//! compares every identity's and wallet's final, base and raw TDH and boost,
//! and the totals, with the Rust core's. The reference has no Keccak trees:
//! the roots are compared through the records they commit to.
//!
//! Its failure to run (no interpreter, or one older than 3.10, no reference,
//! an input it can't read, values it can't write, running out of memory, a
//! timeout) is not a mismatch: the report then names only the two built-in
//! implementations, and the log says why. Its disagreement is, and so is
//! its computation finding no result, or failing, where the core found one.

use crate::dual::{CoreResult, Differences};
use eth::history::History;
use eth::CanonicalInput;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The driver, compiled in.
pub const DRIVER: &str = include_str!("python_reference.py");

/// How long the node waits for the reference's error output to end after
/// it exits. A process it left behind can hold the pipe open for good, as
/// the Microsoft Store's `python3` alias does on Windows (B124).
const STDERR_GRACE: Duration = Duration::from_secs(2);

/// The most of the reference's error output kept.
const STDERR_MAX: usize = 64 * 1024;

/// What the reference did.
#[derive(Debug)]
pub enum PythonOutcome {
    /// It ran: its records, compared.
    Ran {
        /// The differences from the core.
        differences: Differences,
        /// Milliseconds.
        millis: u32,
    },
    /// It could not run; not a mismatch.
    Failed(String),
}

/// Values of one record: final, base, raw, boost in cents.
type Values = [u128; 4];

struct Output {
    identities: BTreeMap<String, Values>,
    wallets: BTreeMap<String, Values>,
    totals: Values,
}

fn values(v: &Value) -> Option<Values> {
    let a = v.as_array()?;
    if a.len() != 4 {
        return None;
    }
    let mut out = [0u128; 4];
    for (o, x) in out.iter_mut().zip(a) {
        *o = x.as_str()?.parse().ok()?;
    }
    Some(out)
}

fn parse(text: &str) -> Result<Output, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("the reference's output: {e}"))?;
    let map = |k: &str| -> Result<BTreeMap<String, Values>, String> {
        v.get(k)
            .and_then(Value::as_object)
            .ok_or(format!("no {k}"))?
            .iter()
            .map(|(key, x)| values(x).map(|x| (key.clone(), x)).ok_or(format!("{k} {key}: not four values")))
            .collect()
    };
    Ok(Output {
        identities: map("identities")?,
        wallets: map("wallets")?,
        totals: v.get("totals").and_then(values).ok_or("no totals")?,
    })
}

fn wallet_key(a: &tdh_core::types::Address) -> String {
    let mut s = String::from("0x");
    for b in a.0 {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Compares the reference's records with the core's.
fn compare(core: &CoreResult, py: &Output) -> Differences {
    let mut d = Differences::default();
    let of = |r: &tdh_core::scores::Record| [r.final_tdh, r.base, r.raw, r.beta];
    let t = &core.output.totals;
    d.eq(
        "totals (final, final excluding sinks, base, raw)",
        [t.final_tdh, t.final_excluding_sinks, t.base, t.raw],
        py.totals,
    );
    d.eq("identity records", [core.output.identities.len() as u128, 0, 0, 0], [py.identities.len() as u128, 0, 0, 0]);
    for (k, r) in &core.output.identities {
        match py.identities.get(k) {
            Some(v) => d.eq(&format!("identity {k} (final, base, raw, boost)"), of(r), *v),
            None => d.note(format!("identity {k}: not in the Python reference's result")),
        }
    }
    d.eq("wallet records", [core.output.wallets.len() as u128, 0, 0, 0], [py.wallets.len() as u128, 0, 0, 0]);
    for (w, r) in &core.output.wallets {
        let k = wallet_key(w);
        match py.wallets.get(&k) {
            Some(v) => d.eq(&format!("wallet {k} (final, base, raw, boost)"), of(r), *v),
            None => d.note(format!("wallet {k}: not in the Python reference's result")),
        }
    }
    d
}

fn scratch_dir() -> PathBuf {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!("node-compute-python-{}-{n}", std::process::id()))
}

/// Runs the reference on `input` and compares it with `core`.
pub fn run<H: History>(
    interpreter: &str,
    reference: &Path,
    timeout: Duration,
    input: &CanonicalInput<H>,
    core: &CoreResult,
) -> PythonOutcome {
    let started = Instant::now();
    let dir = scratch_dir();
    let outcome = run_in(&dir, interpreter, reference, timeout, input, core, started);
    let _ = std::fs::remove_dir_all(&dir);
    outcome
}

fn run_in<H: History>(
    dir: &Path,
    interpreter: &str,
    reference: &Path,
    timeout: Duration,
    input: &CanonicalInput<H>,
    core: &CoreResult,
    started: Instant,
) -> PythonOutcome {
    let fail = |e: String| PythonOutcome::Failed(e);
    if let Err(e) = std::fs::create_dir_all(dir) {
        return fail(format!("{}: {e}", dir.display()));
    }
    let script = dir.join("python_reference.py");
    let file = dir.join("canonical-input.jsonl.gz");
    let out = dir.join("values.json");
    if let Err(e) = std::fs::write(&script, DRIVER) {
        return fail(e.to_string());
    }
    let mut header = crate::recorded::header_of(input, crate::recorded::mode_label(input.mode()));
    // P26 §6.0: the cycle's consolidation source, when it is not the events
    // up to B_N, for the driver to group by.
    if let (Some(h), Some(c)) = (header.as_object_mut(), consolidation_json(&core.input.consolidation)) {
        h.insert("consolidation".into(), c);
    }
    if let Err(e) = crate::recorded::write(&file, &header, input.raw_logs()) {
        return fail(e);
    }
    if let Some(alias) = store_alias(interpreter) {
        return fail(format!("{} is the Microsoft Store's alias, not an installed Python", alias.display()));
    }
    let mut cmd = Command::new(interpreter);
    cmd.arg("-I").arg(&script).arg("--reference").arg(reference).arg("--input").arg(&file).arg("--out").arg(&out);
    let (status, stderr) = match run_child(cmd, timeout, started) {
        Ok(r) => r,
        Err(e) => return fail(format!("{interpreter}: {e}")),
    };
    let millis = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
    match judge(status.code(), &stderr) {
        Exit::Values => match std::fs::read_to_string(&out).map_err(|e| e.to_string()).and_then(|t| parse(&t)) {
            Ok(py) => PythonOutcome::Ran { differences: compare(core, &py), millis },
            Err(e) => fail(e),
        },
        Exit::Disagrees(why) => {
            let mut differences = Differences::default();
            differences.note(why);
            PythonOutcome::Ran { differences, millis }
        }
        Exit::DidNotRun => fail(format!("the reference stopped ({status}): {}", stderr.trim())),
    }
}

/// The input file's `consolidation` member (P26 §6.0): `{"through": F}`
/// for the events up to F only, `{"membership": [[wallet, ...], ...]}` for
/// the chain's identities (lowercase `0x` addresses), nothing for the events
/// up to B_N.
fn consolidation_json(source: &tdh_core::consolidation::Source) -> Option<serde_json::Value> {
    use tdh_core::consolidation::Source;
    match source {
        Source::Events => None,
        Source::EventsThrough(f) => Some(serde_json::json!({ "through": f })),
        Source::Membership(ids) => {
            let ids: Vec<Vec<String>> = ids.iter().map(|id| id.iter().map(|w| w.to_string()).collect()).collect();
            Some(serde_json::json!({ "membership": ids }))
        }
    }
}

/// What the reference's exit says ([`DRIVER`]'s exit codes).
#[derive(Debug, PartialEq, Eq)]
enum Exit {
    /// It wrote its values.
    Values,
    /// Its computation found no result, or failed, where the core found
    /// one: a disagreement, which the check exists to catch.
    Disagrees(String),
    /// It didn't run: no interpreter that runs the driver (or one older
    /// than 3.10), no reference, an input it couldn't read, values it
    /// couldn't write, or no memory left. Not counted.
    DidNotRun,
}

/// Exit 1 is the computation's only when the driver said so: an
/// interpreter that can't run the driver at all also exits 1.
fn judge(code: Option<i32>, stderr: &str) -> Exit {
    let said = |word: &str| stderr.lines().find(|l| l.starts_with(word)).map(str::to_string);
    match code {
        Some(0) => Exit::Values,
        Some(1) => match said("INPUT_INVALID:") {
            Some(l) => Exit::Disagrees(format!("the Python reference finds no result: {l}")),
            None => said("COMPUTATION_FAILED:")
                .map_or(Exit::DidNotRun, |l| Exit::Disagrees(format!("the Python reference failed: {l}"))),
        },
        _ => Exit::DidNotRun,
    }
}

/// Runs `cmd` with no input or output and its error output read on a
/// thread, until it exits or `timeout` from `started` (then it is killed).
/// Its error output is what arrived by then and within [`STDERR_GRACE`]
/// after: a process left behind with the pipe never ends it (B124).
fn run_child(
    mut cmd: Command,
    timeout: Duration,
    started: Instant,
) -> Result<(std::process::ExitStatus, String), String> {
    let mut child =
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    if let Some(mut pipe) = child.stderr.take() {
        std::thread::spawn(move || {
            let (mut kept, mut chunk) = (Vec::new(), [0u8; 8192]);
            // Read to the end, so the child never blocks on a full pipe;
            // keep the first STDERR_MAX bytes.
            while let Ok(n) = std::io::Read::read(&mut pipe, &mut chunk) {
                if n == 0 {
                    break;
                }
                let room = STDERR_MAX.saturating_sub(kept.len());
                kept.extend_from_slice(&chunk[..n.min(room)]);
            }
            let _ = tx.send(String::from_utf8_lossy(&kept).into_owned());
        });
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if started.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("no answer in {} s", timeout.as_secs()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    };
    Ok((status, rx.recv_timeout(STDERR_GRACE).unwrap_or_default()))
}

/// Where `interpreter` resolves to when that is the Microsoft Store's app
/// execution alias (`...\Microsoft\WindowsApps\python3.exe`), which opens
/// the Store instead of running Python; `None` anywhere else (B124).
fn store_alias(interpreter: &str) -> Option<PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let found = on_path(interpreter)?;
    is_store_alias(&found).then_some(found)
}

/// Whether `path` lies in a `WindowsApps` folder: an app execution alias.
fn is_store_alias(path: &Path) -> bool {
    path.parent().and_then(Path::file_name).is_some_and(|d| d.eq_ignore_ascii_case("WindowsApps"))
}

/// `name` as the system finds it: itself when it names a path, else the
/// first `PATH` entry that holds it (with `.exe` on Windows). An alias is a
/// reparse point, so its own metadata is read, not its target's.
fn on_path(name: &str) -> Option<PathBuf> {
    let p = Path::new(name);
    if p.components().count() > 1 {
        return Some(p.to_path_buf());
    }
    let names: Vec<String> = if cfg!(windows) && p.extension().is_none() {
        vec![format!("{name}.exe"), name.to_string()]
    } else {
        vec![name.to_string()]
    };
    std::env::split_paths(&std::env::var_os("PATH")?)
        .flat_map(|d| names.iter().map(move |n| d.join(n)))
        .find(|c| std::fs::symlink_metadata(c).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// B124: on Windows the Store's `python3` alias exits but leaves a
    /// process holding its error pipe, and reading that pipe to its end
    /// never returned, so the dual run's test hung. A child that leaves its
    /// pipe open no longer holds the node. The process left behind holds
    /// the pipe for 40 s; the call ends well before (it took 2.6 s here
    /// alone, and up to 7.7 s with other tests and a node running, so the
    /// bound is loose).
    #[test]
    fn a_child_that_leaves_its_pipe_open_does_not_hold_the_node() {
        let cmd = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/c", "start", "/b", "ping", "-n", "41", "127.0.0.1"]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", "sleep 40 >&2 & exit 0"]);
            c
        };
        let t0 = Instant::now();
        let (status, _) = run_child(cmd, Duration::from_secs(60), t0).unwrap();
        assert!(status.success());
        assert!(t0.elapsed() < Duration::from_secs(25), "{:?}", t0.elapsed());
    }

    #[test]
    fn the_store_alias_is_no_python() {
        // Forward slashes: a separator on every system the tests run on.
        assert!(is_store_alias(Path::new("C:/Users/u/AppData/Local/Microsoft/WindowsApps/python3.exe")));
        assert!(!is_store_alias(Path::new("C:/Python312/python.exe")));
        assert!(!is_store_alias(Path::new("/usr/bin/python3")));
        assert_eq!(on_path("no-such-interpreter-b124"), None);
    }

    fn output_of(core: &CoreResult) -> Output {
        let of = |r: &tdh_core::scores::Record| [r.final_tdh, r.base, r.raw, r.beta];
        let t = &core.output.totals;
        Output {
            identities: core.output.identities.iter().map(|(k, r)| (k.clone(), of(r))).collect(),
            wallets: core.output.wallets.iter().map(|(w, r)| (wallet_key(w), of(r))).collect(),
            totals: [t.final_tdh, t.final_excluding_sinks, t.base, t.raw],
        }
    }

    /// Only the reference's computation can disagree. Its own words on exit
    /// 1 say so; an interpreter that can't run the driver also exits 1 (a
    /// syntax error), and an input it can't read exits 4: neither is
    /// counted.
    #[test]
    fn only_the_computation_disagrees() {
        assert_eq!(judge(Some(0), ""), Exit::Values);
        let Exit::Disagrees(w) = judge(Some(1), "INPUT_INVALID: a log out of order\n") else { panic!() };
        assert_eq!(w, "the Python reference finds no result: INPUT_INVALID: a log out of order");
        let crash = "COMPUTATION_FAILED: KeyError('x')\nTraceback (most recent call last):\n  File \"tdh_v1.py\"\nKeyError: 'x'\n";
        assert!(
            matches!(judge(Some(1), crash), Exit::Disagrees(w) if w.ends_with("COMPUTATION_FAILED: KeyError('x')"))
        );
        assert_eq!(judge(Some(4), "the reference ran out of memory"), Exit::DidNotRun);
        let syntax = "  File \"python_reference.py\", line 31\nSyntaxError: invalid syntax\n";
        assert_eq!(judge(Some(1), syntax), Exit::DidNotRun);
        assert_eq!(judge(Some(3), "no reference under x"), Exit::DidNotRun);
        assert_eq!(judge(Some(4), "the input can't be read: EOFError()"), Exit::DidNotRun);
        assert_eq!(judge(None, ""), Exit::DidNotRun, "killed");
    }

    /// The driver itself, where a Python 3 is installed: a reference whose
    /// computation raises is a disagreement (exit 1, COMPUTATION_FAILED);
    /// an input that isn't gzip is no run (exit 4).
    #[test]
    fn the_driver_tells_a_failed_computation_from_an_unreadable_input() {
        let python = if cfg!(windows) { "python" } else { "python3" };
        if store_alias(python).is_some() {
            eprintln!("only the Store's alias here: skipped");
            return;
        }
        let ok = Command::new(python)
            .arg("-c")
            .arg("import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)")
            .output();
        if !ok.is_ok_and(|o| o.status.success()) {
            eprintln!("no Python 3.10 or later here: skipped");
            return;
        }
        let dir = scratch_dir();
        let reference = dir.join("reference");
        std::fs::create_dir_all(&reference).unwrap();
        std::fs::write(
            reference.join("tdh_v1.py"),
            "RULE_VERSION = 'tdh-v1.4'\nPARAMS = {'consolidation_gate_activation_s': 0}\n\
             class InputIntegrityError(Exception):\n    pass\n\
             def decode_transfer_log(log, ts):\n    raise KeyError('a field the reference wants')\n",
        )
        .unwrap();
        let script = dir.join("python_reference.py");
        std::fs::write(&script, DRIVER).unwrap();
        let input = dir.join("canonical-input.jsonl.gz");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(
            &mut gz,
            b"{\"cutoff\": {\"block\": 1, \"timestamp\": 2}, \"floors\": []}\n{\"blockTimestamp\": \"0x2\"}\n",
        )
        .unwrap();
        std::fs::write(&input, gz.finish().unwrap()).unwrap();
        let run = |input: &Path| -> (Option<i32>, Exit) {
            let o = Command::new(python)
                .arg("-I")
                .arg(&script)
                .arg("--reference")
                .arg(&reference)
                .arg("--input")
                .arg(input)
                .arg("--out")
                .arg(dir.join("values.json"))
                .output()
                .unwrap();
            (o.status.code(), judge(o.status.code(), &String::from_utf8_lossy(&o.stderr)))
        };
        assert!(matches!(run(&input), (Some(1), Exit::Disagrees(w)) if w.contains("COMPUTATION_FAILED")));
        let untimed = dir.join("untimed.jsonl.gz");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, b"{\"cutoff\": {\"block\": 1, \"timestamp\": 2}, \"floors\": []}\n{}\n")
            .unwrap();
        std::fs::write(&untimed, gz.finish().unwrap()).unwrap();
        assert_eq!(run(&untimed), (Some(4), Exit::DidNotRun), "a log without its block's time is the input's");
        let broken = dir.join("broken.jsonl.gz");
        std::fs::write(&broken, b"not gzip").unwrap();
        assert_eq!(run(&broken), (Some(4), Exit::DidNotRun));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Equal records agree; one value, one record or the totals off is a
    /// difference; the driver's output is read strictly.
    #[test]
    fn the_reference_is_compared_record_by_record() {
        let chain = crate::synthetic::SyntheticChain::new(29, 20_745, 20_746).unwrap();
        let input = chain.input(20_746).unwrap();
        let core = crate::dual::run_core(&input, 20_746, None, commit::tdh::Sinks::Left, &Default::default()).unwrap();
        assert_eq!(compare(&core, &output_of(&core)).count, 0);
        let mut off = output_of(&core);
        let first = off.wallets.keys().next().unwrap().clone();
        off.wallets.get_mut(&first).unwrap()[1] += 1;
        let d = compare(&core, &off);
        assert_eq!(d.count, 1);
        assert!(d.first[0].starts_with(&format!("wallet {first}")), "{:?}", d.first);
        let mut missing = output_of(&core);
        let k = missing.identities.keys().next().unwrap().clone();
        missing.identities.remove(&k);
        assert_eq!(compare(&core, &missing).count, 2, "the count and the record");
        let mut totals = output_of(&core);
        totals.totals[0] += 1;
        assert_eq!(compare(&core, &totals).count, 1);
        // The driver's output: four decimal strings a record, nothing else.
        assert!(parse(r#"{"identities":{},"wallets":{"0x01":["1","2","3","4"]},"totals":["1","1","1","1"]}"#).is_ok());
        assert!(parse(r#"{"identities":{},"wallets":{"0x01":[1,2,3,4]},"totals":["1","1","1","1"]}"#).is_err());
        assert!(parse(r#"{"identities":{},"wallets":{"0x01":["1","2","3"]},"totals":["1","1","1","1"]}"#).is_err());
        assert!(parse(r#"{"identities":{},"wallets":{}}"#).is_err());
    }
}
