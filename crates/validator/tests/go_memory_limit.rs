//! The validator's main replaces an empty or malformed `GOMEMLIMIT` with
//! 256MiB before anything else runs, and says so on stderr; a value Go
//! accepts, or none, passes without a word. `validator run` also names the
//! replaced value in its log once logging has started. The program itself,
//! through `validator --version` and `validator run`.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// stderr of `validator --version`, with `GOMEMLIMIT` set to `limit`, or
/// removed when None.
fn version_stderr(limit: Option<&str>) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_validator"));
    cmd.arg("--version");
    match limit {
        Some(v) => cmd.env("GOMEMLIMIT", v),
        None => cmd.env_remove("GOMEMLIMIT"),
    };
    let out = cmd.output().expect("validator --version");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn main_replaces_only_a_gomemlimit_go_refuses() {
    for (given, shown) in [("256M", "\"256M\""), ("", "\"\"")] {
        let err = version_stderr(Some(given));
        let want = format!("validator: GOMEMLIMIT={shown} is empty or malformed; using GOMEMLIMIT=256MiB");
        assert!(err.lines().any(|l| l == want), "{given:?}: {err}");
    }
    for given in [Some("off"), Some("1GiB"), None] {
        let err = version_stderr(given);
        assert!(!err.contains("GOMEMLIMIT"), "{given:?}: {err}");
    }
}

/// The test's folder, removed when the test ends, failed or not.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The run, killed when the test ends, failed or not. Declared after the
/// folder, so it is dropped first and nothing holds the folder open.
struct Run(Child);

impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// The last `n` lines of `text`.
fn tail(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

/// `validator run`, started with `GOMEMLIMIT=256M`, names "256M" in its
/// log. Its folder is one `validator init` set up without Tor, with the
/// password file emptied. The run writes the notice right after its log
/// starts; it then builds its parts without starting any, and stops by
/// itself at run_with's password check, before the node's signer and
/// network start. So it makes no connection, and the test checks that it
/// stopped there.
#[test]
fn the_runs_log_names_a_replaced_gomemlimit() {
    let dir = Dir(std::env::temp_dir().join(format!("validator-go-memory-limit-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).unwrap();
    let data = dir.0.join("data");
    let d = data.to_str().unwrap();
    let init = Command::new(env!("CARGO_BIN_EXE_validator"))
        .args(["init", "--data-dir", d, "--mode", "datacenter", "--tor", "off"])
        .env_remove("VALIDATOR_DATA_DIR")
        .env_remove("GOMEMLIMIT")
        .output()
        .expect("validator init");
    assert!(init.status.success(), "init: {}", String::from_utf8_lossy(&init.stderr));
    // The file the run checks: were it somewhere else, the write below
    // would make a new file, and the run would go on to the network.
    let password = data.join("secrets").join("password");
    assert!(password.is_file(), "init wrote no {}", password.display());
    std::fs::write(&password, "").unwrap();
    let stderr = dir.0.join("stderr.txt");
    let mut run = Run(Command::new(env!("CARGO_BIN_EXE_validator"))
        .args(["run", "--no-browser", "--data-dir", d])
        .env("GOMEMLIMIT", "256M")
        // It replaces the log's filter, and could leave the notice out.
        .env_remove("VALIDATOR_LOG")
        .env_remove("VALIDATOR_DATA_DIR")
        .env_remove("VALIDATOR_UNDER_SERVICE")
        .env_remove("XPC_SERVICE_NAME")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&stderr).unwrap())
        .spawn()
        .expect("validator run"));
    let log = data.join("logs").join("validator.log");
    let end = Instant::now() + Duration::from_secs(60);
    let mut status = None;
    while status.is_none() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
        status = run.0.try_wait().expect("the run's status");
    }
    let (text, err) = (read(&log), read(&stderr));
    assert!(
        status.is_some(),
        "the run did not stop within 60 s; validator.log's last lines:\n{}\nstderr's last lines:\n{}",
        tail(&text, 20),
        tail(&err, 20)
    );
    // The password check's own line, as the run prints its stop.
    let stopped =
        err.lines().any(|l| l.starts_with("validator run: the key's password file ") && l.ends_with(" is empty"));
    assert!(stopped, "it stopped elsewhere: {err}");
    let want = "GOMEMLIMIT=\"256M\" in the validator's environment is empty or malformed";
    assert!(text.contains(want), "no notice naming \"256M\" in validator.log; its last lines:\n{}", tail(&text, 20));
}
