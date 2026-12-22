//! A validator the holder stopped, started by its own service manager
//! (`systemctl start`, launchd, a recovery restart on Windows), waits
//! without starting, and reads its configuration only once Start has taken
//! the Stop off file: a configuration that can't be read no longer ends in
//! a restart every 30 s while the Stop is on file (slice 1.1 of the service
//! lane). The program itself, on every system the tests run on.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The run, killed if the test ends before it does.
struct Run(Child);

impl Drop for Run {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Waits up to `secs` for `done`.
fn within(secs: u64, mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    done()
}

#[test]
fn a_stopped_validator_waits_before_it_reads_its_configuration() {
    // What the Windows service's wrapper sets for the run it starts.
    waits_under("windows", ("VALIDATOR_UNDER_SERVICE", "1"));
}

/// The Mac app's own agent (slice 2a): launchd names the job in
/// `XPC_SERVICE_NAME`, which the program reads on every system.
#[test]
fn a_stopped_validator_waits_under_the_mac_apps_agent_too() {
    waits_under("agent", ("XPC_SERVICE_NAME", "io.6529.validator.agent"));
}

fn waits_under(name: &str, (key, value): (&str, &str)) {
    let base: PathBuf = std::env::temp_dir().join(format!("validator-stopped-waits-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let data = base.join("data");
    std::fs::create_dir_all(&data).unwrap();
    // A configuration no run can read: read first, it would end the run.
    std::fs::write(data.join("config.toml"), "this is not a configuration [").unwrap();
    std::fs::write(data.join("service-stopped"), "The holder stopped this validator.\n").unwrap();
    let stderr = base.join("stderr.txt");
    let mut run = Run(Command::new(env!("CARGO_BIN_EXE_validator"))
        .args(["run", "--no-browser", "--data-dir"])
        .arg(&data)
        .env_remove("VALIDATOR_UNDER_SERVICE")
        .env_remove("XPC_SERVICE_NAME")
        .env(key, value)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(File::create(&stderr).unwrap())
        .spawn()
        .unwrap());

    assert!(within(30, || read(&stderr).contains("Stopped by you")), "it says why it waits: {}", read(&stderr));
    // Still there a while later: it did not read the configuration.
    std::thread::sleep(Duration::from_secs(2));
    assert!(matches!(run.0.try_wait(), Ok(None)), "it waits: {}", read(&stderr));
    let progress = read(&data.join("run").join("progress.json"));
    assert!(progress.contains("Stopped by you"), "the app's start file says why: {progress}");

    // Start takes the Stop off file: the run goes on, reads the
    // configuration, and stops on it.
    std::fs::remove_file(data.join("service-stopped")).unwrap();
    let mut status = None;
    assert!(
        within(60, || {
            status = run.0.try_wait().ok().flatten();
            status.is_some()
        }),
        "it went on once the Stop was off file: {}",
        read(&stderr)
    );
    assert!(!status.unwrap().success(), "the configuration can't be read: {}", read(&stderr));
    assert!(read(&stderr).contains("taken off file"), "{}", read(&stderr));
    drop(run);
    let _ = std::fs::remove_dir_all(&base);
}
