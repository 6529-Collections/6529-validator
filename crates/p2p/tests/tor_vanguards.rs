//! The Arti patch "vanguards across the state lock" (vendor/tor-guardmgr,
//! vendor/tor-circmgr), live across two processes. A Tor client with full
//! vanguards that starts while another process holds the state lock (a new
//! release's validator beside the old one, in a warm handover) must keep
//! maintaining its vanguards, follow the holder's vanguard file, and take it
//! over once the holder is gone. Without the patch its maintenance task ends
//! at the first consensus ("Vanguard manager crashed") and nothing writes
//! the file again until a cold start.
//!
//! ```text
//! cargo test --release -p p2p --features tor-live-test --test tor_vanguards -- --nocapture --test-threads 1
//! ```
//!
//! The holder is this test binary again, run as a child process
//! ([`vanguard_lock_holder`]).

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use p2p::tor::{Tor, TorSettings};

/// The holder's folder, when this process is the holder.
const HOLDER_ENV: &str = "P2P_VANGUARD_HOLDER";
/// What the holder prints once its vanguard file is written.
const READY: &str = "HOLDER READY";

fn settings(dir: &Path) -> TorSettings {
    let mut s = TorSettings::in_dir(dir);
    s.trust_all_file_permissions = true;
    s.full_vanguards = true;
    s
}

/// Arti's vanguard file under the Tor folder `dir`.
fn vanguard_file(dir: &Path) -> PathBuf {
    dir.join("state").join("state").join("vanguards.json")
}

/// The relay IDs of each layer in the vanguard file: L2, L3.
fn layers(dir: &Path) -> (Vec<String>, Vec<String>) {
    let text = std::fs::read_to_string(vanguard_file(dir)).expect("the vanguard file");
    let v: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    let ids = |layer: &str| {
        let mut ids: Vec<String> =
            v[layer].as_array().map(|a| a.iter().map(|x| x["id"].to_string()).collect()).unwrap_or_default();
        ids.sort();
        ids
    };
    (ids("l2_vanguards"), ids("l3_vanguards"))
}

fn modified(dir: &Path) -> SystemTime {
    std::fs::metadata(vanguard_file(dir)).and_then(|m| m.modified()).expect("the vanguard file's time")
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap()
}

/// Arti's log, kept to look for what it said.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        std::io::stderr().write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn says(&self, words: &str) -> bool {
        String::from_utf8_lossy(&self.0.lock().unwrap()).contains(words)
    }
}

/// The holder's process: told to stop, then ended, if the test ends early
/// (a failed assertion), so it never keeps the lock and Tor running.
struct HolderProcess(std::process::Child, PathBuf);

impl Drop for HolderProcess {
    fn drop(&mut self) {
        let _ = std::fs::write(self.1.join("stop"), "");
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(10) {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The holder: a client with full vanguards that takes the state lock,
/// writes its vanguard file, says so, and holds the lock until told to go.
/// Run only as the child of [`full_vanguards_carry_across_the_state_lock`].
#[test]
#[ignore = "the lock holder of full_vanguards_carry_across_the_state_lock, run as its child process"]
fn vanguard_lock_holder() {
    let Some(dir) = std::env::var_os(HOLDER_ENV).map(PathBuf::from) else { return };
    let rt = runtime();
    rt.block_on(async {
        let tor = Tor::new(&settings(&dir)).expect("the holder's client");
        tokio::time::timeout(Duration::from_secs(900), tor.bootstrap())
            .await
            .expect("the holder connects within 15 minutes")
            .expect("the holder connects");
        let t0 = Instant::now();
        while !vanguard_file(&dir).exists() {
            assert!(t0.elapsed() < Duration::from_secs(300), "the holder wrote no vanguard file in 5 minutes");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        println!("{READY}");
        std::io::stdout().flush().unwrap();
        let t1 = Instant::now();
        while !dir.join("stop").exists() && t1.elapsed() < Duration::from_secs(1800) {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        drop(tor);
    });
}

#[test]
fn full_vanguards_carry_across_the_state_lock() {
    let log = Log::default();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            "warn,tor_guardmgr=debug,tor_circmgr=info,arti_client=info",
        ))
        .with_writer({
            let log = log.clone();
            move || log.clone()
        })
        .with_ansi(false)
        .try_init();
    let dir = std::env::temp_dir().join(format!("p2p-tor-live-vanguards-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // The holder, in a process of its own.
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["vanguard_lock_holder", "--exact", "--ignored", "--nocapture", "--test-threads", "1"])
        .env(HOLDER_ENV, &dir)
        .stdout(Stdio::piped())
        .spawn()
        .expect("the holder process");
    let (tx, rx) = std::sync::mpsc::channel();
    let out = child.stdout.take().unwrap();
    let mut holder = HolderProcess(child, dir.clone());
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            println!("[holder] {line}");
            if line.contains(READY) {
                let _ = tx.send(());
            }
        }
    });
    rx.recv_timeout(Duration::from_secs(1200)).expect("the holder's vanguard file within 20 minutes");
    let (l2, l3) = layers(&dir);
    println!("[vanguards] the holder's file: {} L2, {} L3", l2.len(), l3.len());
    assert!(!l2.is_empty() && !l3.is_empty(), "full vanguards: both layers");

    let rt = runtime();
    rt.block_on(async {
        // The reader: the same folder, the lock held by the holder.
        let tor = Tor::new(&settings(&dir)).expect("the reader's client");
        tokio::time::timeout(Duration::from_secs(900), tor.bootstrap())
            .await
            .expect("the reader connects within 15 minutes")
            .expect("the reader connects");
        assert!(log.says("Another process has the lock on our state files"), "the reader starts without the lock");
        // A consensus's update and two of the minute's reloads.
        tokio::time::sleep(Duration::from_secs(150)).await;
        assert!(!log.says("Vanguard manager crashed"), "the reader's vanguard task goes on without the lock");

        // The holder goes; the reader takes the lock within a minute or two
        // and writes the file, with the holder's vanguards.
        std::fs::write(dir.join("stop"), "").unwrap();
        let t0 = Instant::now();
        loop {
            if let Some(status) = holder.0.try_wait().unwrap() {
                println!("[vanguards] the holder ended: {status}");
                break;
            }
            assert!(t0.elapsed() < Duration::from_secs(120), "the holder didn't end");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        // The holder's last sets and write, now that it has ended (the
        // reader writes a minute later at most).
        let held = layers(&dir);
        let before = modified(&dir);
        let t1 = Instant::now();
        while modified(&dir) <= before {
            assert!(
                t1.elapsed() < Duration::from_secs(300),
                "the reader didn't write the vanguard file within 5 minutes of the holder's end"
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        println!("[vanguards] the reader wrote the file {:.0} s after the holder ended", t1.elapsed().as_secs_f64());
        assert!(log.says("We now own the lock on our state files"));
        assert_eq!(layers(&dir), held, "the reader carries the holder's vanguards on");
        assert!(!log.says("Vanguard manager crashed"));
        drop(tor);
    });
    drop(rt);
    drop(holder);
    let _ = std::fs::remove_dir_all(&dir);
}
