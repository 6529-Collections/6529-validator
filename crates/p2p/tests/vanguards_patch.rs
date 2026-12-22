//! The Arti patch "vanguards across the state lock" (vendor/tor-guardmgr,
//! vendor/tor-circmgr; see the workspace manifest), offline: two Arti state
//! managers on one folder, as two clients or two processes share it.
//!
//! A reader that starts without the state lock, with full vanguards, keeps
//! its vanguard task through a consensus (Arti 0.47 ended it there, as its
//! write failed), takes the holder's vanguards when the holder's file
//! changes, and once it has the lock writes the holder's vanguards, not the
//! ones it picked itself, and goes on maintaining them. It fails without the
//! patch: the reload and the takeover don't exist there, and the reader's
//! task is gone after its first consensus.

#![cfg(feature = "tor")]

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use tor_config::ExplicitOrAuto;
use tor_guardmgr::vanguards::VanguardMgr;
use tor_guardmgr::{VanguardConfig, VanguardConfigBuilder, VanguardMode};
use tor_netdir::testnet;
use tor_netdir::testprovider::TestNetDirProvider;
use tor_netdir::NetDirProvider;
use tor_persist::{FsStateMgr, StateMgr};

/// Arti's runtime, with the process's TLS provider as the crate installs it.
fn arti_runtime() -> tor_rtcompat::tokio::TokioRustlsRuntime {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tor_rtcompat::tokio::TokioRustlsRuntime::current().unwrap()
}

fn full() -> VanguardConfig {
    let mut b = VanguardConfigBuilder::default();
    b.mode(ExplicitOrAuto::Explicit(VanguardMode::Full));
    b.build().unwrap()
}

fn file(dir: &Path) -> std::path::PathBuf {
    dir.join("state").join("vanguards.json")
}

/// The vanguard file as JSON, once it exists.
async fn written(dir: &Path, after: Option<SystemTime>) -> serde_json::Value {
    let t0 = Instant::now();
    loop {
        let m = std::fs::metadata(file(dir)).and_then(|m| m.modified()).ok();
        if m.is_some_and(|m| after.is_none_or(|a| m > a)) {
            let text = std::fs::read_to_string(file(dir)).unwrap();
            return serde_json::from_str(&text).unwrap();
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "the vanguard file wasn't written");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Until the vanguard file hasn't changed for a second (its writer is
/// waiting for something new), at most 20 s.
async fn quiet(dir: &Path) {
    let t0 = Instant::now();
    let mut last = (std::fs::metadata(file(dir)).and_then(|m| m.modified()).ok(), Instant::now());
    loop {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let now = std::fs::metadata(file(dir)).and_then(|m| m.modified()).ok();
        if now != last.0 {
            last = (now, Instant::now());
        } else if last.1.elapsed() >= Duration::from_secs(1) {
            return;
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "the vanguard file kept changing");
    }
}

fn layer_ids(v: &serde_json::Value, layer: &str) -> Vec<String> {
    let mut ids: Vec<String> = v[layer].as_array().unwrap_or(&Vec::new()).iter().map(|x| x["id"].to_string()).collect();
    ids.sort();
    ids
}

#[test]
fn a_reader_follows_the_holders_vanguards_and_takes_them_over() {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let dir = std::env::temp_dir().join(format!("p2p-vanguards-patch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    rt.block_on(async {
        let runtime = arti_runtime();
        let mistrust = fs_mistrust::Mistrust::new_dangerously_trust_everyone();
        let holder_state = FsStateMgr::from_path_and_mistrust(&dir, &mistrust).unwrap();
        assert!(holder_state.try_lock().unwrap().held());
        let reader_state = FsStateMgr::from_path_and_mistrust(&dir, &mistrust).unwrap();
        assert!(!reader_state.try_lock().unwrap().held(), "the holder has the lock");
        let netdir = Arc::new(testnet::construct_netdir().unwrap_if_sufficient().unwrap());

        // The reader first: no file yet, so it picks its own at its first
        // consensus, and can't write them.
        let reader_dirs = Arc::new(TestNetDirProvider::new());
        let reader = Arc::new(VanguardMgr::new(&full(), runtime.clone(), reader_state.clone(), false).unwrap());
        reader.launch_background_tasks(&(reader_dirs.clone() as Arc<dyn NetDirProvider>)).unwrap();
        reader_dirs.set_netdir_and_notify(netdir.clone()).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!file(&dir).exists(), "a reader never writes the file");

        // The holder picks its own and writes them.
        let holder_dirs = Arc::new(TestNetDirProvider::new());
        let holder = Arc::new(VanguardMgr::new(&full(), runtime.clone(), holder_state.clone(), false).unwrap());
        holder.launch_background_tasks(&(holder_dirs.clone() as Arc<dyn NetDirProvider>)).unwrap();
        holder_dirs.set_netdir_and_notify(netdir.clone()).await;
        let held = written(&dir, None).await;
        let (l2, l3) = (layer_ids(&held, "l2_vanguards"), layer_ids(&held, "l3_vanguards"));
        assert!(!l2.is_empty() && !l3.is_empty(), "full vanguards: both layers");

        // The reader follows the holder's file. Then the holder goes, the
        // reader takes the lock, and its own task writes at the next
        // consensus: the holder's vanguards, which it took by the reload
        // alone (no takeover call here), not the ones it picked.
        reader.reload_persistent_state().unwrap();
        drop(holder);
        holder_state.unlock().unwrap();
        assert!(reader_state.try_lock().unwrap().held(), "the reader takes the lock");
        let before = std::fs::metadata(file(&dir)).unwrap().modified().unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        reader_dirs.set_netdir_and_notify(netdir.clone()).await;
        let taken = written(&dir, Some(before)).await;
        assert_eq!(
            (layer_ids(&taken, "l2_vanguards"), layer_ids(&taken, "l3_vanguards")),
            (l2.clone(), l3.clone()),
            "the holder's vanguards, not the reader's own: its task went on past its first consensus"
        );
        drop(reader);
    });
    drop(rt);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A file that doesn't change (its writer stopped writing it) is taken once,
/// not every minute over the reader's own maintenance, and a layer the file
/// lacks never empties the reader's.
#[test]
fn an_unchanged_or_emptier_file_leaves_the_reader_alone() {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let dir = std::env::temp_dir().join(format!("p2p-vanguards-stale-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    rt.block_on(async {
        let runtime = arti_runtime();
        let mistrust = fs_mistrust::Mistrust::new_dangerously_trust_everyone();
        let holder_state = FsStateMgr::from_path_and_mistrust(&dir, &mistrust).unwrap();
        assert!(holder_state.try_lock().unwrap().held());
        let netdir = Arc::new(testnet::construct_netdir().unwrap_if_sufficient().unwrap());
        let holder_dirs = Arc::new(TestNetDirProvider::new());
        let holder = Arc::new(VanguardMgr::new(&full(), runtime.clone(), holder_state.clone(), false).unwrap());
        holder.launch_background_tasks(&(holder_dirs.clone() as Arc<dyn NetDirProvider>)).unwrap();
        holder_dirs.set_netdir_and_notify(netdir.clone()).await;
        let held = written(&dir, None).await;
        // The holder writes again at once: each round of its maintenance
        // starts with rotate_expired, which flushes, and then it waits for
        // the next consensus or expiry. This test writes the same file
        // through the holder's own state manager, so only once the holder is
        // quiet, or two replaces of vanguards.json race (NotFound on Windows:
        // 20 of 300 runs twelve at a time). Its task holds the manager while
        // it waits, so dropping it doesn't stop it. (A node never writes the
        // file beside its own manager this way; the nearest a product gets is
        // Arti giving up the state lock after a failed bootstrap while the
        // task is between can_store and its write: one store then fails and
        // is logged, and the task goes on.)
        quiet(&dir).await;
        drop(holder);

        // A file with no L3 layer, as a lite writer's would be.
        let mut no_l3 = held.clone();
        no_l3["l3_vanguards"] = serde_json::json!([]);
        holder_state.store("vanguards", &no_l3).unwrap();

        let reader_state = FsStateMgr::from_path_and_mistrust(&dir, &mistrust).unwrap();
        assert!(!reader_state.try_lock().unwrap().held());
        let reader_dirs = Arc::new(TestNetDirProvider::new());
        let reader = Arc::new(VanguardMgr::new(&full(), runtime.clone(), reader_state.clone(), false).unwrap());
        reader.launch_background_tasks(&(reader_dirs.clone() as Arc<dyn NetDirProvider>)).unwrap();
        reader_dirs.set_netdir_and_notify(netdir.clone()).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        // Reloads of the unchanged file, then the takeover.
        for _ in 0..3 {
            reader.reload_persistent_state().unwrap();
        }
        holder_state.unlock().unwrap();
        assert!(reader_state.try_lock().unwrap().held());
        let before = std::fs::metadata(file(&dir)).unwrap().modified().unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        reader.upgrade_to_owned_persistent_state().unwrap();
        let taken = written(&dir, Some(before)).await;
        assert_eq!(layer_ids(&taken, "l2_vanguards"), layer_ids(&held, "l2_vanguards"), "the file's L2");
        assert!(!layer_ids(&taken, "l3_vanguards").is_empty(), "its own L3 kept, not the file's empty one");
        drop(reader);
    });
    drop(rt);
    let _ = std::fs::remove_dir_all(&dir);
}
