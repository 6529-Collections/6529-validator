//! Platform regressions and security floors in the Tor dependency tree.

use std::sync::mpsc;
use std::time::{Duration, SystemTime};

use saturating_time::SaturatingTime;

/// Arti's tor-netdoc computes `valid_after.saturating_sub(delay)` for every
/// consensus. saturating-time 0.5.0 found the earliest `SystemTime` by a
/// search that never ended on Windows (100 ns clock resolution), so Arti
/// 0.46 and 0.47 could not parse a consensus there until this workspace
/// patched it. saturating-time 0.6.0, which Arti 0.48 and 0.49 use, has the
/// same fix; this test fails, instead of hanging, if it is lost.
#[test]
fn system_time_limits_are_found() {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let floor = SystemTime::UNIX_EPOCH.saturating_sub(Duration::from_secs(u64::MAX));
        let ceiling = SystemTime::UNIX_EPOCH.saturating_add(Duration::from_secs(u64::MAX));
        let valid_after = SystemTime::UNIX_EPOCH + Duration::from_secs(1_791_676_800);
        let start = valid_after.saturating_sub(Duration::from_secs(300));
        let _ = tx.send((floor, ceiling, valid_after, start));
    });
    let (floor, ceiling, valid_after, start) =
        rx.recv_timeout(Duration::from_secs(20)).expect("the SystemTime limit search did not finish");
    assert!(floor < SystemTime::UNIX_EPOCH);
    assert!(ceiling > valid_after);
    assert_eq!(valid_after.duration_since(start).unwrap(), Duration::from_secs(300));
    // The floor is the earliest representable time.
    assert!(floor.checked_sub(Duration::from_secs(1)).is_none());
}

/// The same fix, seen from the lockfile: every build of this workspace
/// (the release's, the bridges' live test, the devnet's) takes
/// saturating-time 0.6 or later, never 0.5, so no crate in it can run the
/// search that hangs Arti on Windows at 100% CPU while it parses the
/// consensus.
#[test]
fn the_lockfile_has_only_a_fixed_saturating_time() {
    let versions = locked_versions("saturating-time");
    assert!(!versions.is_empty(), "saturating-time in Cargo.lock");
    for (v, major, minor) in versions {
        assert!((major, minor) >= (0, 6), "saturating-time {v} has the search that hangs on Windows");
    }
}

/// TROVE-2026-073 (arti#2690): tor-dirmgr 0.48 and earlier store a
/// downloaded consensus before they check its signatures, and the SQLite
/// store then adds four days to its valid-until (`valid_until +
/// CONSENSUS_LIFETIME`, storage/sqlite.rs). A valid-until near the year 9999
/// overflows there: a panic that ends the directory manager's task. This
/// build unwinds, so the process lives on, but that Tor client never
/// refreshes its directory again. tor-dirmgr 0.49.0 (Arti 2.9.0) adds with
/// saturation instead. Every build of this workspace takes 0.49 or later.
#[test]
fn the_lockfile_has_only_a_fixed_tor_dirmgr() {
    let versions = locked_versions("tor-dirmgr");
    assert!(!versions.is_empty(), "tor-dirmgr in Cargo.lock");
    for (v, major, minor) in versions {
        assert!(
            (major, minor) >= (0, 49),
            "tor-dirmgr {v} has TROVE-2026-073: a forged consensus can end its directory task"
        );
    }
}

/// Every version of `name` in the workspace's Cargo.lock, with its major
/// and minor numbers.
fn locked_versions(name: &str) -> Vec<(String, u64, u64)> {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock")).unwrap();
    let entry = format!("name = \"{name}\"");
    lock.split("[[package]]")
        .filter(|p| p.lines().any(|l| l == entry))
        .filter_map(|p| p.lines().find_map(|l| l.strip_prefix("version = \"")?.strip_suffix('"')))
        .map(|v| {
            let mut parts = v.split('.').map(|n| n.parse::<u64>().unwrap());
            (v.to_string(), parts.next().unwrap(), parts.next().unwrap())
        })
        .collect()
}
