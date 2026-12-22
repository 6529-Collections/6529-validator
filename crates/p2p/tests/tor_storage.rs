//! Arti's folders at start (src/tor/storage.rs), offline: a saved state
//! Arti can't read (a Windows tester on rc.8: "corrupted data in persistent
//! state: Error setting up the guard manager" at every start), and the
//! permission check on the folders above the data folder (a Mac tester on
//! rc.8: a world-writable `~/Library` stopped the validator at every
//! start).
//!
//! Arti's only bridge is a closed loopback port, so nothing leaves this
//! machine.

#![cfg(feature = "tor")]

use std::path::{Path, PathBuf};
use std::time::Duration;

use arti_client::HasKind;
use p2p::tor::{storage, Tor, TorError, TorSettings};

fn fresh_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("p2p-tor-storage-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Settings for Arti under `tor`, offline.
fn offline(tor: &Path) -> TorSettings {
    let mut s = TorSettings::in_dir(tor);
    s.bridges = vec!["127.0.0.1:1 0123456789ABCDEF0123456789ABCDEF01234567".into()];
    s
}

/// A guard file as a crash or a power cut can leave it on Windows, beside
/// an onion service's key that must survive.
fn damaged_state(tor: &Path) {
    let records = tor.join("state").join("state");
    std::fs::create_dir_all(&records).unwrap();
    std::fs::write(records.join("guards.json"), [0u8; 512]).unwrap();
    let key = tor.join("state").join("keystore").join("hss").join("validator");
    std::fs::create_dir_all(&key).unwrap();
    std::fs::write(key.join("ks_hs_id.ed25519_expanded_private"), "the onion key").unwrap();
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap()
}

fn unreadable_folders(tor: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(tor)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("state-unreadable-")))
        .collect();
    v.sort();
    v
}

#[test]
fn a_state_arti_cannot_read_is_set_aside_and_tor_starts_fresh_once() {
    let dir = fresh_dir("unreadable");
    let tor_dir = dir.join("tor");
    damaged_state(&tor_dir);
    let mut s = offline(&tor_dir);
    s.trust_all_file_permissions = true;
    let rt = runtime();
    rt.block_on(async {
        let tor = Tor::new(&s).expect("the client is made; Arti reads its state on first use");
        // Arti's own first use: the damaged guard file stops it, every time.
        let e = tor.client().bootstrap().await.expect_err("the damaged state");
        assert!(storage::state_unreadable(&e), "{e}");
        assert!(storage::state_unreadable(&tor.client().bootstrap().await.unwrap_err()), "it stays stopped");
        // The validator's bootstrap sets the records aside and goes on with
        // a fresh client. Offline it times out or fails to connect; it is
        // never stopped by its own setup. Arti uses bridges only in a client
        // that holds the state lock ("another instance of Arti has the lock:
        // bridges configured"), and rc.8's fresh client was made while the
        // client set aside still held it: a holder with bridges and a
        // damaged guard file stopped once more after it was set aside.
        let r = tokio::time::timeout(Duration::from_secs(3), tor.bootstrap()).await;
        if let Ok(Err(e)) = &r {
            let TorError::Arti(e) = e else { panic!("{e}") };
            assert!(!storage::state_unreadable(e), "the fresh client read a fresh state: {e}");
            assert_ne!(e.kind(), arti_client::ErrorKind::NotImplemented, "the fresh client's own setup: {e}");
        }
        assert_eq!(tor.restarts(), 2, "a fresh client, then one that took the state lock once the first was gone");
        let restarts = tor.restarts();
        let aside = tor.state_set_aside().expect("the page's notice");
        assert_eq!(aside.files, 1);
        assert_eq!(unreadable_folders(&tor_dir), std::slice::from_ref(&aside.folder));
        assert_eq!(std::fs::read(aside.folder.join("guards.json")).unwrap(), [0u8; 512], "kept as it was");
        let key = tor_dir.join("state/keystore/hss/validator/ks_hs_id.ed25519_expanded_private");
        assert_eq!(std::fs::read_to_string(key).unwrap(), "the onion key", "the onion address stays");
        // Never a loop: a second unreadable state in the same run is
        // returned as it is, and nothing more is moved.
        assert!(tor.recover_state(0, &e), "a caller that saw the old client tries the fresh one");
        assert!(!tor.recover_state(restarts, &e), "once a run");
        assert_eq!(tor.restarts(), restarts);
        assert_eq!(unreadable_folders(&tor_dir).len(), 1);
    });
    drop(rt);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A restart's new client gets a directory cache of its own, never the one
/// the running client holds: on that one it could only read what the
/// running client fetched, and waited for it past the 180 s a restart is
/// given (57 to 354 s, live, on 8 November). Offline the restart doesn't
/// connect, but its client has opened its cache by then.
#[test]
fn a_restarted_client_gets_a_directory_cache_of_its_own() {
    let dir = fresh_dir("restart-cache");
    let tor_dir = dir.join("tor");
    let mut s = offline(&tor_dir);
    s.trust_all_file_permissions = true;
    let rt = runtime();
    rt.block_on(async {
        let tor = Tor::new(&s).unwrap();
        let base = tor.settings().cache_dir;
        assert!(base.join("dir.lock").exists(), "the running client holds its cache from the start");
        tor.restart(Duration::from_millis(500)).await.expect_err("offline: no connection");
        let own = base.with_file_name("cache-1");
        assert!(own.join("dir.lock").exists(), "the new client opened a cache of its own");
        assert_eq!(tor.settings().cache_dir, base, "a restart that didn't connect changes nothing");
        assert_eq!(tor.restarts(), 0);
        // A second one doesn't take the running client's either, and makes
        // no more than one more.
        tor.restart(Duration::from_millis(500)).await.expect_err("offline: no connection");
        assert_eq!(tor.settings().cache_dir, base);
        let spares = std::fs::read_dir(&tor_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("cache-"))
            .count();
        assert!(spares <= 2, "{spares} spare caches after two restarts");
    });
    drop(rt);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_state_arti_reads_is_left_alone() {
    let dir = fresh_dir("readable");
    let tor_dir = dir.join("tor");
    let mut s = offline(&tor_dir);
    s.trust_all_file_permissions = true;
    let rt = runtime();
    rt.block_on(async {
        let tor = Tor::new(&s).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), tor.bootstrap()).await;
        assert_eq!(tor.restarts(), 0);
        assert!(tor.state_set_aside().is_none());
    });
    drop(rt);
    assert!(unreadable_folders(&tor_dir).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The Mac tester's folders: `~` 0755, `~/Library` world-writable (0777),
/// `Application Support` 0700, the data folder 0700.
#[cfg(unix)]
fn macos_like(name: &str) -> (PathBuf, PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let dir = fresh_dir(name);
    let home = dir.join("home");
    let library = home.join("Library");
    let data = library.join("Application Support").join("6529-validator");
    std::fs::create_dir_all(&data).unwrap();
    let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    mode(&dir, 0o755);
    mode(&home, 0o755);
    mode(&library, 0o777);
    mode(&library.join("Application Support"), 0o700);
    mode(&data, 0o700);
    (dir, library, data)
}

#[cfg(unix)]
fn mode_of(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

#[cfg(unix)]
#[test]
fn a_world_writable_grandparent_of_the_data_folder_no_longer_stops_tor() {
    let (dir, library, data) = macos_like("grandparent");
    let rt = runtime();
    let _enter = rt.enter();
    // rc.8: every folder up to the root is checked, and ~/Library stops it.
    let e = Tor::new(&offline(&data.join("tor"))).expect_err("rc.8's check refuses ~/Library");
    let TorError::Folder(r) = &e else { panic!("not a folder refusal: {e}") };
    // fs-mistrust names a folder above as it resolves (a Mac's temporary
    // folder is under /var, which is /private/var).
    assert_eq!(r.refusals[0].path.canonicalize().unwrap(), library.canonicalize().unwrap());
    assert_eq!(r.refusals[0].problem, storage::Problem::WorldWritable);
    let home = library.parent().unwrap();
    let words = r.refusals[0].words(Some(home), None);
    assert!(words.starts_with("Tor can't use ~/Library: other users can change it."), "{words}");
    assert!(words.ends_with("chmod go-w ~/Library"), "{words}");
    assert!(e.to_string().contains(&library.display().to_string()) || e.to_string().contains("~/Library"), "{e}");
    // rc.9: the check starts at the data folder.
    let tor = Tor::new(&offline(&data.join("tor")).checked_from(&data)).expect("the data folder is private");
    drop(tor);
    assert_eq!(mode_of(&library), 0o777, "a folder above the data folder is never changed");
    drop(_enter);
    drop(rt);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn a_group_writable_parent_of_the_data_folder_no_longer_stops_tor() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, _library, data) = macos_like("parent");
    let support = data.parent().unwrap();
    std::fs::set_permissions(support, std::fs::Permissions::from_mode(0o775)).unwrap();
    let rt = runtime();
    let _enter = rt.enter();
    Tor::new(&offline(&data.join("tor")).checked_from(&data)).expect("only the data folder and below are checked");
    assert_eq!(mode_of(support), 0o775, "left as it was");
    drop(_enter);
    drop(rt);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn others_write_comes_off_the_validators_own_folders_at_start() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, library, real) = macos_like("tighten");
    // The data folder reached through a symbolic link, as a Mac's
    // temporary folder is (/var is /private/var): fs-mistrust names some
    // paths as given and some resolved.
    std::os::unix::fs::symlink(dir.join("home"), dir.join("link")).unwrap();
    let data = dir.join("link").join(real.strip_prefix(dir.join("home")).unwrap());
    let tor_dir = data.join("tor");
    let records = tor_dir.join("state").join("state");
    std::fs::create_dir_all(&records).unwrap();
    std::fs::write(records.join("guards.json"), "{}").unwrap();
    let keystore = tor_dir.join("state").join("keystore");
    std::fs::create_dir_all(&keystore).unwrap();
    let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    mode(&keystore, 0o775);
    mode(&data, 0o777);
    mode(&tor_dir, 0o777);
    mode(&tor_dir.join("state"), 0o755);
    mode(&records, 0o777);
    mode(&records.join("guards.json"), 0o666);
    let s = offline(&tor_dir).checked_from(&data);
    let rt = runtime();
    let _enter = rt.enter();
    Tor::new(&s).expect("tightened, then started");
    for p in [&data, &tor_dir, &tor_dir.join("state"), &records, &records.join("guards.json")] {
        assert_eq!(mode_of(p) & 0o002, 0, "no world write on {}", p.display());
    }
    // Arti keeps its own folders private (their group may keep access
    // when it is the user's own group, which fs-mistrust trusts).
    for p in [&tor_dir.join("state"), &records, &keystore] {
        assert_eq!(mode_of(p) & 0o007, 0, "private: {}", p.display());
    }
    assert_eq!(mode_of(&records.join("guards.json")) & 0o600, 0o600, "the owner keeps reading and writing");
    assert_eq!(mode_of(&library), 0o777, "never above the data folder");
    drop(_enter);
    drop(rt);
    let _ = std::fs::remove_dir_all(&dir);
}
