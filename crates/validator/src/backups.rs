//! The data folder kept out of backups (0.28.1). A backup brought back
//! later restores an old `signer/` beside the keys, and a key with an older
//! record can sign again what it signed after the copy. So at every start
//! (`run`) and in `validator init`, whatever made the folder (the app, the
//! Terminal, a package, the Mac service's `/Library` folder):
//!
//! - on Linux and macOS the folder gets a `CACHEDIR.TAG`, which backup
//!   tools that keep the Cache Directory Tagging rules skip (borg, restic,
//!   `tar --exclude-caches`). It is written only when missing, so one a
//!   package or the holder wrote stays as it is. Its text is the `.deb`'s
//!   and the AppImage's;
//! - on macOS Time Machine is told to skip the folder (`tmutil
//!   addexclusion`, the exclusion that stays with the folder, which needs
//!   no administrator for a folder the account owns).
//!
//! Windows has no such mark, and nothing changes there. A failure is a
//! warning in the log, never a failed start: the validator runs as before.
//! A data folder that is the account's home folder or a file system's root
//! is left alone, with a warning: tagging it would take everything under it
//! out of the backups. On Linux the service's own folder is kept out even
//! when it is the home folder (0.31.1): the .deb and `validator service
//! install` make the service's account with that folder as its home, and
//! `validator init` and every start there warned, falsely, that a .deb's
//! data folder wasn't kept out of backups.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The tag's file name, at the data folder's root.
pub const TAG_NAME: &str = "CACHEDIR.TAG";

/// The tag's text: the signature the rules name, and what the folder is.
pub const TAG: &str = "Signature: 8a477f597d28d172789f06886806bc55\n\
                       # 6529 validator: keys and signer state; never restore a copy on a second machine.\n";

/// macOS's Time Machine tool.
pub const TMUTIL: &str = "/usr/bin/tmutil";

/// How long `tmutil addexclusion` may take before it is given up on.
pub const TMUTIL_TIMEOUT: Duration = Duration::from_secs(10);

/// Writes `dir`'s `CACHEDIR.TAG` when it has none: `Ok(true)` when written,
/// `Ok(false)` when something of that name is there already, left as it
/// is. The error in words.
pub fn tag(dir: &Path) -> Result<bool, String> {
    let path = dir.join(TAG_NAME);
    if path.symlink_metadata().is_ok() {
        return Ok(false);
    }
    std::fs::write(&path, TAG).map(|()| true).map_err(|e| format!("{}: {e}", path.display()))
}

/// `tmutil addexclusion dir`, run as `tmutil` for `timeout` at most: the
/// error with its exit code and what it said when it fails, or that it
/// didn't run or didn't finish (it is stopped then).
pub fn exclude_from_time_machine(tmutil: &Path, dir: &Path, timeout: Duration) -> Result<(), String> {
    let mut child = Command::new(tmutil)
        .arg("addexclusion")
        .arg(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{} didn't run: {e}", tmutil.display()))?;
    let until = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                let within = match timeout.as_secs() {
                    0 => format!("{} ms", timeout.as_millis()),
                    s => format!("{s} s"),
                };
                return Err(format!("{} addexclusion didn't finish within {within}", tmutil.display()));
            }
            Err(e) => return Err(format!("{} addexclusion: {e}", tmutil.display())),
        }
    }
    let out = child.wait_with_output().map_err(|e| format!("{} addexclusion: {e}", tmutil.display()))?;
    if out.status.success() {
        return Ok(());
    }
    let code = out.status.code().map_or_else(|| "a signal".to_string(), |c| c.to_string());
    let said =
        String::from_utf8_lossy(if out.stderr.is_empty() { &out.stdout } else { &out.stderr }).trim().to_string();
    Err(format!("{} addexclusion exited with {code}: {said}", tmutil.display()))
}

/// Both, as this computer has them, for the folder at `dir`: each failure
/// in words, for a warning.
pub fn keep_out(dir: &Path) -> Vec<String> {
    use crate::service::{service_folders, Platform};
    let home = std::env::var_os("HOME").map(PathBuf::from);
    // Only on Linux is the service's folder its account's home; elsewhere
    // the exemption isn't needed, so it isn't made.
    let linux = Platform::current().filter(|pl| *pl == Platform::Linux);
    let service = linux.map(service_folders).unwrap_or_default();
    keep_out_with(dir, cfg!(unix), cfg!(target_os = "macos").then_some(Path::new(TMUTIL)), home.as_deref(), &service)
}

/// Whether `dir` is a file system's root, or `home` and none of the
/// service's own folders (`service`), compared as they resolve.
fn too_wide(dir: &Path, home: Option<&Path>, service: &[PathBuf]) -> bool {
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let d = real(dir);
    d.parent().is_none() || (home.is_some_and(|h| real(h) == d) && !service.iter().any(|s| real(s) == d))
}

/// [`keep_out`] with the tag when `tags`, and Time Machine's exclusion
/// through `tmutil` when given; neither on a folder that is a root, or
/// `home` and not one of the service's own folders ([`too_wide`]).
fn keep_out_with(
    dir: &Path,
    tags: bool,
    tmutil: Option<&Path>,
    home: Option<&Path>,
    service: &[PathBuf],
) -> Vec<String> {
    if (tags || tmutil.is_some()) && too_wide(dir, home, service) {
        return vec![format!(
            "the data folder {} is the home folder or a disk's root, so it isn't kept out of backups: that would \
             take everything under it out too. Give the validator a folder of its own (--data-dir)",
            dir.display()
        )];
    }
    let mut failed = Vec::new();
    if tags {
        if let Err(e) = tag(dir) {
            failed.push(format!(
                "the data folder's {TAG_NAME} couldn't be written ({e}), so backup tools may copy the keys and their \
                 signer state"
            ));
        }
    }
    if let Some(t) = tmutil {
        if let Err(e) = exclude_from_time_machine(t, dir, TMUTIL_TIMEOUT) {
            failed.push(format!(
                "Time Machine couldn't be told to skip the data folder ({e}), so a backup may copy the keys and \
                 their signer state"
            ));
        }
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn folder(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("validator-backups-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The tag is written on a folder without one, in the packages' text,
    /// and a tag already there is left as it is; a folder it can't write in
    /// is a warning's words, never an error that stops the start.
    #[test]
    fn the_tag_is_written_once_and_a_failure_is_a_warning() {
        let d = folder("tag");
        assert_eq!(tag(&d), Ok(true));
        let text = std::fs::read_to_string(d.join(TAG_NAME)).unwrap();
        assert!(text.starts_with("Signature: 8a477f597d28d172789f06886806bc55\n"), "{text}");
        assert_eq!(text, TAG);
        assert_eq!(tag(&d), Ok(false));
        std::fs::write(d.join(TAG_NAME), "Signature: 8a477f597d28d172789f06886806bc55\n# the holder's\n").unwrap();
        assert_eq!(tag(&d), Ok(false));
        assert!(std::fs::read_to_string(d.join(TAG_NAME)).unwrap().ends_with("# the holder's\n"), "left as it was");
        let gone = d.join("no such folder");
        assert!(tag(&gone).is_err());
        let warned = keep_out_with(&gone, true, None, None, &[]);
        assert_eq!(warned.len(), 1);
        assert!(warned[0].starts_with("the data folder's CACHEDIR.TAG couldn't be written ("), "{}", warned[0]);
        assert!(keep_out_with(&d, true, None, None, &[]).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The packages write the same tag (postinst, AppRun), and the .deb's
    /// smoke test checks init's against it: one text.
    #[test]
    fn the_tag_is_the_packages() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging");
        let line = "# 6529 validator: keys and signer state; never restore a copy on a second machine.";
        for f in ["deb/postinst", "appimage/AppRun", "scripts/deb_stop_smoke.py"] {
            let text = std::fs::read_to_string(root.join(f)).unwrap();
            assert!(text.contains("Signature: 8a477f597d28d172789f06886806bc55"), "{f}");
            assert!(text.contains(line), "{f}");
        }
        assert!(TAG.ends_with(&format!("{line}\n")));
    }

    /// Time Machine's exclusion through a stand-in tmutil: the folder
    /// named after `addexclusion`; a tmutil that fails is a warning with
    /// its exit code and what it said, and one that isn't there too.
    #[cfg(unix)]
    #[test]
    fn a_failing_tmutil_is_a_warning_with_its_code_and_words() {
        use std::os::unix::fs::PermissionsExt;
        let d = folder("tmutil");
        let stub = |name: &str, body: &str| {
            let p = d.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let args = d.join("args");
        let ok = stub("ok", &format!("echo \"$@\" > '{}'", args.display()));
        let t = Duration::from_secs(10);
        assert_eq!(exclude_from_time_machine(&ok, &d, t), Ok(()));
        assert_eq!(std::fs::read_to_string(&args).unwrap().trim(), format!("addexclusion {}", d.display()));
        let bad = stub("bad", "echo 'Error (100002): the operation could not be completed' >&2; exit 3");
        let e = exclude_from_time_machine(&bad, &d, t).unwrap_err();
        assert!(e.contains("addexclusion exited with 3: Error (100002)"), "{e}");
        let warned = keep_out_with(&d, true, Some(&bad), None, &[]);
        assert_eq!(warned.len(), 1, "the tag written, Time Machine's failure said: {warned:?}");
        assert!(warned[0].starts_with("Time Machine couldn't be told to skip the data folder ("), "{}", warned[0]);
        assert!(exclude_from_time_machine(&d.join("missing"), &d, t).unwrap_err().contains("didn't run"));
        // A tmutil that hangs is stopped, and said.
        let slow = stub("slow", "sleep 30");
        let started = Instant::now();
        let e = exclude_from_time_machine(&slow, &d, Duration::from_millis(300)).unwrap_err();
        assert!(e.contains("didn't finish within 300 ms"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(10), "it was stopped at its timeout");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A data folder that is the home folder, or a file system's root, is
    /// neither tagged nor excluded: that would take everything under it out
    /// of the backups. One warning says so and how to fix it. Must fail: a
    /// validator given --data-dir ~ tagging the whole home folder.
    #[test]
    fn a_home_folder_or_a_root_is_never_kept_out_of_backups() {
        let home = folder("home");
        let warned = keep_out_with(&home, true, None, Some(&home), &[]);
        assert_eq!(warned.len(), 1);
        assert!(warned[0].contains("is the home folder or a disk's root"), "{}", warned[0]);
        assert!(warned[0].ends_with("Give the validator a folder of its own (--data-dir)"), "{}", warned[0]);
        assert!(!home.join(TAG_NAME).exists(), "the home folder was tagged");
        let root = Path::new(if cfg!(windows) { "C:\\" } else { "/" });
        assert!(too_wide(root, None, &[]), "a root");
        assert_eq!(keep_out_with(root, true, None, None, &[]).len(), 1);
        // A folder of its own inside the home folder is kept out.
        let own = home.join("6529-validator");
        std::fs::create_dir_all(&own).unwrap();
        assert!(keep_out_with(&own, true, None, Some(&home), &[]).is_empty());
        assert!(own.join(TAG_NAME).exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    /// 0.31.1: a .deb's data folder, /var/lib/6529-validator, is its
    /// service account's home (adduser --home), and `validator init` and
    /// every start there run with HOME set to it. It is the service's own
    /// folder, so it is tagged, with no warning; a home folder that isn't
    /// the service's still isn't, and a root never is. Must fail: init on a
    /// .deb said the data folder "isn't kept out of backups", and the
    /// service never tagged it.
    #[test]
    fn the_services_folder_is_kept_out_when_it_is_its_accounts_home() {
        let service = folder("service-home");
        // As the unit names it, here with a trailing separator: the same folder.
        let warned = keep_out_with(&service, true, None, Some(&service), &[service.join("")]);
        assert!(warned.is_empty(), "a .deb's data folder warned: {warned:?}");
        assert_eq!(std::fs::read_to_string(service.join(TAG_NAME)).unwrap(), TAG, "the service's folder is tagged");
        let other = folder("person-home");
        let again = keep_out_with(&other, true, None, Some(&other), std::slice::from_ref(&service));
        assert_eq!(again.len(), 1, "a home folder that isn't the service's: {again:?}");
        assert!(!other.join(TAG_NAME).exists(), "a person's home folder was tagged");
        let root = Path::new(if cfg!(windows) { "C:\\" } else { "/" });
        assert!(too_wide(root, Some(root), &[root.to_path_buf()]), "a root stays a root");
        let linux = crate::service::service_folders(crate::service::Platform::Linux);
        assert_eq!(linux[0], Path::new("/var/lib/6529-validator"), "the .deb's folder is the service's");
        let _ = std::fs::remove_dir_all(&service);
        let _ = std::fs::remove_dir_all(&other);
    }
}
