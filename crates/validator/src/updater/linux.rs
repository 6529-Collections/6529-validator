//! The updater on Linux (.deb): root, from `6529-validator-update.timer`.
//!
//! It installs the checked .deb with `dpkg -i`, whose scripts restart the
//! service (and leave it stopped while the holder's Stop is on file). Just
//! before, it keeps the way back: a copy of `/usr/lib/6529-validator` and of
//! the .deb's systemd units, and a .deb of the release installed, made from
//! dpkg's own record of it and checked against the MD5 sums dpkg keeps
//! ([`repack`]). Going back installs that .deb with dpkg, so the files, the
//! scripts and dpkg's record agree ([`go_back`]). Where there is none, or
//! dpkg doesn't finish, it puts the copy in place, has systemd read the
//! units again, and restarts the service; dpkg then still names the newer
//! release until the next install, and when its record of the package is
//! left unfinished, the holder's line says the command that finishes it
//! ([`back_unfinished_line`]). The updater tells the releases apart by the
//! program's file ([`program_file`]).
//!
//! When `dpkg -i` fails because this package waits only for packages it
//! depends on that an earlier install left unconfigured (what `dpkg
//! --configure -a` finishes), the failure is the computer's, not the
//! release's: the way back goes in place, nothing counts against the
//! release, and the holder's line says what to run ([`UNFINISHED`]) until
//! they are finished. A full disk is tried again at the next runs. Errors
//! of other packages after this one installed don't count either.

use super::unixfs::write_in;
use super::{Ctx, System};
use node_api::install::Install;
use node_api::sm::auto::Installed;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Where the .deb installs the validator.
pub const LIB: &str = "/usr/lib/6529-validator";

/// Where the .deb installs its systemd units (`6529-validator*.service`
/// and `.timer`).
pub const UNITS: &str = "/lib/systemd/system";

/// The validator's service.
pub const SERVICE: &str = "6529-validator.service";

/// The .deb's package.
pub const PACKAGE: &str = "6529-validator";

/// dpkg's locks: the front end's, held by apt across its dpkg runs, and
/// dpkg's own.
const DPKG_LOCKS: [&str; 2] = ["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"];

/// The updater's record, in its folder, that `dpkg -i` failed waiting for
/// packages an earlier install left unconfigured: dpkg's words. While
/// dpkg-query still shows such packages, for at most [`UNFINISHED_FOR`],
/// the updater is blocked with [`UNFINISHED`]; then the install is tried
/// again.
const UNFINISHED_FILE: &str = "dpkg-unfinished";

/// How long [`UNFINISHED_FILE`] blocks at most.
const UNFINISHED_FOR: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// The holder's line while an earlier package install hasn't finished.
pub const UNFINISHED: &str = "An earlier package install on this computer didn't finish, so updates can't install by \
                              themselves. Run sudo dpkg --configure -a in a terminal, and the update then installs \
                              by itself.";

/// The updater on this computer: the .deb's validator, run as root.
pub struct Linux {
    install: Install,
    /// dpkg's front end lock, while held ([`System::lock_installs`]).
    held: std::sync::Mutex<Option<std::fs::File>>,
}

impl Linux {
    /// Whether this run holds dpkg's front end lock ([`System::lock_installs`]).
    fn holds_lock(&self) -> bool {
        self.held.lock().unwrap_or_else(|p| p.into_inner()).is_some()
    }
}

/// This computer's updater, when this program is the .deb's.
pub fn here() -> Option<Linux> {
    let exe = std::env::current_exe().ok()?;
    match Install::of("linux", std::env::consts::ARCH, &exe)? {
        i @ Install::Deb(_) => Some(Linux { install: i, held: std::sync::Mutex::new(None) }),
        _ => None,
    }
}

#[allow(unsafe_code)]
fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and can't fail.
    unsafe { libc::geteuid() == 0 }
}

/// Runs a command, its words in the log; `Err` with its exit and the
/// words it wrote (in English: `LC_ALL=C`), when it fails.
fn run(log: &super::Log, program: &str, args: &[&str]) -> Result<(), (String, String)> {
    run_with(log, program, args, &[])
}

/// [`run`], with `envs` set too.
fn run_with(log: &super::Log, program: &str, args: &[&str], envs: &[(&str, &str)]) -> Result<(), (String, String)> {
    run_at(log, None, program, args, envs)
}

/// [`run_with`], in the folder `dir` when given.
fn run_at(
    log: &super::Log,
    dir: Option<&Path>,
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
) -> Result<(), (String, String)> {
    // The children make system files (dpkg, its triggers' caches, cp -a):
    // the usual umask for them, not the updater's own 077.
    let mut cmd = Command::new("/bin/sh");
    if let Some(dir) = dir {
        cmd.current_dir(dir);
    }
    let out = cmd
        .arg("-c")
        .arg("umask 022; exec \"$0\" \"$@\"")
        .arg(program)
        .args(args)
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("LC_ALL", "C")
        .envs(envs.iter().copied())
        .output()
        .map_err(|e| (format!("{program} couldn't run ({e})"), String::new()))?;
    let words = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    for l in words.lines() {
        log.line(&format!("  {program}: {l}"));
    }
    if out.status.success() {
        Ok(())
    } else {
        let name = Path::new(program).file_name().map_or(program.into(), |n| n.to_string_lossy());
        let code = out.status.code().map_or("a signal".to_string(), |c| format!("code {c}"));
        Err((format!("{name} stopped with {code}"), words))
    }
}

/// Flush regular files before the folders naming them. Links copied by
/// `cp -a` are directory entries. Never open their targets.
fn sync_staged(dir: &Path, sync: &mut impl FnMut(&Path) -> std::io::Result<()>) -> std::io::Result<()> {
    if !dir.symlink_metadata()?.is_dir() {
        return Err(std::io::Error::other("expected a staged folder"));
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_dir() {
            sync_staged(&entry.path(), sync)?;
        } else if ty.is_file() {
            sync(&entry.path())?;
        }
    }
    sync(dir)
}

/// `cp -a` of a folder, made beside `to` and put in its place whole: the
/// two folders swap in one step (`renameat2`, `RENAME_EXCHANGE`), so a
/// power cut never leaves `to` missing. The old one is removed after.
fn copy_tree(log: &super::Log, from: &Path, to: &Path) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    copy_tree_with_sync(log, from, to, |path| {
        let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
        std::fs::OpenOptions::new().read(true).custom_flags(flags).open(path)?.sync_all()
    })
}

fn copy_tree_with_sync(
    log: &super::Log,
    from: &Path,
    to: &Path,
    mut sync: impl FnMut(&Path) -> std::io::Result<()>,
) -> Result<(), String> {
    let staged = to.with_extension("new");
    let _ = std::fs::remove_dir_all(&staged);
    run(log, "/bin/cp", &["-a", &from.display().to_string(), &staged.display().to_string()]).map_err(|(why, _)| {
        // Not left behind on a disk that may be full.
        let _ = std::fs::remove_dir_all(&staged);
        format!("the copy of {} didn't finish ({why})", from.display())
    })?;
    sync_staged(&staged, &mut sync).map_err(|e| {
        let _ = std::fs::remove_dir_all(&staged);
        format!("the copy of {} couldn't be synced ({e})", from.display())
    })?;
    // Keep the previous folder until the new name is durable.
    let parent = to.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let mut sync_parent = || sync(parent).map_err(|e| format!("{} couldn't be synced ({e})", parent.display()));
    if to.exists() {
        match exchange(&staged, to) {
            // `staged` now holds the old folder.
            Ok(()) => sync_parent()?,
            // A file system that can't swap in one step (some ZFS and
            // overlay mounts): two renames, the old folder aside first.
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOTSUP | libc::ENOSYS)) => {
                log.line(&format!("{} can't be swapped in one step here ({e}); two renames", to.display()));
                let old = to.with_extension("old");
                let _ = std::fs::remove_dir_all(&old);
                std::fs::rename(to, &old).map_err(|e| format!("{} couldn't be moved aside ({e})", to.display()))?;
                if let Err(e) = std::fs::rename(&staged, to) {
                    let _ = std::fs::rename(&old, to);
                    return Err(format!("{} couldn't be put in place ({e})", to.display()));
                }
                // `to` is in place: the old folder only goes.
                sync_parent()?;
                let _ = std::fs::remove_dir_all(&old);
            }
            Err(e) => return Err(format!("{} couldn't be put in place ({e})", to.display())),
        }
        let _ = std::fs::remove_dir_all(&staged);
    } else {
        std::fs::rename(&staged, to).map_err(|e| format!("{} couldn't be put in place ({e})", to.display()))?;
        sync_parent()?;
    }
    Ok(())
}

/// Swaps two paths in one step.
fn exchange(a: &Path, b: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let ca = std::ffi::CString::new(a.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
    let cb = std::ffi::CString::new(b.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
    // SAFETY: two NUL-terminated paths that live across the call;
    // renameat2 reads them and nothing else.
    #[allow(unsafe_code)]
    let r = unsafe { libc::renameat2(libc::AT_FDCWD, ca.as_ptr(), libc::AT_FDCWD, cb.as_ptr(), libc::RENAME_EXCHANGE) };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The kept copy's record, `kept/kept.json`: written last, once the copy is
/// whole, so a record names only a complete copy.
const KEPT_RECORD: &str = "kept.json";

/// The release the kept copy in `kept` is of, from its record.
fn kept_version(kept: &Path) -> Option<String> {
    let b = std::fs::read(kept.join(KEPT_RECORD)).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&b).ok()?;
    v["version"].as_str().map(str::to_string)
}

/// Whether `name` is one of the .deb's units: `6529-validator*.service` or
/// `.timer`.
fn is_unit(name: &str) -> bool {
    name.starts_with(PACKAGE)
        && (name.ends_with(".service") || name.ends_with(".timer"))
        && node_api::install::safe_name(name)
}

/// Copies the .deb's units in `from` into the new folder `to`; their names.
fn keep_units(from: &Path, to: &Path) -> Result<Vec<String>, String> {
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir_all(to).map_err(|e| format!("{} couldn't be made ({e})", to.display()))?;
    let mut names = Vec::new();
    let list = std::fs::read_dir(from).map_err(|e| format!("{} can't be read ({e})", from.display()))?;
    for entry in list {
        let entry = entry.map_err(|e| format!("{} can't be read ({e})", from.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // A unit the holder links elsewhere isn't the package's file.
        if !is_unit(&name) || !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        std::fs::copy(entry.path(), to.join(&name)).map_err(|e| format!("{name} couldn't be kept ({e})"))?;
        names.push(name);
    }
    names.sort();
    Ok(names)
}

/// Puts the units `names` kept in `from` back into `to`, each written whole
/// (a file beside it, then a rename), readable to all as the .deb installs
/// them. A unit the newer release added stays, and is named.
fn put_units_back(log: &super::Log, from: &Path, names: &[String], to: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    for name in names.iter().filter(|n| is_unit(n)) {
        let bytes = std::fs::read(from.join(name)).map_err(|e| format!("the kept {name} can't be read ({e})"))?;
        let tmp = to.join(format!(".{name}.6529-back"));
        let _ = std::fs::remove_file(&tmp);
        std::fs::write(&tmp, &bytes)
            .and_then(|()| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)))
            .and_then(|()| std::fs::rename(&tmp, to.join(name)))
            .map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                format!("{name} couldn't be put back ({e})")
            })?;
    }
    if let Ok(list) = std::fs::read_dir(to) {
        for entry in list.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_unit(&name) && !names.contains(&name) {
                log.line(&format!("{name} came with the newer release and stays"));
            }
        }
    }
    Ok(())
}

/// Recheck after a stop, unpack or file copy. Each can cross a release cutoff.
fn check_back(ctx: &Ctx<'_>, version: &str) -> Result<(), String> {
    (ctx.check_launch)(version).map_err(|why| {
        let message = format!(
            "{why} Keep your data folder and install the current verified Debian package from 6529.io/validator."
        );
        ctx.log.line(&message);
        message
    })
}

/// If the destination becomes ineligible while systemd stops a healthy
/// service, we can still resume the unchanged, allowed installation. The
/// service itself honors the holder's Stop. Never start a partial package.
fn stop_for_back(ctx: &Ctx<'_>, host: &Host, version: &str) -> Result<(), String> {
    check_back(ctx, version)?;
    let program = host.lib.join("validator");
    let before = super::program_file_of(&program);
    let running = host.systemctl_says(&["is-active", SERVICE]) == "active";
    let _ = host.systemctl(ctx.log, &["stop", SERVICE]);
    check_back(ctx, version).inspect_err(|_| {
        if !running
            || before.is_none()
            || before != super::program_file_of(&program)
            || !package_installed(&host.status())
            || !ctx.still_installed("restarting the unchanged service")
        {
            return;
        }
        let (id, kind) = crate::software::software_id_of(&program, crate::software::target(), "");
        let Some(current) = ctx.feed.releases.iter().find(|r| r.software_id() == Some(id)) else { return };
        if kind == crate::software::Kind::Release
            && current.version != version
            && (ctx.check_launch)(&current.version).is_ok()
        {
            if let Err((why, _)) = host.systemctl(ctx.log, &["start", SERVICE]) {
                ctx.log.line(&format!("{SERVICE} didn't start: {why}"));
            }
        }
    })
}

/// Puts the kept copy of `version` back (the folder, then the units, then
/// systemd reads them again), then `config` (config.toml's kept bytes and
/// owner) while nothing runs. Start the service only after a successful
/// copy (the holder's Stop on file keeps it waiting). `Ok` once the folder
/// is back: what fails after it (the units, the start) is logged, and the
/// check after going back says whether the release before runs. dpkg's
/// record isn't changed ([`go_back`]).
fn restore(ctx: &Ctx<'_>, host: &Host, version: &str, config: super::ConfigWrite<'_>) -> Result<(), String> {
    let kept = ctx.own.join("kept");
    check_back(ctx, version)?;
    match kept_version(&kept) {
        Some(v) if v == version => {
            stop_for_back(ctx, host, version)?;
            let units = kept_units(&kept);
            check_back(ctx, version)?;
            copy_tree(ctx.log, &kept.join("lib"), &host.lib).map(|()| {
                match units {
                    Some(names) => {
                        if let Err(e) = put_units_back(ctx.log, &kept.join("units"), &names, &host.units) {
                            ctx.log.line(&format!("the units of {version} weren't all put back: {e}"));
                        }
                        let _ = host.systemctl(ctx.log, &["daemon-reload"]);
                    }
                    None => ctx.log.line("no systemd units were kept: the newer release's stay"),
                }
                put_config(ctx, version, config);
            })
        }
        Some(v) => Err(format!("the copy kept is of another release ({v})")),
        None => Err("no copy of the release before was kept".to_string()),
    }?;
    check_back(ctx, version)?;
    if let Err((why, _)) = host.systemctl(ctx.log, &["start", SERVICE]) {
        ctx.log.line(&format!("{SERVICE} didn't start: {why}"));
    }
    Ok(())
}

/// Whether the validator's service ran before the install, as the kept
/// record says: `active` or `inactive`.
fn kept_service(kept: &Path) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(kept.join(KEPT_RECORD)).ok()?).ok()?;
    v["service"].as_str().filter(|s| matches!(*s, "active" | "inactive")).map(str::to_string)
}

/// Whether the validator was left stopped as it was ([`System::left_stopped`]):
/// `kept`, the service's state and the mark ([`Host::mark`]) when the way
/// back was kept, `kept_age` ago, says it didn't run; it hasn't started
/// since (the same run as `mark`, [`same_run`]); and systemd's own words
/// say it is stopped (`active`, `systemctl is-active`'s: inactive, not
/// failed) and its unit disabled (`enabled`, `systemctl is-enabled`'s).
fn left_as_it_was(
    kept: Option<(&str, &str)>,
    kept_age: Option<std::time::Duration>,
    mark: Option<&str>,
    active: &str,
    enabled: &str,
) -> bool {
    let Some((service, stored)) = kept else { return false };
    service == "inactive"
        && !stored.is_empty()
        && mark.is_some_and(|m| same_run(stored, m, kept_age))
        && active.trim() == "inactive"
        && enabled.trim() == "disabled"
}

/// The mark ([`Host::mark`]) the kept record holds, when it holds one.
fn kept_mark(kept: &Path) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(kept.join(KEPT_RECORD)).ok()?).ok()?;
    v["mark"].as_str().filter(|m| !m.is_empty()).map(str::to_string)
}

/// The units the kept record names.
fn kept_units(kept: &Path) -> Option<Vec<String>> {
    let b = std::fs::read(kept.join(KEPT_RECORD)).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&b).ok()?;
    v["units"].as_array().map(|a| a.iter().filter_map(|n| n.as_str().map(str::to_string)).collect())
}

/// Keeps the way back to `from` in `kept`: `lib` from `lib_dir` and the
/// units from `units_dir`, then the record, last, with `service`, whether
/// the validator's service ran before the install (`active` or
/// `inactive`), so going back leaves it as it was, and `mark`
/// ([`Host::mark`]). A record that already names `from` is a whole copy
/// of it: kept as it is, so a run cut short while dpkg unpacked, and tried
/// again, never keeps the half-unpacked folder under the old release's
/// name. Its `service` stays too when its mark is of this run of the
/// validator ([`same_run`]: the attempt cut short, whose dpkg stopped the
/// service), and is this attempt's otherwise.
fn keep(
    log: &super::Log,
    kept: &Path,
    (lib_dir, units_dir): (&Path, &Path),
    from: &str,
    service: &str,
    mark: Option<&str>,
) -> Result<(), String> {
    if kept_version(kept).as_deref() == Some(from) && kept.join("lib").is_dir() {
        log.line(&format!("{} of {from} is kept already", lib_dir.display()));
        let v: serde_json::Value = std::fs::read(kept.join(KEPT_RECORD))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let age = age_of(&kept.join(KEPT_RECORD));
        let same = v["mark"].as_str().zip(mark).is_some_and(|(stored, now)| same_run(stored, now, age));
        if !same {
            let record = serde_json::json!({
                "version": from, "units": v["units"], "service": service, "mark": mark.unwrap_or_default()
            });
            super::write_whole(kept, KEPT_RECORD, record.to_string().as_bytes())
                .map_err(|e| format!("its record: {e}"))?;
            log.line(&format!("whether the service ran before this attempt: {service}"));
        }
        return Ok(());
    }
    std::fs::create_dir_all(kept).map_err(|e| format!("{} couldn't be made ({e})", kept.display()))?;
    let _ = std::fs::remove_file(kept.join(KEPT_RECORD));
    let copied = copy_tree(log, lib_dir, &kept.join("lib")).and_then(|()| keep_units(units_dir, &kept.join("units")));
    let units = match copied {
        Ok(u) => u,
        Err(e) => {
            // No copy of an older release may stand in for this one.
            let _ = std::fs::remove_dir_all(kept.join("lib"));
            let _ = std::fs::remove_dir_all(kept.join("lib.new"));
            let _ = std::fs::remove_dir_all(kept.join("units"));
            return Err(e);
        }
    };
    // On disk before the record says it is whole.
    let _ = run(log, "/bin/sync", &[]);
    let record =
        serde_json::json!({ "version": from, "units": units, "service": service, "mark": mark.unwrap_or_default() });
    super::write_whole(kept, KEPT_RECORD, record.to_string().as_bytes()).map_err(|e| format!("its record: {e}"))?;
    log.line(&format!("kept {} and {} units of {from} for the way back", lib_dir.display(), units.len()));
    Ok(())
}

/// prerm's record of whether the service ran before an upgrade (`active`
/// or `inactive`), in the updater's folder. The postinst that ends the
/// upgrade reads it and removes it (packaging/deb/prerm, postinst).
const BEFORE_UPGRADE: &str = "service-before-upgrade";

/// The kept .deb of the release before, in `kept`: a folder with the
/// package ([`DEB_FILE`]) and its record ([`DEB_RECORD`]), written last.
const KEPT_DEB: &str = "deb";

/// The kept .deb's record: the release, the file's size and SHA-256.
const DEB_RECORD: &str = "deb.json";

/// The kept .deb, in [`KEPT_DEB`].
const DEB_FILE: &str = "6529-validator.deb";

/// dpkg's own records of each installed package: its file list, the
/// files' MD5 sums and its scripts.
const DPKG_INFO: &str = "/var/lib/dpkg/info";

/// The updater's record that going back left this package's install
/// unfinished in dpkg: the holder's line ([`back_unfinished_line`]).
const BACK_UNFINISHED_FILE: &str = "dpkg-back-unfinished";

/// The release the last way back went to and the sentence it left for
/// its result line, on two lines ([`System::take_back_note`]), in the
/// updater's folder.
const BACK_NOTE_FILE: &str = "back-note";

/// Why only the files went back: no .deb of the release was kept.
const NO_DEB: &str = "no .deb of it could be kept";

/// Why only the files went back: another install held dpkg's front end
/// lock past the wait, and dpkg refused to run without it.
const NO_LOCK: &str = "another install held the computer's package system";

/// What [`back_with_dpkg`]'s error ends with when dpkg refused it for its
/// lock ([`lock_refused`]).
const LOCK_REFUSED: &str = "another install holds dpkg's lock";

/// Why only the files went back: dpkg didn't install the kept .deb.
const DEB_FAILED: &str = "dpkg didn't install the .deb kept of it";

/// The kernel's ID of this boot, which a record of an upgrade holds.
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// What going back acts on: this computer's dpkg, systemd and folders
/// ([`Host::here`]), or a throwaway dpkg root in a test.
struct Host {
    /// dpkg, with its options.
    dpkg: Vec<String>,
    /// dpkg-query, with its options.
    dpkg_query: Vec<String>,
    /// systemctl; `None` where no service runs (a test).
    systemctl: Option<String>,
    /// The root dpkg installs under.
    root: PathBuf,
    /// [`LIB`] under it.
    lib: PathBuf,
    /// [`UNITS`] under it.
    units: PathBuf,
    /// dpkg's records of each package ([`DPKG_INFO`]).
    info: PathBuf,
    /// dpkg's configuration files ([`dpkg_config_files`]).
    config: Vec<PathBuf>,
    /// [`BOOT_ID`].
    boot_id: PathBuf,
}

impl Host {
    /// This computer.
    fn here() -> Host {
        Host {
            dpkg: vec!["/usr/bin/dpkg".into()],
            dpkg_query: vec!["/usr/bin/dpkg-query".into()],
            systemctl: Some("/usr/bin/systemctl".into()),
            root: PathBuf::from("/"),
            lib: PathBuf::from(LIB),
            units: PathBuf::from(UNITS),
            info: PathBuf::from(DPKG_INFO),
            config: dpkg_config_files(),
            boot_id: PathBuf::from(BOOT_ID),
        }
    }

    /// `systemctl args`, logged; nothing where no service runs.
    fn systemctl(&self, log: &super::Log, args: &[&str]) -> Result<(), (String, String)> {
        match &self.systemctl {
            Some(s) => run(log, s, args),
            None => Ok(()),
        }
    }

    /// systemctl's words for `args`, in English; empty when it can't say.
    fn systemctl_says(&self, args: &[&str]) -> String {
        let Some(s) = &self.systemctl else { return String::new() };
        Command::new(s)
            .args(args)
            .env("LC_ALL", "C")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    }

    /// Whether the validator's service runs: `active` (starting or
    /// reloading too, as service.rs counts it) or `inactive`.
    fn service_state(&self) -> &'static str {
        match self.systemctl_says(&["is-active", SERVICE]).as_str() {
            "active" | "activating" | "reloading" => "active",
            _ => "inactive",
        }
    }

    /// dpkg with `args`, logged.
    fn dpkg(&self, log: &super::Log, args: &[&str], envs: &[(&str, &str)]) -> Result<(), (String, String)> {
        let all: Vec<&str> = self.dpkg[1..].iter().map(String::as_str).chain(args.iter().copied()).collect();
        run_with(log, &self.dpkg[0], &all, envs)
    }

    /// dpkg-query's words for `args`, in English; empty when it fails.
    fn query(&self, args: &[&str]) -> String {
        Command::new(&self.dpkg_query[0])
            .args(&self.dpkg_query[1..])
            .args(args)
            .env("LC_ALL", "C")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    }

    /// This package's `${db:Status-Abbrev}`; empty when dpkg-query can't
    /// say.
    fn status(&self) -> String {
        self.query(&["-W", "-f=${db:Status-Abbrev}", PACKAGE])
    }

    /// What a record of an upgrade holds besides its state ([`record_mark`]):
    /// this boot, and when the validator last started, as systemd says
    /// (`"0"` where no service runs). `None` when either can't be read.
    fn mark(&self) -> Option<String> {
        let boot = std::fs::read_to_string(&self.boot_id).ok()?;
        let start = match self.systemctl {
            Some(_) => self.systemctl_says(&["show", "-p", "InactiveExitTimestampMonotonic", "--value", SERVICE]),
            None => "0".into(),
        };
        record_mark(boot.trim(), &start)
    }
}

/// `"BOOT START"`: this boot's ID and when the validator last started, in
/// systemd's microseconds since the boot, as the .deb's scripts write
/// them; `None` unless both read as such.
fn record_mark(boot: &str, start: &str) -> Option<String> {
    let boot_ok = !boot.is_empty() && boot.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f' | '-'));
    let start_ok = !start.is_empty() && start.chars().all(|c| c.is_ascii_digit());
    (boot_ok && start_ok).then(|| format!("{boot} {start}"))
}

/// How long a mark written in this boot still counts when systemd says
/// the validator never started ([`same_run`]).
const YOUNG: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Whether `stored`, a mark ([`Host::mark`]) written `age` ago, is of the
/// run `now` is: the same boot, and the validator hasn't started since.
/// systemd unloads an inactive unit nothing refers to, and one loaded
/// again says it never started (`0`): in the same boot, a mark under an
/// hour old ([`YOUNG`]) still counts then. The .deb's scripts judge their
/// record alike.
fn same_run(stored: &str, now: &str, age: Option<std::time::Duration>) -> bool {
    if stored == now {
        return true;
    }
    let (Some((stored_boot, _)), Some((boot, start))) = (stored.split_once(' '), now.split_once(' ')) else {
        return false;
    };
    stored_boot == boot && start == "0" && age.is_some_and(|a| a < YOUNG)
}

/// The state (`active` or `inactive`) a record of an upgrade
/// (`STATE BOOT START`, [`BEFORE_UPGRADE`]), written `age` ago, holds while
/// it counts: of this run of the validator ([`same_run`] with `mark`). The
/// .deb's prerm and postinst read it alike.
fn recorded_state<'a>(record: &'a str, mark: &str, age: Option<std::time::Duration>) -> Option<&'a str> {
    let (state, rest) = record.trim_end_matches('\n').split_once(' ')?;
    (matches!(state, "active" | "inactive") && same_run(rest, mark, age)).then_some(state)
}

/// How long ago the file at `path` was written; a time ahead of the clock
/// counts as now.
fn age_of(path: &Path) -> Option<std::time::Duration> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    Some(modified.elapsed().unwrap_or_default())
}

/// The space free on the file system of `dir` for ordinary use, without
/// the blocks kept for root (`f_bavail`): the updater, though root, leaves
/// those to the system. In bytes. The fields' types differ between
/// architectures, hence `u64::from`.
#[allow(clippy::useless_conversion)]
fn free_bytes(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: an all-zero statvfs is a valid value of the plain C struct.
    #[allow(unsafe_code)]
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path and a struct that live across the call.
    #[allow(unsafe_code)]
    let r = unsafe { libc::statvfs(c.as_ptr(), &mut s) };
    (r == 0).then(|| u64::from(s.f_bavail).saturating_mul(u64::from(s.f_frsize)))
}

/// The `Installed-Size` (KiB) dpkg's record of the package gives.
fn installed_kib(stanza: &str) -> Option<u64> {
    stanza.lines().find_map(|l| l.strip_prefix("Installed-Size:")?.trim().parse().ok())
}

/// `dpkg-query --status`'s stanza of the package, as a control file: the
/// fields only dpkg's database holds (its status, conffiles, config
/// version, triggers) left out, with their lines. `None` without a
/// Package or a Version.
fn control_of(stanza: &str) -> Option<String> {
    const DATABASE: [&str; 5] = ["Status", "Conffiles", "Config-Version", "Triggers-Pending", "Triggers-Awaited"];
    let mut out = String::new();
    let mut skip = false;
    for line in stanza.lines() {
        if line.trim().is_empty() {
            // One stanza: the package's.
            break;
        }
        if !line.starts_with([' ', '\t']) {
            let field = line.split_once(':').map_or(line, |(f, _)| f);
            skip = DATABASE.iter().any(|d| d.eq_ignore_ascii_case(field));
        }
        if !skip {
            out.push_str(line);
            out.push('\n');
        }
    }
    let has = |f: &str| {
        out.lines().any(|l| l.strip_prefix(f).and_then(|r| r.strip_prefix(": ")).is_some_and(|v| !v.is_empty()))
    };
    (has("Package") && has("Version")).then_some(out)
}

/// Copies what dpkg's `list` of the package names under `root` into the
/// new folder `to`, as the package holds it: a path that holds another is
/// a folder (0755), even where this computer has a link there (a merged
/// /usr); a link stays a link; a file is copied with its mode, without
/// set-user-ID bits. Every path must be whole and stay inside `root`. A
/// path that isn't there and that `left_out` says dpkg's filters left out
/// is left out here too; the paths left out, without their `/`. A file in
/// `link.0` that `link.1` holds a copy of, the same size and mode, is a
/// hard link to that copy, so no third copy of the program is made (a copy
/// where no link can be made).
///
/// # Errors
///
/// A path that isn't whole, or a file that can't be read.
fn stage(
    list: &str,
    (root, to): (&Path, &Path),
    left_out: &dyn Fn(&str) -> bool,
    link: Option<(&Path, &Path)>,
) -> Result<Vec<String>, String> {
    use std::os::unix::fs::PermissionsExt;
    let mut paths = Vec::new();
    for p in list.lines().filter(|p| !p.is_empty() && *p != "/.") {
        let rel = p.strip_prefix('/').ok_or_else(|| format!("dpkg's list names {p}, which isn't a whole path"))?;
        if rel.is_empty() || !Path::new(rel).components().all(|c| matches!(c, std::path::Component::Normal(_))) {
            return Err(format!("dpkg's list names {p}, outside the package"));
        }
        paths.push(rel.to_string());
    }
    let folders: std::collections::BTreeSet<&str> =
        paths.iter().flat_map(|p| p.match_indices('/').map(move |(i, _)| &p[..i])).collect();
    let folder = |d: &Path| {
        std::fs::create_dir_all(d)
            .and_then(|()| std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)))
            .map_err(|e| format!("{} couldn't be made ({e})", d.display()))
    };
    folder(to)?;
    for f in &folders {
        folder(&to.join(f))?;
    }
    let mut skipped = Vec::new();
    for p in paths.iter().filter(|p| !folders.contains(p.as_str())) {
        let (from, dest) = (root.join(p), to.join(p));
        let meta = match std::fs::symlink_metadata(&from) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && left_out(&format!("/{p}")) => {
                skipped.push(p.clone());
                continue;
            }
            Err(e) => return Err(format!("/{p} can't be read ({e})")),
        };
        let kind = meta.file_type();
        let copied = if kind.is_symlink() {
            std::fs::read_link(&from).and_then(|target| std::os::unix::fs::symlink(target, &dest))
        } else if kind.is_dir() {
            folder(&dest)?;
            Ok(())
        } else if kind.is_file() {
            let mode = meta.permissions().mode() & 0o777;
            let copy = link.and_then(|(lib, copy)| Some(copy.join(from.strip_prefix(lib).ok()?))).filter(|c| {
                std::fs::symlink_metadata(c).is_ok_and(|m| {
                    m.file_type().is_file() && m.len() == meta.len() && m.permissions().mode() & 0o7777 == mode
                })
            });
            let copied = || {
                std::fs::copy(&from, &dest)
                    .and_then(|_| std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(mode)))
            };
            // A link that can't be made (another file system): a copy.
            match copy {
                Some(c) => std::fs::hard_link(c, &dest).or_else(|_| copied()),
                None => copied(),
            }
        } else {
            return Err(format!("/{p} isn't a file, a folder or a link"));
        };
        copied.map_err(|e| format!("/{p} couldn't be copied ({e})"))?;
    }
    Ok(skipped)
}

/// dpkg's configuration files, in the order dpkg reads them:
/// /etc/dpkg/dpkg.cfg, then the files of /etc/dpkg/dpkg.cfg.d whose names
/// are letters, digits, `_` and `-`, sorted.
fn dpkg_config_files() -> Vec<PathBuf> {
    let mut files = vec![PathBuf::from("/etc/dpkg/dpkg.cfg")];
    let mut more: Vec<PathBuf> = std::fs::read_dir("/etc/dpkg/dpkg.cfg.d")
        .map(|d| {
            d.flatten()
                .filter(|e| {
                    let n = e.file_name();
                    let n = n.to_string_lossy();
                    !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                })
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default();
    more.sort();
    files.extend(more);
    files
}

/// The `path-exclude` and `path-include` filters in the text of a dpkg
/// configuration file, in order: `(include, pattern)`. Minimal systems
/// (Docker's Ubuntu, cloud images) leave out most of /usr/share/doc so.
fn dpkg_filters_of(text: &str) -> Vec<(bool, String)> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            let (name, value) = l.split_once(|c: char| c == '=' || c.is_whitespace())?;
            let value = value.trim_start_matches(|c: char| c == '=' || c.is_whitespace()).trim();
            let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
            let include = match name.trim_start_matches("--") {
                "path-include" => true,
                "path-exclude" => false,
                _ => return None,
            };
            (!value.is_empty()).then(|| (include, value.to_string()))
        })
        .collect()
}

/// Whether dpkg's `filters` leave `path` out: the last one that matches
/// says, as in dpkg, and a path none matches is installed.
fn left_out_by(filters: &[(bool, String)], path: &str) -> bool {
    let path: Vec<char> = path.chars().collect();
    filters.iter().rev().find(|(_, pattern)| glob(&pattern.chars().collect::<Vec<_>>(), &path)).is_some_and(|f| !f.0)
}

/// `fnmatch` with no flags, as dpkg matches its filters: `*` and `?` match
/// any character, `/` too, `[...]` one of a set, and `\` the next
/// character itself.
fn glob(p: &[char], t: &[char]) -> bool {
    match p.first() {
        None => t.is_empty(),
        Some('*') => {
            let rest = &p[p.iter().take_while(|c| **c == '*').count()..];
            (0..=t.len()).any(|i| glob(rest, &t[i..]))
        }
        Some('?') => !t.is_empty() && glob(&p[1..], &t[1..]),
        Some('[') => {
            // The set ends at the first `]` after its first character.
            let start = 1 + usize::from(matches!(p.get(1), Some('!' | '^')));
            match p.iter().skip(start + 1).position(|c| *c == ']').map(|i| i + start + 1) {
                Some(end) if !t.is_empty() => {
                    let set = &p[start..end];
                    let mut hit = false;
                    let mut i = 0;
                    while i < set.len() {
                        if i + 2 < set.len() && set[i + 1] == '-' {
                            hit |= set[i] <= t[0] && t[0] <= set[i + 2];
                            i += 3;
                        } else {
                            hit |= set[i] == t[0];
                            i += 1;
                        }
                    }
                    hit != (start == 2) && glob(&p[end + 1..], &t[1..])
                }
                Some(_) => false,
                None => t.first() == Some(&'[') && glob(&p[1..], &t[1..]),
            }
        }
        Some('\\') if p.len() > 1 => t.first() == Some(&p[1]) && glob(&p[2..], &t[1..]),
        Some(c) => t.first() == Some(c) && glob(&p[1..], &t[1..]),
    }
}

/// The size and SHA-256 of the file at `path`.
fn hash_file(path: &Path) -> std::io::Result<(u64, String)> {
    use sha2::Digest;
    let mut f = std::fs::File::open(path)?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let k = std::io::Read::read(&mut f, &mut buf)?;
        if k == 0 {
            return Ok((n, releases::hex(&h.finalize())));
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
}

/// Where [`repack`] takes the package from.
struct PackageSource<'a> {
    /// The root dpkg installed it under.
    root: &'a Path,
    /// dpkg's records of each package ([`DPKG_INFO`]).
    info: &'a Path,
    /// dpkg's filters on this computer ([`dpkg_filters_of`]).
    filters: &'a [(bool, String)],
    /// `dpkg-query --status`'s stanza of the package.
    stanza: &'a str,
    /// [`LIB`] and the kept copy of it, whose files are hard-linked
    /// ([`stage`]).
    lib_copy: Option<(&'a Path, &'a Path)>,
}

/// Makes, in the folder `dir`, the .deb of this package as dpkg installed
/// it under `src.root`: the files dpkg's list names, checked against the
/// MD5 sums dpkg keeps, its scripts, and the control file the stanza gives
/// ([`control_of`]), all root's. Files dpkg's filters left out on this
/// computer, and it didn't install, are left out of it too
/// ([`left_out_by`]): installed here, dpkg leaves them out again. The
/// record, written last, names release `version` and the .deb's size and
/// SHA-256. It is made beside `dir`, then put in its place.
///
/// # Errors
///
/// Why not. Nothing half made is left, and a .deb kept before stays.
fn repack(log: &super::Log, dir: &Path, src: &PackageSource<'_>, version: &str) -> Result<(), String> {
    let (root, info, filters, stanza) = (src.root, src.info, src.filters, src.stanza);
    use std::os::unix::fs::PermissionsExt;
    let staged = dir.with_extension("new");
    let _ = std::fs::remove_dir_all(&staged);
    let made = (|| -> Result<(), String> {
        let tree = staged.join("root");
        let read = |name: &str| std::fs::read(info.join(format!("{PACKAGE}.{name}")));
        let list = read("list").map_err(|e| format!("dpkg's list of its files can't be read ({e})"))?;
        let skipped =
            stage(&String::from_utf8_lossy(&list), (root, &tree), &|p| left_out_by(filters, p), src.lib_copy)?;
        if !skipped.is_empty() {
            log.line(&format!("{} files dpkg's filters left out on this computer stay out of it", skipped.len()));
        }
        let control = control_of(stanza).ok_or("dpkg's record of it names no package or version")?;
        let meta = tree.join("DEBIAN");
        let put = |name: &str, bytes: &[u8], mode: u32| {
            std::fs::write(meta.join(name), bytes)
                .and_then(|()| std::fs::set_permissions(meta.join(name), std::fs::Permissions::from_mode(mode)))
                .map_err(|e| format!("its {name} couldn't be written ({e})"))
        };
        std::fs::create_dir(&meta)
            .and_then(|()| std::fs::set_permissions(&meta, std::fs::Permissions::from_mode(0o755)))
            .map_err(|e| format!("{} couldn't be made ({e})", meta.display()))?;
        put("control", control.as_bytes(), 0o644)?;
        let sums = read("md5sums").map_err(|e| format!("dpkg's MD5 sums of its files can't be read ({e})"))?;
        let sums: String = String::from_utf8_lossy(&sums)
            .lines()
            .filter(|l| l.split_once("  ").is_none_or(|(_, path)| !skipped.iter().any(|s| s == path)))
            .map(|l| format!("{l}\n"))
            .collect();
        put("md5sums", sums.as_bytes(), 0o644)?;
        for (name, mode) in [
            ("preinst", 0o755),
            ("postinst", 0o755),
            ("prerm", 0o755),
            ("postrm", 0o755),
            ("conffiles", 0o644),
            ("triggers", 0o644),
        ] {
            match read(name) {
                Ok(bytes) => put(name, &bytes, mode)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("its {name} can't be read ({e})")),
            }
        }
        // The files are the ones dpkg installed, byte for byte.
        run_at(log, Some(&tree), "/usr/bin/md5sum", &["--check", "--quiet", "--strict", "DEBIAN/md5sums"], &[])
            .map_err(|(why, words)| {
                let changed: Vec<&str> = words.lines().filter_map(|l| l.strip_suffix(": FAILED")).collect();
                if changed.is_empty() {
                    format!("its files can't be checked against dpkg's record ({why})")
                } else {
                    format!("its files differ from dpkg's record of them: {}", changed.join(", "))
                }
            })?;
        let deb = staged.join(DEB_FILE);
        let (tree_s, deb_s) = (tree.display().to_string(), deb.display().to_string());
        run(log, "/usr/bin/dpkg-deb", &["--root-owner-group", "-Zgzip", "-z1", "--build", &tree_s, &deb_s])
            .map_err(|(why, _)| format!("dpkg-deb couldn't make it ({why})"))?;
        let _ = std::fs::remove_dir_all(&tree);
        let (size, sha256) = hash_file(&deb).map_err(|e| format!("it can't be read back ({e})"))?;
        let record = serde_json::json!({ "version": version, "name": DEB_FILE, "size": size, "sha256": sha256 });
        let _ = run(log, "/bin/sync", &[]);
        super::write_whole(&staged, DEB_RECORD, record.to_string().as_bytes())
            .map_err(|e| format!("its record couldn't be written ({e})"))
    })();
    let placed = made.and_then(|()| {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::rename(&staged, dir).map_err(|e| format!("{} couldn't be put in place ({e})", dir.display()))
    });
    if placed.is_err() {
        let _ = std::fs::remove_dir_all(&staged);
    }
    placed
}

/// The kept .deb of `version` in `kept`, when its record names that
/// release and the file still has the size and SHA-256 it was made with.
fn kept_deb(kept: &Path, version: &str) -> Option<PathBuf> {
    let dir = kept.join(KEPT_DEB);
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join(DEB_RECORD)).ok()?).ok()?;
    if v["version"].as_str() != Some(version) || v["name"].as_str() != Some(DEB_FILE) {
        return None;
    }
    let path = dir.join(DEB_FILE);
    let (size, sha256) = hash_file(&path).ok()?;
    (v["size"].as_u64() == Some(size) && v["sha256"].as_str() == Some(sha256.as_str())).then_some(path)
}

/// Whether `dpkg-query`'s `${db:Status-Abbrev}` of this package says its
/// install is finished: installed, with no error.
fn package_installed(abbrev: &str) -> bool {
    let mut c = abbrev.chars().skip(1);
    (c.next(), c.next()) == (Some('i'), Some(' '))
}

/// Whether `dpkg-query`'s `${db:Status-Abbrev}` of this package says its
/// install didn't finish: unpacked, half installed or half configured,
/// waiting for triggers, or to be installed again. A package not
/// installed, or removed with its settings kept, has no install under way.
fn package_unfinished(abbrev: &str) -> bool {
    let mut c = abbrev.chars().skip(1);
    match (c.next(), c.next()) {
        (None | Some('n' | 'c'), _) => false,
        (Some('i'), error) => error.is_some_and(|e| e != ' '),
        (Some(_), _) => true,
    }
}

/// The holder's line when going back to `version` left this package's
/// install unfinished in dpkg, which stops the computer's other package
/// installs: the command that finishes it, with the kept .deb when there
/// is one, else with that release's .deb, `name` in 6529's list. Never
/// apt's own repair, which can offer to remove the validator.
fn back_unfinished_line(deb: Option<&Path>, version: &str, name: Option<&str>) -> String {
    let finish = match (deb, name) {
        (Some(d), _) => format!("Run sudo dpkg -i {} in a terminal to finish it.", d.display()),
        (None, Some(n)) => {
            format!("To finish it, download the .deb of {version} and run sudo dpkg -i ./{n} in a terminal.")
        }
        (None, None) => format!("To finish it, download the .deb of {version} and install it with sudo dpkg -i."),
    };
    format!(
        "Going back left this validator's package install unfinished, which stops other package installs on this \
         computer. {finish}"
    )
}

/// The line [`BACK_UNFINISHED_FILE`] holds, `age` old, while it blocks:
/// for a day at most, while dpkg's `${db:Status-Abbrev}` of this package
/// still says its install is unfinished.
fn back_blocked(line: &str, age: std::time::Duration, abbrev: &str) -> Option<String> {
    let line = line.trim();
    (!line.is_empty() && age < UNFINISHED_FOR && package_unfinished(abbrev)).then(|| line.to_string())
}

/// Keeps the .deb of `from`, the release installed, in `kept` ([`repack`])
/// for going back with dpkg. One kept already for `from` stays, so a run
/// cut short during dpkg and tried again never makes it from a package
/// dpkg left half unpacked; nor is one made while dpkg's record of the
/// package isn't a finished install. Without it, going back puts the files
/// back and the holder's line says how to finish dpkg's record. Its files
/// in [`LIB`] are hard links to the kept copy; it needs about the
/// package's installed size free, or none is made.
fn keep_deb(log: &super::Log, host: &Host, kept: &Path, from: &str) {
    if kept_deb(kept, from).is_some() {
        log.line(&format!("the .deb of {from} is kept already"));
        return;
    }
    let dir = kept.join(KEPT_DEB);
    let _ = std::fs::remove_dir_all(&dir);
    let status = host.status();
    if !package_installed(&status) {
        log.line(&format!(
            "dpkg's record of {PACKAGE} isn't a finished install ({}): no .deb of {from} is kept, so going back puts \
             its files back",
            status.trim()
        ));
        return;
    }
    let stanza = host.query(&["--status", PACKAGE]);
    let need = installed_kib(&stanza).unwrap_or(0).saturating_mul(1024);
    match free_bytes(kept) {
        Some(free) if free < need => {
            log.line(&format!(
                "no .deb of {from} is kept: it needs about {} MB free beside the copy, and {} MB are, so going back \
                 puts its files back",
                need >> 20,
                free >> 20
            ));
            return;
        }
        _ => {}
    }
    let filters: Vec<(bool, String)> = host
        .config
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .flat_map(|text| dpkg_filters_of(&text))
        .collect();
    let lib_copy = kept.join("lib");
    let src = PackageSource {
        root: &host.root,
        info: &host.info,
        filters: &filters,
        stanza: &stanza,
        lib_copy: Some((&host.lib, &lib_copy)),
    };
    match repack(log, &dir, &src, from) {
        Ok(()) => log.line(&format!("kept the .deb of {from}, made from dpkg's record of it, for the way back")),
        Err(e) => log.line(&format!("no .deb of {from} is kept ({e}): going back puts its files back")),
    }
}

/// dpkg's two steps going back to the kept .deb `deb`: unpack it, then
/// configure the package.
fn back_args(deb: &Path) -> [Vec<String>; 2] {
    [vec!["--unpack".into(), deb.display().to_string()], vec!["--configure".into(), PACKAGE.into()]]
}

/// The record of the upgrade going back to the kept .deb is, for the
/// postinst of the release before (`STATE BOOT START`): prerm's, written
/// `age` ago, still there while it counts ([`recorded_state`]; an install that stopped
/// before its postinst read it), else one with the state `kept` recorded
/// before the install ([`kept_service`]), so going back leaves the
/// service as it was then. `None` when prerm's counts.
fn back_record(
    record: Option<&str>,
    age: Option<std::time::Duration>,
    mark: Option<&str>,
    kept: Option<&str>,
) -> Option<String> {
    if mark.is_some_and(|m| record.is_some_and(|r| recorded_state(r, m, age).is_some())) {
        return None;
    }
    // Recorded by an updater that kept no state: as it went back before.
    Some(format!("{} {}\n", kept.unwrap_or("active"), mark.unwrap_or_default()))
}

enum BackError {
    Refused(String),
    Package(String),
}

/// Goes back to the kept .deb `deb` with dpkg, so the files, the scripts
/// and dpkg's record of the package agree. The service is stopped, and
/// the postinst is told whether it ran before the install
/// ([`back_record`]); the holder's Stop on file still keeps it stopped.
/// Then `dpkg --unpack` ([`back_args`]), `config` while nothing runs, and
/// `dpkg --configure`, whose postinst starts the service if it ran. dpkg's
/// record says whether it finished: an error of another package's doesn't
/// count. A record written here and never read goes.
///
/// # Errors
///
/// Why dpkg didn't finish.
fn back_with_dpkg(
    ctx: &Ctx<'_>,
    host: &Host,
    version: &str,
    deb: &Path,
    config: super::ConfigWrite<'_>,
    ours: bool,
) -> Result<(), BackError> {
    let envs: &[(&str, &str)] = if ours { &[("DPKG_FRONTEND_LOCKED", "1")] } else { &[] };
    stop_for_back(ctx, host, version).map_err(BackError::Refused)?;
    let record = ctx.own.join(BEFORE_UPGRADE);
    let mark = host.mark();
    let kept = kept_service(&ctx.own.join("kept"));
    let written = back_record(
        std::fs::read_to_string(&record).ok().as_deref(),
        age_of(&record),
        mark.as_deref(),
        kept.as_deref(),
    );
    if let Some(r) = &written {
        if mark.is_none() {
            ctx.log.line("this boot or the service's last start can't be read: the postinst may not count the record");
        }
        super::write_whole(ctx.own, BEFORE_UPGRADE, r.as_bytes())
            .map_err(|e| BackError::Package(format!("{BEFORE_UPGRADE} couldn't be written ({e})")))?;
    }
    let [unpack, configure] = back_args(deb);
    fn args(a: &[String]) -> Vec<&str> {
        a.iter().map(String::as_str).collect()
    }
    let discard_record = || {
        if written.is_some() {
            let _ = std::fs::remove_file(&record);
        }
    };
    check_back(ctx, version).inspect_err(|_| discard_record()).map_err(BackError::Refused)?;
    if let Err((why, words)) = host.dpkg(ctx.log, &args(&unpack), envs) {
        discard_record();
        return Err(BackError::Package(if lock_refused(&words) { format!("{why}; {LOCK_REFUSED}") } else { why }));
    }
    put_config(ctx, version, config);
    check_back(ctx, version).inspect_err(|_| discard_record()).map_err(BackError::Refused)?;
    let configured = host.dpkg(ctx.log, &args(&configure), envs);
    match (configured, package_installed(&host.status())) {
        (_, false) => Err(BackError::Package("dpkg's record of it isn't a finished install".into())),
        (Err((why, _)), true) => {
            ctx.log.line(&format!("{PACKAGE} is installed; dpkg stopped on other packages ({why})"));
            Ok(())
        }
        (Ok(()), true) => Ok(()),
    }
}

/// Writes config.toml's kept bytes and owner, as they were when `version`
/// ran, back into the data folder while nothing runs, and logs what came
/// of it.
fn put_config(ctx: &Ctx<'_>, version: &str, config: super::ConfigWrite<'_>) {
    if let Some((bytes, owner)) = config {
        match write_in(ctx.data.root(), "config.toml", bytes, owner) {
            Ok(()) => ctx.log.line(&format!("config.toml is back as it was when {version} ran")),
            Err(e) => ctx.log.line(&format!("config.toml couldn't be put back ({e})")),
        }
    }
}

/// Goes back to `version`: with dpkg from its kept .deb when there is one
/// ([`back_with_dpkg`]), else, or when dpkg doesn't finish, by putting its
/// files back ([`restore`]). Then, when dpkg's record of the package is
/// left unfinished, the holder's line says how to finish it ([`after_back`]).
fn go_back(
    ctx: &Ctx<'_>,
    host: &Host,
    install: Install,
    version: &str,
    config: super::ConfigWrite<'_>,
    ours: bool,
) -> Result<(), String> {
    let kept = ctx.own.join("kept");
    (ctx.check_launch)(version)?;
    ctx.check_repair_program(version, &kept.join("lib").join("validator"))?;
    let _ = std::fs::remove_file(ctx.own.join(BACK_NOTE_FILE));
    let deb = kept_deb(&kept, version).filter(|_| kept_version(&kept).as_deref() == Some(version));
    // Whether dpkg refused the kept .deb for its lock: the note's reason.
    let mut locked = false;
    if let Some(deb) = &deb {
        match back_with_dpkg(ctx, host, version, deb, config, ours) {
            Ok(()) => {
                ctx.log.line(&format!("{version} is back, installed by dpkg from its kept .deb"));
                after_back(ctx, host, install, version, Some(deb), None);
                return Ok(());
            }
            Err(BackError::Refused(why)) => return Err(why),
            Err(BackError::Package(e)) => {
                locked = e.ends_with(LOCK_REFUSED);
                ctx.log.line(&format!("the kept .deb of {version} didn't install ({e}): its files go back"));
            }
        }
    }
    let r = restore(ctx, host, version, config);
    // Never recommend a kept package if the list has since withdrawn it.
    check_back(ctx, version)?;
    let why = match (&deb, locked) {
        (None, _) => NO_DEB,
        (Some(_), true) => NO_LOCK,
        (Some(_), false) => DEB_FAILED,
    };
    after_back(ctx, host, install, version, deb.as_deref(), r.is_ok().then_some(why));
    r
}

/// The sentence for the result line when only the files of `version` went
/// back, for the reason `why`, and dpkg's record still lists the newer
/// release. Nothing for the holder to run: the next update's install sets
/// dpkg's record right, and installing the release gone back to by hand
/// would read as an install by hand.
fn back_note(version: &str, why: &str) -> String {
    format!(
        "Only the files of {version} went back, as {why}, so dpkg still lists the newer release until the next \
         update installs."
    )
}

/// The release and the sentence a [`BACK_NOTE_FILE`] holds; `None` unless
/// it holds both.
fn note_of(text: &str) -> Option<(String, String)> {
    let (version, note) = text.split_once('\n')?;
    let (version, note) = (version.trim(), note.trim());
    (!version.is_empty() && !note.is_empty()).then(|| (version.to_string(), note.to_string()))
}

/// Whether dpkg's record of the package (its MD5 sums in `host`'s records)
/// names another program than the one in its folder now: the files of one
/// release under dpkg's record of another.
fn record_names_other(host: &Host) -> bool {
    let Ok(sums) = std::fs::read_to_string(host.info.join(format!("{PACKAGE}.md5sums"))) else { return false };
    let program = format!("{}/validator", LIB.trim_start_matches('/'));
    let Some(want) = sums.lines().find_map(|l| l.split_once("  ").filter(|(_, p)| *p == program).map(|(m, _)| m))
    else {
        return false;
    };
    let Ok(out) = Command::new("/usr/bin/md5sum").arg(host.lib.join("validator")).env("LC_ALL", "C").output() else {
        return false;
    };
    let now = String::from_utf8_lossy(&out.stdout).split_whitespace().next().map(str::to_string);
    out.status.success() && now.is_some_and(|n| n != want)
}

/// After going back: while dpkg's record of the package is unfinished,
/// the holder's line ([`back_unfinished_line`]) is in the log and, through
/// [`BACK_UNFINISHED_FILE`], in the status ([`System::blocked`]) until it
/// is finished, for a day at most. When only the files went back
/// (`files_back`, why), and dpkg's record, finished, is of the newer
/// release, the result line says so ([`back_note`]).
fn after_back(
    ctx: &Ctx<'_>,
    host: &Host,
    install: Install,
    version: &str,
    deb: Option<&Path>,
    files_back: Option<&str>,
) {
    let mark = ctx.own.join(BACK_UNFINISHED_FILE);
    let status = host.status();
    if !package_unfinished(&status) {
        let _ = std::fs::remove_file(&mark);
        if let Some(why) = files_back.filter(|_| package_installed(&status) && record_names_other(host)) {
            let note = back_note(version, why);
            ctx.log.line(&format!("dpkg's record of {PACKAGE} is of the newer release: {note}"));
            if let Err(e) = super::write_whole(ctx.own, BACK_NOTE_FILE, format!("{version}\n{note}\n").as_bytes()) {
                ctx.log.line(&format!("{BACK_NOTE_FILE} couldn't be written ({e})"));
            }
        }
        return;
    }
    let name = ctx.listed_file(install, version).map(|f| f.name);
    let line = back_unfinished_line(deb, version, name.as_deref());
    ctx.log.line(&format!("dpkg's record of {PACKAGE} is unfinished ({}): {line}", status.trim()));
    if let Err(e) = super::write_whole(ctx.own, BACK_UNFINISHED_FILE, format!("{line}\n").as_bytes()) {
        ctx.log.line(&format!("{BACK_UNFINISHED_FILE} couldn't be written ({e})"));
    }
}

/// The line [`BACK_UNFINISHED_FILE`] in `own` holds while it blocks
/// ([`back_blocked`], with `host`'s dpkg). The file stays while dpkg's
/// record is unfinished, shown or not, and once it is finished, until the
/// state has taken that in ([`back_finished`]): whenever the holder runs
/// the line's command, it isn't read as an install by hand. It goes when
/// dpkg holds the package installed no more, and the .deb's postrm removes
/// it with the package.
fn back_mark_line(own: &Path, host: &Host) -> Option<String> {
    let mark = own.join(BACK_UNFINISHED_FILE);
    // A time ahead of the clock (set back since) counts as old.
    let age = std::fs::metadata(&mark).ok()?.modified().ok()?.elapsed().unwrap_or(UNFINISHED_FOR);
    let status = host.status();
    if !package_unfinished(&status) && !package_installed(&status) {
        let _ = std::fs::remove_file(&mark);
        return None;
    }
    back_blocked(&std::fs::read_to_string(&mark).unwrap_or_default(), age, &status)
}

/// The holder's line [`BACK_UNFINISHED_FILE`] in `own` holds, while dpkg
/// runs and can't be asked: as it was, for a day at most.
fn back_line_while_busy(own: &Path) -> Option<String> {
    let mark = own.join(BACK_UNFINISHED_FILE);
    // A time ahead of the clock (set back since) counts as old.
    let age = std::fs::metadata(&mark).ok()?.modified().ok()?.elapsed().unwrap_or(UNFINISHED_FOR);
    let line = std::fs::read_to_string(&mark).ok()?.trim().to_string();
    (age < UNFINISHED_FOR && !line.is_empty()).then_some(line)
}

/// Whether going back left dpkg's record of the package unfinished (the
/// holder's line, [`BACK_UNFINISHED_FILE`], is in `own`) and `host`'s dpkg
/// holds it finished now: the release gone back to was installed again as
/// the line said ([`System::finished_as_told`]).
fn back_finished(own: &Path, host: &Host) -> bool {
    own.join(BACK_UNFINISHED_FILE).exists() && package_installed(&host.status())
}

/// The packages whose install didn't finish, other than this one's, in
/// the states `dpkg --configure -a` finishes, as `dpkg-query` gives them
/// (in English: `LC_ALL=C`). None while dpkg or apt runs: its install is
/// under way.
fn others_unfinished(log: &super::Log, ours: bool) -> Vec<String> {
    if dpkg_busy(ours) {
        return Vec::new();
    }
    let out = Command::new("/usr/bin/dpkg-query")
        .args(["-W", "-f=${db:Status-Abbrev} ${binary:Package}\n"])
        .env("LC_ALL", "C")
        .output();
    let Ok(out) = out else { return Vec::new() };
    let others = unconfigured_others(&String::from_utf8_lossy(&out.stdout));
    if !others.is_empty() {
        log.line(&format!("these packages didn't finish installing: {}", others.join(", ")));
    }
    others
}

/// The packages other than this one that `dpkg-query`'s
/// `${db:Status-Abbrev} ${binary:Package}` lines give as unpacked, half
/// configured, or waiting for triggers, with no error: what `dpkg
/// --configure -a` finishes. A package half installed, or one that must be
/// installed again, isn't: that command doesn't help, and the line would
/// be wrong.
fn unconfigured_others(words: &str) -> Vec<String> {
    words
        .lines()
        .filter_map(|l| {
            let (abbrev, name) = (l.get(..3)?, l.get(3..)?.trim());
            let mut c = abbrev.chars().skip(1);
            let (status, error) = (c.next()?, c.next()?);
            let name = name.split(':').next().unwrap_or(name);
            (matches!(status, 'U' | 'F' | 'W' | 't') && error == ' ' && !name.is_empty() && name != PACKAGE)
                .then(|| name.to_string())
        })
        .collect()
}

/// The program in [`LIB`] as a file: its device and inode. dpkg puts each
/// new file in place by a rename, so a new release's program is a new
/// inode; one dpkg backed out of is the same inode as before.
fn program_file() -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(Path::new(LIB).join("validator")).ok().map(|m| (m.dev(), m.ino()))
}

/// Whether this run's `dpkg -i` installed `to` after all: dpkg holds it
/// installed and configured, and the program in [`LIB`] is another file
/// than `before`, the one there when dpkg started (dpkg's record alone can
/// name a release whose files went back since).
fn landed(version: Option<&str>, before: Option<(u64, u64)>) -> bool {
    let Some(version) = version else { return false };
    let written = program_file().is_some_and(|now| Some(now) != before);
    let out = Command::new("/usr/bin/dpkg-query")
        .args(["-W", "-f=${db:Status-Abbrev}|${Version}", PACKAGE])
        .env("LC_ALL", "C")
        .output();
    written && out.is_ok_and(|o| o.status.success() && is_landed(&String::from_utf8_lossy(&o.stdout), version))
}

/// Match the Debian epoch and candidate spelling used by installers.py.
fn deb_matches(install: Install, release: &str, fields: &str) -> bool {
    use node_api::install::DebArch;
    let architecture = match install {
        Install::Deb(DebArch::Amd64) => "amd64",
        Install::Deb(DebArch::Arm64) => "arm64",
        _ => return false,
    };
    let version = format!("1:{}", release.replacen("-rc.", "~rc.", 1));
    updater_6529::Debian::parse(fields)
        == Some(updater_6529::Debian { package: PACKAGE, architecture, version: &version })
}

/// The package version the .deb `copy` carries (its control file's
/// `Version`, which needn't be the release's name).
fn deb_version(copy: &Path) -> Option<String> {
    let out = Command::new("/usr/bin/dpkg-deb").arg("-f").arg(copy).arg("Version").env("LC_ALL", "C").output().ok()?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !v.is_empty()).then_some(v)
}

/// `dpkg-query`'s `${db:Status-Abbrev}|${Version}` of this package says
/// package version `version` is installed and configured, with no error
/// (held by the holder or not).
fn is_landed(words: &str, version: &str) -> bool {
    words.trim_end_matches('\n').split_once('|').is_some_and(|(abbrev, v)| {
        let mut c = abbrev.chars().skip(1);
        (c.next(), c.next().unwrap_or(' ')) == (Some('i'), ' ') && v.trim() == version
    })
}

/// Whether `systemctl show -p ActiveState,SubState,Result`'s words say the
/// service was stopped, not that it failed: inactive, dead, and a result
/// of success.
fn holder_stop(words: &str) -> bool {
    let get = |k: &str| words.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).map(str::trim);
    (get("ActiveState"), get("SubState"), get("Result")) == (Some("inactive"), Some("dead"), Some("success"))
}

/// dpkg's words when this package waits for a package it depends on.
const WAITS_FOR_DEPENDENCY: &str = "dependency problems prevent configuration of 6529-validator";

/// Whether dpkg's `words` say this package waits only for packages it
/// depends on that are installed but not configured yet, which `dpkg
/// --configure -a` finishes. One missing, too old, or to be removed is the
/// release's to answer for: this computer can't run it.
fn waits_for_unconfigured(words: &str) -> bool {
    let Some(at) = words.find(WAITS_FOR_DEPENDENCY) else { return false };
    let reasons: Vec<&str> =
        words[at..].lines().skip(1).take_while(|l| l.starts_with(' ')).filter(|l| l.starts_with("  ")).collect();
    !reasons.is_empty()
        && reasons.iter().all(|l| l.ends_with("is not configured yet.") || l.ends_with("awaits trigger processing."))
}

/// Whether dpkg's `words` are its own refusal because apt or another dpkg
/// holds its lock: it then unpacked nothing.
fn lock_refused(words: &str) -> bool {
    // A lock refusal precedes unpacking. Don't ignore a separate dpkg error.
    let mut errors = words.lines().filter(|line| line.starts_with("dpkg: error"));
    let (Some(line), None) = (errors.next(), errors.next()) else { return false };
    let Some(reason) = line.strip_prefix("dpkg: error: dpkg ") else { return false };
    if matches!(reason, "frontend is locked by another process" | "status database is locked by another process") {
        return true;
    }
    // Newer dpkg names the lock and gives the holder's PID.
    let holder = reason
        .strip_prefix("frontend lock was locked by ")
        .or_else(|| reason.strip_prefix("database lock was locked by "));
    // A lock held by an open file description has no process ID. Linux
    // reports -1, and dpkg calls the holder "another" or "<unknown>".
    if matches!(holder, Some("another process with pid -1" | "<unknown> process with pid -1")) {
        return true;
    }
    holder
        .and_then(|s| s.rsplit_once(" process with pid "))
        .is_some_and(|(name, pid)| !name.is_empty() && pid.parse::<u32>().is_ok_and(|id| id > 0))
}

/// dpkg's words when the disk is full.
const DISK_FULL: &str = "No space left on device";

/// Whether apt or dpkg holds a lock now: asked without taking it. `ours`:
/// this run holds the front end's, so only dpkg's own is asked.
fn dpkg_busy(ours: bool) -> bool {
    DPKG_LOCKS.iter().skip(usize::from(ours)).any(|p| locked(Path::new(p)))
}

/// dpkg's front end lock taken, as apt takes it, without waiting: `None`
/// while another process holds it. An open file description's lock, so no
/// other file this process opens and closes lets go of it.
fn take_frontend_lock() -> std::io::Result<Option<std::fs::File>> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o640)
        .open(DPKG_LOCKS[0])?;
    // SAFETY: an all-zero flock is a valid value of the plain C struct.
    #[allow(unsafe_code)]
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = libc::F_WRLCK as libc::c_short;
    fl.l_whence = libc::SEEK_SET as libc::c_short;
    // SAFETY: an open descriptor and a flock that lives across the call.
    #[allow(unsafe_code)]
    let r = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_OFD_SETLK, &fl) };
    if r == 0 {
        return Ok(Some(f));
    }
    let e = std::io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EAGAIN | libc::EACCES) => Ok(None),
        _ => Err(e),
    }
}

/// Whether another process holds a lock on the file `path`.
fn locked(path: &Path) -> bool {
    use std::os::fd::AsRawFd;
    let Ok(f) = std::fs::OpenOptions::new().read(true).write(true).open(path) else { return false };
    // SAFETY: an all-zero flock is a valid value of the plain C struct.
    #[allow(unsafe_code)]
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = libc::F_WRLCK as libc::c_short;
    fl.l_whence = libc::SEEK_SET as libc::c_short;
    // SAFETY: an open descriptor and a flock that lives across the call;
    // F_GETLK only fills it in.
    #[allow(unsafe_code)]
    let r = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETLK, &mut fl) };
    r == 0 && fl.l_type != libc::F_UNLCK as libc::c_short
}

/// Whether the service's command line, as systemd holds it (`systemctl
/// show -p ExecStart`, at most 20 seconds), asks for no page (`--no-ui`).
fn without_page() -> bool {
    let argv: Vec<String> = ["/usr/bin/systemctl", "show", "-p", "ExecStart", "--value", "6529-validator.service"]
        .iter()
        .map(|a| a.to_string())
        .collect();
    crate::service::run_bounded(&argv, std::time::Duration::from_secs(20))
        .is_ok_and(|(code, out, _)| code == 0 && no_ui_in(&out))
}

/// Whether systemd's words for a command line hold `--no-ui` as a word.
pub fn no_ui_in(exec_start: &str) -> bool {
    exec_start.split(|c: char| c.is_whitespace() || c == ';').any(|w| w == "--no-ui")
}

/// The .deb's mark that it turned the timer on once (postinst, prerm).
pub const TIMER_ENABLED: &str = "/var/lib/6529-validator-updater/.timer-enabled";

/// The command that turns the updater's timer off for good (`disable
/// --now`), in C's words.
pub fn timer_off() -> Vec<String> {
    ["/usr/bin/systemctl", "disable", "--now", "6529-validator-update.timer"].iter().map(|a| a.to_string()).collect()
}

impl System for Linux {
    /// The service's command line, as systemd holds it ([`without_page`]).
    fn service_without_page(&self) -> bool {
        without_page()
    }

    /// The timer goes off and stays off ([`timer_off`], at most a minute),
    /// matched by exit code alone. The mark that it was turned on once
    /// goes too, as the .deb's prerm removes it, so a later install of a
    /// release with the updater turns it on again.
    fn remove_self(&self) -> Vec<String> {
        let off = match crate::service::run_bounded(&timer_off(), std::time::Duration::from_secs(60)) {
            Ok((0, _, _)) => "its timer is off, so it doesn't run again".to_string(),
            Ok((code, _, _)) => format!("its timer couldn't be turned off (systemctl ended with {code})"),
            Err(e) => format!("its timer couldn't be turned off ({e})"),
        };
        let mark = Path::new(TIMER_ENABLED);
        let gone = match std::fs::remove_file(mark) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                format!("{} couldn't be removed ({e})", mark.display())
            }
            _ => format!("{} is gone, so a later install turns the timer on again", mark.display()),
        };
        vec![off, gone]
    }

    fn install(&self) -> Install {
        self.install
    }

    fn installed_program(&self) -> PathBuf {
        Path::new(LIB).join("validator")
    }

    fn own_dir(&self) -> Result<PathBuf, String> {
        if !is_root() {
            return Err("The updater installs releases, so it runs as root: sudo validator update install-ready".into());
        }
        let dir = node_api::install::updater_dir(self.install, None, None).ok_or("no folder for the updater")?;
        std::fs::create_dir_all(&dir).map_err(|e| format!("{} couldn't be made ({e})", dir.display()))?;
        use std::os::unix::fs::PermissionsExt;
        // Root's; the node reads its status and result.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(dir)
    }

    fn blocked(&self) -> Option<String> {
        let dir = node_api::install::updater_dir(self.install, None, None)?;
        let mark = dir.join(UNFINISHED_FILE);
        if !dir.join(BACK_UNFINISHED_FILE).exists() && !mark.exists() {
            return None;
        }
        if dpkg_busy(false) {
            // dpkg runs, perhaps the holder's command: the line holds until
            // it is done, so no run reads the program it replaces as
            // installed by hand meanwhile (REINSTALLED for a run).
            return back_line_while_busy(&dir);
        }
        // Going back left this package's install unfinished: the holder's
        // command finishes it (after_back).
        if let Some(line) = back_mark_line(&dir, &Host::here()) {
            return Some(line);
        }
        // dpkg -i failed waiting for packages an earlier install left
        // unconfigured: the computer's to fix, with one command, before it
        // is tried again. A time ahead of the clock (set back since) counts
        // as old.
        let age = std::fs::metadata(&mark).ok()?.modified().ok()?.elapsed().unwrap_or(UNFINISHED_FOR);
        if age < UNFINISHED_FOR && !others_unfinished(&super::Log::new(None), false).is_empty() {
            return Some(UNFINISHED.to_string());
        }
        let _ = std::fs::remove_file(&mark);
        None
    }

    fn finished_as_told(&self) -> bool {
        let Some(dir) = node_api::install::updater_dir(self.install, None, None) else { return false };
        dir.join(BACK_UNFINISHED_FILE).exists() && !dpkg_busy(false) && back_finished(&dir, &Host::here())
    }

    fn forget_finished(&self) {
        if let Some(dir) = node_api::install::updater_dir(self.install, None, None) {
            let _ = std::fs::remove_file(dir.join(BACK_UNFINISHED_FILE));
        }
    }

    fn left_stopped(&self) -> bool {
        let Some(dir) = node_api::install::updater_dir(self.install, None, None) else { return false };
        let (kept, host) = (dir.join("kept"), Host::here());
        let record = kept_service(&kept).zip(kept_mark(&kept));
        let active = host.systemctl_says(&["is-active", SERVICE]);
        let enabled = host.systemctl_says(&["is-enabled", SERVICE]);
        let record = record.as_ref().map(|(s, m)| (s.as_str(), m.as_str()));
        left_as_it_was(record, age_of(&kept.join(KEPT_RECORD)), host.mark().as_deref(), &active, &enabled)
    }

    fn take_back_note(&self) -> Option<(String, String)> {
        let file = node_api::install::updater_dir(self.install, None, None)?.join(BACK_NOTE_FILE);
        let text = std::fs::read_to_string(&file).ok();
        let _ = std::fs::remove_file(&file);
        note_of(&text?)
    }

    fn check_release(&self, copy: &Path, release: &str) -> Result<(), String> {
        let output = Command::new("/usr/bin/dpkg-deb")
            .arg("-f")
            .arg(copy)
            .args(["Package", "Version", "Architecture"])
            .env("LC_ALL", "C")
            .output()
            .map_err(|e| format!("dpkg-deb couldn't read the package ({e})"))?;
        let fields = std::str::from_utf8(&output.stdout).unwrap_or_default();
        if !output.status.success() || !deb_matches(self.install, release, fields) {
            return Err(format!("6529 Validator needs the package for {release} and this computer's processor."));
        }
        Ok(())
    }

    fn keep_way_back(&self, ctx: &Ctx<'_>, from: &str) -> Result<(), String> {
        let (host, kept) = (Host::here(), ctx.own.join("kept"));
        // With whether the service runs now, before the install stops it.
        keep(ctx.log, &kept, (&host.lib, &host.units), from, host.service_state(), host.mark().as_deref())?;
        // Going back with dpkg, where it can be made; the copy above is the
        // way back either way.
        keep_deb(ctx.log, &host, &kept, from);
        Ok(())
    }

    fn install_file(&self, ctx: &Ctx<'_>, copy: &Path, from: &str, to: &str) -> Installed {
        // Written again below when it still holds: a record left from
        // before never speaks for this run's outcome.
        let mark = ctx.own.join(UNFINISHED_FILE);
        let _ = std::fs::remove_file(&mark);
        let before = program_file();
        let version = deb_version(copy);
        let ours = self.holds_lock();
        // dpkg leaves the front end's lock to this run, which holds it.
        let envs: &[(&str, &str)] = if ours { &[("DPKG_FRONTEND_LOCKED", "1")] } else { &[] };
        // dpkg stopped the service before it failed: the release before
        // goes back, so the line "still runs" is true; else the line says
        // so. With dpkg, from its kept .deb, so dpkg's record of the
        // package is the release that runs (`with_dpkg`); else its files.
        let back_by = |why: &str, then: Installed, with_dpkg: bool| {
            let host = Host::here();
            let r = if with_dpkg {
                go_back(ctx, &host, self.install, from, None, ours)
            } else {
                restore(ctx, &host, from, None)
            };
            match r {
                Ok(()) => then,
                Err(e) => {
                    ctx.log.line(&format!("the release before couldn't be put back after dpkg failed: {e}"));
                    Installed::Broken(format!("the package didn't install ({why}), and {e}"))
                }
            }
        };
        let back = |why: &str, then: Installed| back_by(why, then, true);
        // While packages it depends on wait for `dpkg --configure -a`, the
        // release before can't be configured either: its files go back, and
        // that command finishes dpkg's record (blocked()) before this
        // release is tried again.
        let files_back = |why: &str, then: Installed| back_by(why, then, false);
        if !ctx.still_installed(&format!("dpkg's install of {to}")) {
            return Installed::Later(node_api::sm::auto::BY_HAND.into());
        }
        if let Err(why) = (ctx.check_launch)(to) {
            return Installed::Later(why);
        }
        match run_with(ctx.log, "/usr/bin/dpkg", &["-i", &copy.display().to_string()], envs) {
            Ok(()) => Installed::Done,
            // dpkg's lock is held while apt or another dpkg runs: try again
            // at the next run.
            Err((_, words)) if lock_refused(&words) => Installed::Later("another package install was running".into()),
            // This release installed; dpkg's errors were other packages'.
            Err((why, _)) if landed(version.as_deref(), before) => {
                ctx.log.line(&format!("{to} is installed; dpkg stopped on other packages ({why})"));
                Installed::Done
            }
            // As below, while apt took dpkg's lock as this run's dpkg ended:
            // which packages wait can't be asked now, so no line; the next
            // run tries again.
            Err((why, words)) if waits_for_unconfigured(&words) && dpkg_busy(ours) => {
                files_back(&why, Installed::Later(format!("a package it depends on isn't configured ({why})")))
            }
            // It waits only for packages it depends on, which an earlier
            // install left unconfigured: the computer's, not the release's.
            // The way back goes in place, and the holder's line says what to
            // run (blocked()) until dpkg has finished them.
            Err((why, words)) if waits_for_unconfigured(&words) && !others_unfinished(ctx.log, ours).is_empty() => {
                let r = files_back(&why, Installed::Later(format!("a package it depends on isn't configured ({why})")));
                if matches!(r, Installed::Later(_)) {
                    if let Err(e) = std::fs::write(&mark, format!("{}\n", words.trim())) {
                        ctx.log.line(&format!("{UNFINISHED_FILE} couldn't be written ({e})"));
                    }
                }
                r
            }
            // The computer's too: tried again at the next runs, then said.
            // dpkg puts its files back when it can't unpack, so then the
            // validator only starts again: a copy would need the space.
            Err((why, words)) if words.contains(DISK_FULL) => {
                // The installer ran: its scripts stopped the validator.
                let then = Installed::RetryAfterRun(super::DISK_FULL.into());
                if before.is_some() && program_file() == before {
                    if let Err(why) = check_back(ctx, from) {
                        return Installed::Broken(why);
                    }
                    // The release before is in place; one that doesn't
                    // start is the check's to say, at the last try.
                    if let Err((e, _)) = run(ctx.log, "/usr/bin/systemctl", &["start", SERVICE]) {
                        ctx.log.line(&format!("the validator didn't start again after dpkg backed out: {e}"));
                    }
                    then
                } else {
                    back(&why, then)
                }
            }
            Err((why, _)) => back(&why, Installed::Failed(format!("the package didn't install ({why})"))),
        }
    }

    fn roll_back(&self, ctx: &Ctx<'_>, to: &str) -> Result<(), String> {
        if !ctx.still_installed(&format!("going back to {to}")) {
            return Err(node_api::sm::auto::BY_HAND.into());
        }
        // Stopped first, so nothing runs from the folder as it changes. The
        // holder's Stop stays on file and keeps the start from running it.
        go_back(ctx, &Host::here(), self.install, to, None, self.holds_lock())
    }

    fn roll_back_config(&self, ctx: &Ctx<'_>, to: &str, config: super::ConfigWrite<'_>) -> Result<(), String> {
        if !ctx.still_installed(&format!("going back to {to}")) {
            return Err(node_api::sm::auto::BY_HAND.into());
        }
        // config.toml goes back while nothing runs: after the stop, before
        // the start.
        go_back(ctx, &Host::here(), self.install, to, config, self.holds_lock())
    }

    fn puts_config(&self) -> bool {
        true
    }

    fn needs_way_back(&self) -> bool {
        true
    }

    fn file_owner(&self, f: &std::fs::File) -> Option<(u32, u32, u32)> {
        super::unixfs::owner_of(f)
    }

    fn put_config(&self, data: &Path, bytes: &[u8], owner: Option<(u32, u32, u32)>) -> Result<(), String> {
        write_in(data, "config.toml", bytes, owner).map_err(|e| format!("config.toml couldn't be put back ({e})"))
    }

    fn stopped_by_holder(&self) -> bool {
        let out = Command::new("/usr/bin/systemctl")
            .args(["show", "-p", "ActiveState,SubState,Result", SERVICE])
            .env("LC_ALL", "C")
            .output();
        out.is_ok_and(|o| o.status.success() && holder_stop(&String::from_utf8_lossy(&o.stdout)))
    }

    fn lock_installs(&self, log: &super::Log, wait: bool) -> Result<(), String> {
        let lock = acquire_install_lock(log, wait, take_frontend_lock, std::thread::sleep)?;
        *self.held.lock().unwrap_or_else(|p| p.into_inner()) = Some(lock);
        Ok(())
    }

    fn unlock_installs(&self) {
        // Closing the file lets go of its lock.
        drop(self.held.lock().unwrap_or_else(|p| p.into_inner()).take());
    }
}

/// A way back can wait up to five minutes for another install. Return the
/// acquired lock so the caller can keep it until the install finishes.
fn acquire_install_lock<T>(
    log: &super::Log,
    wait: bool,
    mut take: impl FnMut() -> std::io::Result<Option<T>>,
    mut sleep: impl FnMut(std::time::Duration),
) -> Result<T, String> {
    let tries = if wait { 150 } else { 1 };
    for i in 0..tries {
        match take() {
            Ok(Some(lock)) => return Ok(lock),
            Ok(None) if i + 1 < tries => sleep(std::time::Duration::from_secs(2)),
            Ok(None) => break,
            Err(e) => {
                log.line(&format!("{} can't be locked ({e})", DPKG_LOCKS[0]));
                return Err("the package manager couldn't be locked".into());
            }
        }
    }
    Err("another package install was running".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_lock_errors_defer_without_waiting() {
        let log = super::super::Log::new(None);
        for wait in [false, true] {
            let take = || -> std::io::Result<Option<()>> { Err(std::io::ErrorKind::PermissionDenied.into()) };
            let result = acquire_install_lock(&log, wait, take, |_| panic!("only contention should wait"));
            assert_eq!(result.unwrap_err(), "the package manager couldn't be locked");
        }
    }

    #[test]
    fn install_lock_contention_has_a_bounded_wait() {
        let log = super::super::Log::new(None);
        for (wait, expected) in [(false, 0), (true, 149)] {
            let mut pauses = 0;
            let sleep = |delay| {
                assert_eq!(delay, std::time::Duration::from_secs(2));
                pauses += 1;
            };
            let result = acquire_install_lock(&log, wait, || Ok(None::<()>), sleep);
            assert_eq!(result.unwrap_err(), "another package install was running");
            assert_eq!(pauses, expected);
        }
    }

    #[test]
    fn install_lock_success_returns_the_acquired_guard() {
        let log = super::super::Log::new(None);
        let mut attempts = [None, Some(42)].into_iter();
        let lock = acquire_install_lock(&log, true, || Ok(attempts.next().unwrap()), |_| {}).unwrap();
        assert_eq!(lock, 42);
    }

    /// The service's command line as systemd shows it: `--no-ui` is seen
    /// as a word of its own, never inside a path.
    #[test]
    fn a_service_run_without_its_page_is_seen_in_systemds_words() {
        let line = "{ path=/usr/bin/validator ; argv[]=/usr/bin/validator run --data-dir /var/lib/6529-validator --no-ui ; ignore_errors=no }";
        assert!(no_ui_in(line));
        assert!(!no_ui_in("{ path=/usr/bin/validator ; argv[]=/usr/bin/validator run --data-dir /srv/no-ui ; }"));
    }

    /// After a Go back by hand to a release before the updater, its timer
    /// goes off for good, in C's words.
    #[test]
    fn the_updater_turns_its_timer_off_for_good() {
        assert_eq!(timer_off().join(" "), "/usr/bin/systemctl disable --now 6529-validator-update.timer");
    }

    #[test]
    fn a_folder_is_put_in_place_whole_and_the_old_one_goes() {
        let d = std::env::temp_dir().join(format!("validator-linux-copy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("from")).unwrap();
        std::fs::write(d.join("from").join("validator"), b"new").unwrap();
        std::fs::create_dir_all(d.join("lib")).unwrap();
        std::fs::write(d.join("lib").join("validator"), b"old").unwrap();
        std::fs::write(d.join("lib").join("leftover"), b"x").unwrap();
        let log = super::super::Log::new(None);
        copy_tree(&log, &d.join("from"), &d.join("lib")).unwrap();
        assert_eq!(std::fs::read(d.join("lib").join("validator")).unwrap(), b"new");
        assert!(!d.join("lib").join("leftover").exists(), "the old folder is gone whole");
        assert!(!d.join("lib.new").exists());
        // Into a place that has none yet.
        copy_tree(&log, &d.join("from"), &d.join("fresh")).unwrap();
        assert_eq!(std::fs::read(d.join("fresh").join("validator")).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_copy_syncs_files_then_folders_then_the_new_name() {
        let d = std::env::temp_dir().join(format!("validator-linux-copy-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (from, to, staged) = (d.join("from"), d.join("lib"), d.join("lib.new"));
        std::fs::create_dir_all(from.join("bin")).unwrap();
        std::fs::write(from.join("bin/validator"), b"new").unwrap();
        std::os::unix::fs::symlink("bin/validator", from.join("validator")).unwrap();
        let log = super::super::Log::new(None);
        let mut synced = Vec::new();
        copy_tree_with_sync(&log, &from, &to, |path| {
            assert_eq!(to.exists(), path == d);
            synced.push(path.to_owned());
            Ok(())
        })
        .unwrap();
        assert_eq!(synced, [staged.join("bin/validator"), staged.join("bin"), staged, d.clone()]);
        assert_eq!(std::fs::read(to.join("validator")).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_failed_sync_reports_failure_and_keeps_the_previous_copy() {
        let d = std::env::temp_dir().join(format!("validator-linux-copy-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (from, to, staged) = (d.join("from"), d.join("lib"), d.join("lib.new"));
        std::fs::create_dir_all(&from).unwrap();
        std::fs::write(from.join("validator"), b"new").unwrap();
        std::fs::create_dir_all(&to).unwrap();
        std::fs::write(to.join("validator"), b"old").unwrap();
        let log = super::super::Log::new(None);
        for fail in [staged.join("validator"), staged.clone(), d.clone()] {
            let error = copy_tree_with_sync(&log, &from, &to, |path| {
                if path == fail {
                    return Err(std::io::Error::other("test sync failure"));
                }
                Ok(())
            })
            .unwrap_err();
            assert!(error.contains("test sync failure"));
            if fail == d {
                assert_eq!(std::fs::read(to.join("validator")).unwrap(), b"new");
                let previous = if staged.exists() { staged.clone() } else { d.join("lib.old") };
                assert_eq!(std::fs::read(previous.join("validator")).unwrap(), b"old");
            } else {
                assert_eq!(std::fs::read(to.join("validator")).unwrap(), b"old");
                assert!(!staged.exists());
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The way back keeps the folder and the .deb's units, records them
    /// last, and isn't made again from a folder dpkg left half unpacked.
    /// Going back puts the units back as they were; one the newer release
    /// added stays.
    #[test]
    fn the_way_back_keeps_the_units_and_isnt_copied_twice() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("validator-linux-keep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (lib, units, kept) = (d.join("lib"), d.join("units"), d.join("kept"));
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::create_dir_all(&units).unwrap();
        std::fs::write(lib.join("validator"), b"A").unwrap();
        for (n, text) in [
            ("6529-validator.service", "ExecStart=A"),
            ("6529-validator-update.service", "ExecStart=A update"),
            ("6529-validator-update.timer", "OnCalendar=A"),
            ("another.service", "not ours"),
        ] {
            std::fs::write(units.join(n), text).unwrap();
        }
        let log = super::super::Log::new(None);
        let (boot, other) = ("0f6e8c2a-1d3b-4c5d-9e7f-a1b2c3d4e5f6", "11111111-2222-3333-4444-555555555555");
        let run = format!("{boot} 150");
        keep(&log, &kept, (&lib, &units), "A", "inactive", Some(&run)).unwrap();
        assert_eq!(kept_version(&kept).as_deref(), Some("A"));
        assert_eq!(kept_service(&kept).as_deref(), Some("inactive"), "the service's state before the install");
        assert_eq!(
            kept_units(&kept).unwrap(),
            vec!["6529-validator-update.service", "6529-validator-update.timer", "6529-validator.service"]
        );
        assert!(!kept.join("units").join("another.service").exists());
        // dpkg cut short half way, and the run tried again: the copy of A
        // stays A's.
        std::fs::write(lib.join("validator"), b"half of B").unwrap();
        keep(&log, &kept, (&lib, &units), "A", "active", Some(&run)).unwrap();
        assert_eq!(std::fs::read(kept.join("lib").join("validator")).unwrap(), b"A");
        assert_eq!(kept_service(&kept).as_deref(), Some("inactive"), "not the state the cut-short dpkg left");
        // systemd loaded the unit again meanwhile (0): the same attempt.
        keep(&log, &kept, (&lib, &units), "A", "active", Some(&format!("{boot} 0"))).unwrap();
        assert_eq!(kept_service(&kept).as_deref(), Some("inactive"));
        // A later attempt, the validator started since (or another boot):
        // its own state, with the copy kept as it is.
        keep(&log, &kept, (&lib, &units), "A", "active", Some(&format!("{boot} 900"))).unwrap();
        assert_eq!(kept_service(&kept).as_deref(), Some("active"));
        keep(&log, &kept, (&lib, &units), "A", "inactive", Some(&format!("{other} 900"))).unwrap();
        assert_eq!(kept_service(&kept).as_deref(), Some("inactive"));
        assert_eq!(std::fs::read(kept.join("lib").join("validator")).unwrap(), b"A");
        assert_eq!(kept_units(&kept).unwrap().len(), 3, "the units' names stay");
        // B installed; going back puts A's units back.
        std::fs::write(units.join("6529-validator.service"), "ExecStart=B --new-flag").unwrap();
        std::fs::write(units.join("6529-validator-launcher.service"), "B's own").unwrap();
        put_units_back(&log, &kept.join("units"), &kept_units(&kept).unwrap(), &units).unwrap();
        assert_eq!(std::fs::read_to_string(units.join("6529-validator.service")).unwrap(), "ExecStart=A");
        let mode = std::fs::metadata(units.join("6529-validator.service")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
        assert!(units.join("6529-validator-launcher.service").exists(), "a unit the newer release added stays");
        assert!(!std::fs::read_dir(&units)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with('.')));
        // The next release over B: kept again, from B.
        std::fs::write(lib.join("validator"), b"B").unwrap();
        keep(&log, &kept, (&lib, &units), "B", "active", Some(&run)).unwrap();
        assert_eq!(std::fs::read(kept.join("lib").join("validator")).unwrap(), b"B");
        assert_eq!(kept_version(&kept).as_deref(), Some("B"));
        // A copy that fails leaves no record, and no copy.
        keep(&log, &kept, (&d.join("missing"), &units), "C", "active", None).unwrap_err();
        assert_eq!(kept_version(&kept), None);
        assert!(!kept.join("lib").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// config.toml put back as root does: never through a link planted at
    /// its name (the link itself goes), with the owner and mode kept.
    #[test]
    fn config_is_put_back_over_a_link_never_through_it() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("validator-linux-config-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("data")).unwrap();
        std::fs::write(d.join("elsewhere"), b"not the validator's").unwrap();
        std::os::unix::fs::symlink(d.join("elsewhere"), d.join("data").join("config.toml")).unwrap();
        write_in(&d.join("data"), "config.toml", b"[update]\nauto = false\n", Some((0, 0, 0o640))).unwrap();
        let meta = std::fs::symlink_metadata(d.join("data").join("config.toml")).unwrap();
        assert!(meta.file_type().is_file(), "a file, not the link");
        assert_eq!(meta.permissions().mode() & 0o777, 0o640);
        assert_eq!(std::fs::read(d.join("data").join("config.toml")).unwrap(), b"[update]\nauto = false\n");
        assert_eq!(std::fs::read(d.join("elsewhere")).unwrap(), b"not the validator's", "the link's target untouched");
        // A folder that is a link: refused.
        std::os::unix::fs::symlink(d.join("data"), d.join("data-link")).unwrap();
        assert!(write_in(&d.join("data-link"), "config.toml", b"x", None).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_package_must_match_the_release_and_processor() {
        use node_api::install::DebArch;
        let amd = Install::Deb(DebArch::Amd64);
        let fields = "Package: 6529-validator\nArchitecture: amd64\nVersion: 1:0.31.18\n";
        assert!(deb_matches(amd, "0.31.18", fields));
        assert!(deb_matches(amd, "0.1.0-rc.20", &fields.replace("0.31.18", "0.1.0~rc.20")));
        assert!(!deb_matches(amd, "0.31.17", fields));
        assert!(!deb_matches(Install::Deb(DebArch::Arm64), "0.31.18", fields));
        assert!(!deb_matches(amd, "0.31.18", &fields.replace("6529-validator", "other")));
        assert!(!deb_matches(amd, "0.31.18", &fields.repeat(2)));
    }

    // Use the real field output, without installing either architecture.
    #[test]
    fn the_updater_reads_both_processors_from_their_deb_files() {
        use node_api::install::DebArch;
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("validator-linux-deb-fields-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let tree = d.join("tree");
        let control = tree.join("DEBIAN");
        std::fs::create_dir_all(&control).unwrap();
        std::fs::set_permissions(&control, std::fs::Permissions::from_mode(0o755)).unwrap();
        let system = |cpu| Linux { install: Install::Deb(cpu), held: std::sync::Mutex::new(None) };
        for (arch, cpu, other) in [("amd64", DebArch::Amd64, DebArch::Arm64), ("arm64", DebArch::Arm64, DebArch::Amd64)]
        {
            let deb = d.join(format!("6529-validator_0.31.18_{arch}.deb"));
            let fields = control_of(STANZA).unwrap().replace("amd64", arch).replace("0.1.0", "1:0.31.18");
            std::fs::write(control.join("control"), fields).unwrap();
            let made = Command::new("dpkg-deb").arg("--build").arg(&tree).arg(&deb).output().unwrap();
            assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
            assert_eq!(system(cpu).check_release(&deb, "0.31.18"), Ok(()));
            assert!(system(other).check_release(&deb, "0.31.18").is_err());
            assert!(system(cpu).check_release(&deb, "0.31.19").is_err());
        }
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn only_package_lock_contention_counts_as_a_lock_refusal() {
        let busy = "dpkg: error: dpkg database lock was locked by /usr/bin/apt process with pid 23";
        assert!(lock_refused(&format!("{busy}\nNote: removing the lock file is always wrong.\n")));
        assert!(lock_refused("dpkg: error: dpkg frontend is locked by another process"));
        assert!(!lock_refused("dpkg: error: unable to open lock file: Permission denied"));
        assert!(!lock_refused("dpkg: error: cannot read archive block"));
        assert!(!lock_refused("dpkg: error: dpkg frontend lock was locked by another process with pid unknown"));
        assert!(!lock_refused(&format!("{busy}\ndpkg: error: cannot read archive")));
    }

    #[test]
    fn an_open_file_description_can_hold_either_package_lock() {
        for lock in ["frontend", "database"] {
            let prefix = format!("dpkg: error: dpkg {lock} lock was locked by ");
            for holder in ["another", "<unknown>"] {
                let busy = format!("{prefix}{holder} process with pid -1");
                assert!(lock_refused(&busy));
                assert!(!lock_refused(&format!("{busy}\ndpkg: error: cannot read archive")));
                assert!(!lock_refused(&format!("{prefix}{holder} process with pid -2")));
                assert!(!lock_refused(&format!("{prefix}{holder} process with pid 0")));
            }
            assert!(!lock_refused(&format!("{prefix}apt process with pid -1")));
        }
    }

    /// Other packages whose install didn't finish, as dpkg --configure -a
    /// finishes them; and this release installed whatever dpkg said of
    /// others.
    #[test]
    fn other_packages_that_didnt_finish_and_this_one_installed_are_told_apart() {
        assert!(unconfigured_others("").is_empty());
        let fine = "ii  libc6:amd64\nun  nothing\nrc  removed\nii  6529-validator\n";
        assert!(unconfigured_others(fine).is_empty());
        let ours = "iU  6529-validator\niF  6529-validator\n";
        assert!(unconfigured_others(ours).is_empty(), "this package's next dpkg -i finishes it");
        let others = "ii  libc6:amd64\niU  libfoo1:amd64\niF  nvidia-dkms\niW  a-trigger\nit  b-trigger\n";
        assert_eq!(unconfigured_others(others), vec!["libfoo1", "nvidia-dkms", "a-trigger", "b-trigger"]);
        // Half installed, or to be installed again: dpkg --configure -a
        // doesn't finish those, so they don't block.
        assert!(
            unconfigured_others("iH  half\niUR unpacked-to-reinstall\niFR half-configured-to-reinstall\n").is_empty()
        );
        assert!(UNFINISHED.contains("sudo dpkg --configure -a"));
        // The .deb's Version, as dpkg-deb reads it from the copy: Cargo's,
        // the same for every release candidate up to rc.19; from rc.20 the
        // release's, with an epoch (installers.py deb_version).
        assert!(is_landed("ii |0.1.0", "0.1.0"));
        assert!(is_landed("ii |1:0.1.0~rc.20\n", "1:0.1.0~rc.20"));
        assert!(!is_landed("ii |0.1.0", "1:0.1.0~rc.20"), "rc.19's version is not rc.20's");
        assert!(is_landed("ii |0.1.0\n", "0.1.0"));
        assert!(is_landed("hi |0.1.0", "0.1.0"), "held by the holder");
        // systemctl stop, against a service that failed or runs.
        assert!(holder_stop("ActiveState=inactive\nSubState=dead\nResult=success\n"));
        assert!(!holder_stop("ActiveState=failed\nSubState=failed\nResult=exit-code\n"));
        assert!(!holder_stop("ActiveState=active\nSubState=running\nResult=success\n"));
        assert!(!holder_stop(""));
        // dpkg's words: only dependencies not configured yet are the
        // computer's.
        let waits = |reason: &str| {
            format!(
                "Selecting previously unselected package.\n\
                 dpkg: dependency problems prevent configuration of 6529-validator:\n \
                 6529-validator depends on libc6 (>= 2.35); however:\n  {reason}\n\n\
                 dpkg: error processing package 6529-validator (--install):\n \
                 dependency problems - leaving unconfigured\n"
            )
        };
        assert!(waits_for_unconfigured(&waits("Package libc6:amd64 is not configured yet.")));
        assert!(waits_for_unconfigured(&waits("Package libc6:amd64 awaits trigger processing.")));
        assert!(!waits_for_unconfigured(&waits("Version of libc6:amd64 on system is 2.31-0ubuntu9.16.")));
        assert!(!waits_for_unconfigured(&waits("Package libc6 is not installed.")));
        assert!(!waits_for_unconfigured("dpkg: error processing archive x.deb (--install):\n"));
        // Only dpkg's own refusal for the lock.
        assert!(lock_refused("dpkg: error: dpkg frontend lock was locked by another process with pid 7\n"));
        assert!(lock_refused("dpkg: error: dpkg status database is locked by another process\n"));
        assert!(!lock_refused("Preparing to unpack x.deb ...\nsomething: locked by another process\n"));
        assert!(!is_landed("iiR|0.1.0", "0.1.0"), "to be installed again");
        assert!(!is_landed("iF |0.1.0", "0.1.0"), "unpacked, not configured");
        assert!(!is_landed("iU |0.1.0", "0.1.0"));
        assert!(!is_landed("ii |0.0.9", "0.1.0"), "another version");
        assert!(!is_landed("", "0.1.0"));
    }

    /// What `dpkg-query --status` gives of the installed package.
    const STANZA: &str = "Package: 6529-validator\n\
                          Status: install ok installed\n\
                          Priority: optional\n\
                          Section: net\n\
                          Installed-Size: 8\n\
                          Maintainer: Test <test@example.invalid>\n\
                          Architecture: amd64\n\
                          Version: 0.1.0\n\
                          Depends: adduser, libc6 (>= 2.35)\n\
                          Conffiles:\n /etc/6529-validator.conf 0123456789abcdef0123456789abcdef\n\
                          Description: test package\n \
                          a second line\n \
                          .\n \
                          a third\n";

    /// A computer with the package installed under `d/root`, on a merged
    /// /usr (`lib` a link to `usr/lib`), and dpkg's records of it in
    /// `d/info`: its list, its MD5 sums and its scripts.
    fn installed_package(d: &Path) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let (root, info) = (d.join("root"), d.join("info"));
        let lib = root.join("usr/lib/6529-validator");
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::create_dir_all(root.join("usr/lib/systemd/system")).unwrap();
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        std::fs::create_dir_all(&info).unwrap();
        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
        std::fs::write(lib.join("validator"), b"the program of A").unwrap();
        std::fs::set_permissions(lib.join("validator"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(lib.join("release.json"), b"{\"version\":\"A\"}").unwrap();
        std::fs::write(root.join("usr/lib/systemd/system/6529-validator.service"), b"ExecStart=A").unwrap();
        // Match dpkg's installed modes even when the test runner uses a different umask.
        for file in [lib.join("release.json"), root.join("usr/lib/systemd/system/6529-validator.service")] {
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        for folder in
            ["usr", "usr/bin", "usr/lib", "usr/lib/6529-validator", "usr/lib/systemd", "usr/lib/systemd/system"]
        {
            std::fs::set_permissions(root.join(folder), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::os::unix::fs::symlink("../lib/6529-validator/validator", root.join("usr/bin/validator")).unwrap();
        let list = "/.\n/usr\n/usr/bin\n/usr/bin/validator\n/usr/lib\n/usr/lib/6529-validator\n\
                    /usr/lib/6529-validator/release.json\n/usr/lib/6529-validator/validator\n/lib\n/lib/systemd\n\
                    /lib/systemd/system\n/lib/systemd/system/6529-validator.service\n";
        std::fs::write(info.join("6529-validator.list"), list).unwrap();
        let sums = Command::new("md5sum")
            .current_dir(&root)
            .args(["usr/lib/6529-validator/release.json", "usr/lib/6529-validator/validator"])
            .arg("lib/systemd/system/6529-validator.service")
            .output()
            .unwrap();
        assert!(sums.status.success());
        std::fs::write(info.join("6529-validator.md5sums"), sums.stdout).unwrap();
        for s in ["postinst", "prerm", "postrm"] {
            std::fs::write(info.join(format!("6529-validator.{s}")), format!("#!/bin/sh\n# A's {s}\nexit 0\n"))
                .unwrap();
        }
        (root, info)
    }

    /// The package installed under `root`, as dpkg's records in `info`
    /// and `stanza` give it, with dpkg's `filters`; no kept copy to link.
    fn src<'a>(root: &'a Path, info: &'a Path, filters: &'a [(bool, String)], stanza: &'a str) -> PackageSource<'a> {
        PackageSource { root, info, filters, stanza, lib_copy: None }
    }

    fn dpkg_deb(args: &[&str], deb: &Path) -> String {
        let out = Command::new("dpkg-deb").args(args).arg(deb).env("LC_ALL", "C").output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// dpkg's database fields stay out of the control file; the package's
    /// own fields, with the description's lines, stay as they are.
    #[test]
    fn dpkgs_record_of_the_package_reads_as_its_control_file() {
        let c = control_of(STANZA).unwrap();
        assert!(!c.contains("Status:") && !c.contains("Conffiles:") && !c.contains("/etc/6529-validator.conf"));
        assert!(c.starts_with("Package: 6529-validator\nPriority: optional\n"), "{c}");
        assert!(c.contains("\nVersion: 0.1.0\nDepends: adduser, libc6 (>= 2.35)\n"), "{c}");
        assert!(c.ends_with("Description: test package\n a second line\n .\n a third\n"), "{c}");
        assert_eq!(control_of("Package: 6529-validator\nStatus: install ok installed\n"), None, "no version");
        assert_eq!(control_of(""), None);
    }

    /// The rc.14 review: going back put the files back and left dpkg
    /// naming the newer release, unpacked or half configured. Before an
    /// install, the updater keeps a .deb of the release installed, made
    /// from dpkg's own records and checked against its MD5 sums, so going
    /// back is dpkg's own install of it.
    #[test]
    fn the_package_is_kept_as_dpkg_installed_it() {
        let d = std::env::temp_dir().join(format!("validator-linux-repack-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (root, info) = installed_package(&d);
        let kept = d.join("kept");
        std::fs::create_dir_all(&kept).unwrap();
        let log = super::super::Log::new(None);
        repack(&log, &kept.join(KEPT_DEB), &src(&root, &info, &[], STANZA), "A").unwrap();
        let deb = kept_deb(&kept, "A").expect("the .deb of A is kept");
        assert_eq!(deb, kept.join(KEPT_DEB).join(DEB_FILE));
        assert!(kept_deb(&kept, "B").is_none(), "only for the release it was made of");
        assert!(!kept.join("deb.new").exists());
        let fields = dpkg_deb(&["-f"], &deb);
        assert!(fields.contains("Package: 6529-validator\n") && fields.contains("Version: 0.1.0\n"), "{fields}");
        assert!(!fields.contains("Status"), "{fields}");
        let files = dpkg_deb(&["-c"], &deb);
        let line = |path: &str| files.lines().find(|l| l.ends_with(path)).unwrap_or_else(|| panic!("{path}: {files}"));
        assert!(line(" ./usr/lib/6529-validator/validator").starts_with("-rwxr-xr-x root/root"));
        assert!(line(" ./usr/lib/6529-validator/release.json").starts_with("-rw-r--r-- root/root"));
        assert!(line(" ./usr/bin/validator -> ../lib/6529-validator/validator").starts_with("lrwxrwxrwx root/root"));
        // A folder dpkg lists stays a folder, as the package has it, even
        // where this computer has a link (a merged /usr).
        assert!(line(" ./lib/").starts_with("drwxr-xr-x root/root"), "{files}");
        assert!(line(" ./lib/systemd/system/6529-validator.service").starts_with("-rw-r--r-- root/root"));
        let postinst = Command::new("dpkg-deb").args(["-I"]).arg(&deb).arg("postinst").output().unwrap();
        assert_eq!(String::from_utf8_lossy(&postinst.stdout), "#!/bin/sh\n# A's postinst\nexit 0\n");
        // The kept .deb changed since: not used.
        let mut bytes = std::fs::read(&deb).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&deb, &bytes).unwrap();
        assert!(kept_deb(&kept, "A").is_none(), "a changed .deb isn't the one kept");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A file that differs from dpkg's MD5 sums (one the earlier way back
    /// put back, or a damaged disk), or one gone, and no .deb is made: it
    /// wouldn't be the package dpkg installed.
    #[test]
    fn a_package_whose_files_differ_from_dpkgs_record_isnt_kept() {
        let d = std::env::temp_dir().join(format!("validator-linux-repack-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (root, info) = installed_package(&d);
        let kept = d.join("kept");
        std::fs::create_dir_all(&kept).unwrap();
        let log = super::super::Log::new(None);
        std::fs::write(root.join("usr/lib/6529-validator/release.json"), b"{\"version\":\"B\"}").unwrap();
        let e = repack(&log, &kept.join(KEPT_DEB), &src(&root, &info, &[], STANZA), "A").unwrap_err();
        assert_eq!(e, "its files differ from dpkg's record of them: usr/lib/6529-validator/release.json");
        assert!(kept_deb(&kept, "A").is_none());
        assert!(!kept.join("deb.new").exists(), "nothing half made is left");
        std::fs::remove_file(root.join("usr/lib/6529-validator/release.json")).unwrap();
        let e = repack(&log, &kept.join(KEPT_DEB), &src(&root, &info, &[], STANZA), "A").unwrap_err();
        assert!(e.starts_with("/usr/lib/6529-validator/release.json can't be read"), "{e}");
        // Gone, and not one dpkg's filters leave out: still no .deb.
        let docs = [(false, "/usr/share/doc/*".to_string())];
        let e = repack(&log, &kept.join(KEPT_DEB), &src(&root, &info, &docs, STANZA), "A").unwrap_err();
        assert!(e.starts_with("/usr/lib/6529-validator/release.json can't be read"), "{e}");
        let none = |_: &str| false;
        let s = d.join("s");
        assert!(stage("relative/path\n", (&root, &s), &none, None).is_err(), "dpkg lists absolute paths only");
        assert!(stage("/../etc/passwd\n", (&root, &s), &none, None).is_err(), "nothing outside the package");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// dpkg itself, in a throwaway root (`--root`, as this user), so the
    /// computer's own packages are never touched: whether it succeeded,
    /// and its words.
    fn dpkg_in(root: &Path, args: &[&str]) -> (bool, String) {
        let out = Command::new("dpkg")
            .arg(format!("--root={}", root.display()))
            .args(["--force-not-root", "--force-script-chrootless", "--log=/dev/null"])
            .args(args)
            .env("LC_ALL", "C")
            .output()
            .unwrap();
        (
            out.status.success(),
            format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
        )
    }

    /// A release's .deb, as the release builds it in miniature: its
    /// program `program`, its unit, the link in /usr/bin, `depends`, and
    /// maintainer scripts with the bodies `scripts` gives (else `exit 0`).
    /// Its Version is 0.1.0, as every .deb up to rc.19 said.
    fn release_deb(d: &Path, name: &str, program: &str, depends: &str, scripts: &[(&str, &str)]) -> PathBuf {
        release_deb_at(d, name, "0.1.0", program, depends, scripts)
    }

    /// [`release_deb`] with the package Version `version`.
    fn release_deb_at(
        d: &Path,
        name: &str,
        version: &str,
        program: &str,
        depends: &str,
        scripts: &[(&str, &str)],
    ) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let tree = d.join(format!("tree-{name}"));
        let lib = tree.join("usr/lib/6529-validator");
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::create_dir_all(tree.join("lib/systemd/system")).unwrap();
        std::fs::create_dir_all(tree.join("usr/bin")).unwrap();
        std::fs::create_dir_all(tree.join("DEBIAN")).unwrap();
        std::fs::write(lib.join("validator"), program).unwrap();
        std::fs::set_permissions(lib.join("validator"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(tree.join("lib/systemd/system/6529-validator.service"), format!("ExecStart={program}\n"))
            .unwrap();
        std::os::unix::fs::symlink("../lib/6529-validator/validator", tree.join("usr/bin/validator")).unwrap();
        let depends = if depends.is_empty() { String::new() } else { format!("Depends: {depends}\n") };
        let control = format!(
            "Package: 6529-validator\nVersion: {version}\nArchitecture: all\nMaintainer: Test <test@example.invalid>\n\
             {depends}Description: test release {name}\n a second line\n"
        );
        std::fs::write(tree.join("DEBIAN/control"), control).unwrap();
        let sums = Command::new("md5sum")
            .current_dir(&tree)
            .args(["usr/lib/6529-validator/validator", "lib/systemd/system/6529-validator.service"])
            .output()
            .unwrap();
        std::fs::write(tree.join("DEBIAN/md5sums"), sums.stdout).unwrap();
        for s in ["preinst", "postinst", "prerm"] {
            let body = scripts.iter().find(|(n, _)| *n == s).map_or("exit 0", |(_, b)| *b);
            std::fs::write(tree.join("DEBIAN").join(s), format!("#!/bin/sh\n# {name}'s {s}\n{body}\n")).unwrap();
            std::fs::set_permissions(tree.join("DEBIAN").join(s), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        for dir in ["", "DEBIAN", "usr", "usr/lib", "usr/lib/6529-validator", "usr/bin", "lib", "lib/systemd"] {
            std::fs::set_permissions(tree.join(dir), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let deb = d.join(format!("{name}.deb"));
        let built =
            Command::new("dpkg-deb").args(["--root-owner-group", "--build"]).arg(&tree).arg(&deb).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        deb
    }

    /// rc.20's package versions, end to end with dpkg. Every .deb up to
    /// rc.19 said Version 0.1.0; from rc.20 it is the release's,
    /// 1:0.1.0~rc.N (packaging/scripts/installers.py, deb_version). The
    /// updater's `dpkg -i` of rc.20's over rc.19's is an upgrade it sees
    /// land (is_landed, against the Version dpkg-deb reads from the .deb),
    /// and so is rc.21's over rc.20's. Going back with the kept .deb, made
    /// from dpkg's record and so at that record's Version, installs the
    /// lower version: dpkg takes the downgrade, from 1:0.1.0~rc.21 to
    /// 1:0.1.0~rc.20, and below the epoch to rc.19's 0.1.0.
    #[test]
    fn the_releases_package_versions_go_up_and_back_with_dpkg() {
        if Command::new("dpkg").arg("--version").output().is_err() {
            eprintln!("no dpkg here");
            return;
        }
        let d = std::env::temp_dir().join(format!("validator-linux-dpkg-versions-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let root = d.join("root");
        let admin = root.join("var/lib/dpkg");
        std::fs::create_dir_all(admin.join("info")).unwrap();
        std::fs::create_dir_all(admin.join("updates")).unwrap();
        std::fs::write(admin.join("status"), "").unwrap();
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
        let installed = || {
            let out = Command::new("dpkg-query")
                .arg(format!("--admindir={}", admin.display()))
                .args(["-W", "-f=${db:Status-Abbrev}|${Version}", PACKAGE])
                .env("LC_ALL", "C")
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        // The kept .deb of the release installed, as the updater keeps it
        // just before an install.
        let keep = |name: &str| {
            let stanza = Command::new("dpkg-query")
                .arg(format!("--admindir={}", admin.display()))
                .args(["--status", PACKAGE])
                .output()
                .unwrap();
            let stanza = String::from_utf8_lossy(&stanza.stdout).into_owned();
            let kept = d.join(format!("kept-{name}"));
            std::fs::create_dir_all(&kept).unwrap();
            let log = super::super::Log::new(None);
            repack(&log, &kept.join(KEPT_DEB), &src(&root, &admin.join("info"), &[], &stanza), name).unwrap();
            kept_deb(&kept, name).unwrap()
        };
        let install = |deb: &Path| {
            let (ok, words) = dpkg_in(&root, &["--install", &deb.display().to_string()]);
            assert!(ok, "{}: {words}", deb.display());
        };
        let back = |deb: &Path| {
            for step in back_args(deb) {
                let (ok, words) = dpkg_in(&root, &step.iter().map(String::as_str).collect::<Vec<_>>());
                assert!(ok, "{step:?}: {words}");
            }
        };
        let program = || std::fs::read_to_string(root.join("usr/lib/6529-validator/validator")).unwrap();
        let rc19 = release_deb_at(&d, "rc19", "0.1.0", "the program of rc.19", "", &[]);
        let rc20 = release_deb_at(&d, "rc20", "1:0.1.0~rc.20", "the program of rc.20", "", &[]);
        let rc21 = release_deb_at(&d, "rc21", "1:0.1.0~rc.21", "the program of rc.21", "", &[]);
        assert_eq!(deb_version(&rc20).as_deref(), Some("1:0.1.0~rc.20"), "dpkg-deb reads the epoch");
        install(&rc19);
        assert!(is_landed(&installed(), "0.1.0"), "{}", installed());
        let kept19 = keep("rc19");
        install(&rc20);
        assert!(is_landed(&installed(), "1:0.1.0~rc.20"), "rc.20 over rc.19's 0.1.0: {}", installed());
        assert_eq!(program(), "the program of rc.20");
        let kept20 = keep("rc20");
        install(&rc21);
        assert!(is_landed(&installed(), "1:0.1.0~rc.21"), "{}", installed());
        assert_eq!(program(), "the program of rc.21");
        back(&kept20);
        assert!(is_landed(&installed(), "1:0.1.0~rc.20"), "back to rc.20: {}", installed());
        assert_eq!(program(), "the program of rc.20");
        back(&kept19);
        assert!(is_landed(&installed(), "0.1.0"), "back below the epoch to rc.19: {}", installed());
        assert_eq!(program(), "the program of rc.19");
        let (ok, words) = dpkg_in(&root, &["--verify", PACKAGE]);
        assert!(ok && words.trim().is_empty(), "the files are dpkg's record of rc.19: {words}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The rc.14 review, end to end with dpkg: a newer release whose
    /// install stops half way (a dependency this computer lacks, or a
    /// postinst that fails) leaves dpkg's record unfinished. Going back
    /// with the .deb kept of the release before (dpkg --unpack, then
    /// --configure, as the updater does) leaves that release installed,
    /// its files as dpkg's record has them, on a merged /usr too.
    #[test]
    fn going_back_with_the_kept_deb_leaves_dpkgs_record_whole() {
        if Command::new("dpkg").arg("--version").output().is_err() {
            eprintln!("no dpkg here");
            return;
        }
        for (case, depends, postinst_exit) in [("unpacked", "6529-no-such-package", 0), ("half configured", "", 1)] {
            let d = std::env::temp_dir().join(format!("validator-linux-dpkg-{}-{}", std::process::id(), postinst_exit));
            let postinst = format!("exit {postinst_exit}");
            let _ = std::fs::remove_dir_all(&d);
            let root = d.join("root");
            let admin = root.join("var/lib/dpkg");
            std::fs::create_dir_all(admin.join("info")).unwrap();
            std::fs::create_dir_all(admin.join("updates")).unwrap();
            std::fs::write(admin.join("status"), "").unwrap();
            std::fs::create_dir_all(root.join("usr/lib")).unwrap();
            std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
            let status = || {
                let out = Command::new("dpkg-query")
                    .arg(format!("--admindir={}", admin.display()))
                    .args(["-W", "-f=${db:Status-Abbrev}", PACKAGE])
                    .output()
                    .unwrap();
                String::from_utf8_lossy(&out.stdout).into_owned()
            };
            let a = release_deb(&d, "A", "the program of A", "", &[]);
            let (ok, words) = dpkg_in(&root, &["--install", &a.display().to_string()]);
            assert!(ok && package_installed(&status()), "{case}: {words}");
            // Before B installs: the .deb of A, from dpkg's record of it.
            let stanza = Command::new("dpkg-query")
                .arg(format!("--admindir={}", admin.display()))
                .args(["--status", PACKAGE])
                .output()
                .unwrap();
            let kept = d.join("kept");
            std::fs::create_dir_all(&kept).unwrap();
            let log = super::super::Log::new(None);
            let info = admin.join("info");
            let stanza = String::from_utf8_lossy(&stanza.stdout).into_owned();
            repack(&log, &kept.join(KEPT_DEB), &src(&root, &info, &[], &stanza), "A").unwrap();
            let b = release_deb(&d, "B", "the program of B", depends, &[("postinst", &postinst)]);
            let (ok, words) = dpkg_in(&root, &["--install", &b.display().to_string()]);
            assert!(!ok, "{case}: {words}");
            assert!(package_unfinished(&status()), "{case}: {} {words}", status());
            assert_eq!(std::fs::read(root.join("usr/lib/6529-validator/validator")).unwrap(), b"the program of B");
            // Going back: the updater's two dpkg steps, as it gives them.
            for step in back_args(&kept_deb(&kept, "A").unwrap()) {
                let (ok, words) = dpkg_in(&root, &step.iter().map(String::as_str).collect::<Vec<_>>());
                assert!(ok, "{case}: {step:?}: {words}");
            }
            assert!(package_installed(&status()), "{case}: {}", status());
            assert!(!package_unfinished(&status()));
            let (ok, words) = dpkg_in(&root, &["--verify", PACKAGE]);
            assert!(ok && words.trim().is_empty(), "{case}: the files are dpkg's record of A: {words}");
            assert_eq!(std::fs::read(root.join("usr/lib/6529-validator/validator")).unwrap(), b"the program of A");
            assert_eq!(
                std::fs::read_to_string(root.join("usr/lib/systemd/system/6529-validator.service")).unwrap(),
                "ExecStart=the program of A\n"
            );
            assert!(std::fs::symlink_metadata(root.join("lib")).unwrap().file_type().is_symlink(), "/lib stays a link");
            let info = std::fs::read_to_string(admin.join("info").join(format!("{PACKAGE}.postinst"))).unwrap();
            assert!(info.contains("# A's postinst"), "dpkg runs A's scripts from now on: {info}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// The review of this change: Docker's Ubuntu and minimized cloud
    /// images tell dpkg to leave out most of /usr/share/doc. dpkg still
    /// lists those files and keeps their MD5 sums. They stay out of the
    /// kept .deb, so one is kept there too; a file gone that the filters
    /// don't leave out still stops it.
    #[test]
    fn files_dpkgs_filters_left_out_stay_out_of_the_kept_deb() {
        // Ubuntu's minimized images, in part, with dpkg's two spellings.
        let filters = dpkg_filters_of(
            "# Drop all man pages\npath-exclude=/usr/share/man/*\n\n\
             path-exclude /usr/share/doc/*\n--path-include=\"/usr/share/doc/*/copyright\"\nforce-unsafe-io\n",
        );
        assert_eq!(
            filters,
            vec![
                (false, "/usr/share/man/*".to_string()),
                (false, "/usr/share/doc/*".to_string()),
                (true, "/usr/share/doc/*/copyright".to_string())
            ]
        );
        assert!(left_out_by(&filters, "/usr/share/doc/6529-validator/README.txt"));
        assert!(!left_out_by(&filters, "/usr/share/doc/6529-validator/copyright"), "the last filter that matches says");
        assert!(!left_out_by(&filters, "/usr/lib/6529-validator/validator"));
        assert!(!left_out_by(&[], "/usr/share/doc/x"));
        // fnmatch without flags: `*` crosses `/`; sets, ranges, escapes.
        let g = |p: &str, t: &str| glob(&p.chars().collect::<Vec<_>>(), &t.chars().collect::<Vec<_>>());
        assert!(g("/usr/share/doc/*", "/usr/share/doc/a/b/c") && g("/a/?", "/a/b") && !g("/a/?", "/a/bc"));
        assert!(
            g("/l/[a-c]x", "/l/bx") && !g("/l/[!a-c]x", "/l/bx") && g("/l/[^a-c]x", "/l/dx") && g("/l/[]]", "/l/]")
        );
        assert!(g("/a\\*", "/a*") && !g("/a\\*", "/ab") && g("/a/[", "/a/[") && g("**", ""));

        let d = std::env::temp_dir().join(format!("validator-linux-repack-filters-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (root, info) = installed_package(&d);
        // dpkg listed the guide and kept its MD5 sum, and left it out.
        let list = std::fs::read_to_string(info.join("6529-validator.list")).unwrap();
        let docs =
            "/usr/share\n/usr/share/doc\n/usr/share/doc/6529-validator\n/usr/share/doc/6529-validator/README.txt\n";
        std::fs::write(info.join("6529-validator.list"), format!("{list}{docs}")).unwrap();
        let sums = std::fs::read_to_string(info.join("6529-validator.md5sums")).unwrap();
        let readme = "0123456789abcdef0123456789abcdef  usr/share/doc/6529-validator/README.txt\n";
        std::fs::write(info.join("6529-validator.md5sums"), format!("{sums}{readme}")).unwrap();
        let kept = d.join("kept");
        std::fs::create_dir_all(&kept).unwrap();
        let log = super::super::Log::new(None);
        let e = repack(&log, &kept.join(KEPT_DEB), &src(&root, &info, &[], STANZA), "A").unwrap_err();
        assert!(e.starts_with("/usr/share/doc/6529-validator/README.txt can't be read"), "no filter: {e}");
        repack(&log, &kept.join(KEPT_DEB), &src(&root, &info, &filters, STANZA), "A").unwrap();
        let deb = kept_deb(&kept, "A").expect("kept, without the guide dpkg left out");
        let files = dpkg_deb(&["-c"], &deb);
        assert!(!files.contains("README.txt") && files.contains(" ./usr/share/doc/6529-validator/\n"), "{files}");
        let sums = Command::new("dpkg-deb").args(["-I"]).arg(&deb).arg("md5sums").output().unwrap();
        let sums = String::from_utf8_lossy(&sums.stdout);
        assert!(!sums.contains("README.txt") && sums.contains("usr/lib/6529-validator/validator"), "{sums}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The record of an upgrade counts only in the boot it was written in,
    /// and until the validator starts again, as the .deb's scripts read it.
    /// Going back writes one with the service's state from before the
    /// install, unless prerm's still counts.
    #[test]
    fn a_record_counts_in_its_boot_until_the_validator_starts_again() {
        let boot = "0f6e8c2a-1d3b-4c5d-9e7f-a1b2c3d4e5f6";
        let mark = record_mark(boot, "150").unwrap();
        assert_eq!(mark, format!("{boot} 150"));
        let (minute, two_hours) =
            (Some(std::time::Duration::from_secs(60)), Some(std::time::Duration::from_secs(7200)));
        assert_eq!(recorded_state(&format!("active {mark}\n"), &mark, minute), Some("active"));
        assert_eq!(recorded_state(&format!("inactive {mark}"), &mark, two_hours), Some("inactive"), "any age");
        let other_boot = record_mark("11111111-2222-3333-4444-555555555555", "150").unwrap();
        assert_eq!(recorded_state(&format!("active {other_boot}\n"), &mark, minute), None, "another boot");
        let started_since = record_mark(boot, "151").unwrap();
        assert_eq!(recorded_state(&format!("active {mark}\n"), &started_since, minute), None, "started since");
        assert_eq!(recorded_state("active\n", &mark, minute), None, "rc.15's first format, or no mark");
        assert_eq!(recorded_state(&format!("running {mark}"), &mark, minute), None);
        // systemd unloaded the unit and loaded it again: it says 0. In the
        // same boot, a record under an hour old still counts.
        let reloaded = record_mark(boot, "0").unwrap();
        assert_eq!(recorded_state(&format!("active {mark}\n"), &reloaded, minute), Some("active"));
        assert_eq!(recorded_state(&format!("active {mark}\n"), &reloaded, two_hours), None, "an hour at most");
        assert_eq!(recorded_state(&format!("active {mark}\n"), &reloaded, None), None);
        assert_eq!(recorded_state(&format!("active {other_boot}\n"), &reloaded, minute), None, "another boot");
        assert_eq!(record_mark("", "150"), None);
        assert_eq!(record_mark(boot, ""), None);
        assert_eq!(record_mark("0F6E8C2A", "150"), None, "as the kernel writes it: lower case");
        assert_eq!(record_mark(boot, "15 0"), None);
        // Going back: prerm's record while it counts, else the kept state.
        let prerms = format!("active {mark}\n");
        assert_eq!(back_record(Some(&prerms), minute, Some(&mark), Some("inactive")), None);
        assert_eq!(back_record(Some(&prerms), minute, Some(&reloaded), Some("inactive")), None);
        assert_eq!(
            back_record(Some(&prerms), minute, Some(&started_since), Some("inactive")),
            Some(format!("inactive {started_since}\n"))
        );
        assert_eq!(back_record(None, None, Some(&mark), Some("inactive")), Some(format!("inactive {mark}\n")));
        assert_eq!(back_record(None, None, Some(&mark), None), Some(format!("active {mark}\n")), "no state kept");
        assert_eq!(back_record(None, None, None, Some("active")), Some("active \n".into()), "never counts");
    }

    /// The staged program is a hard link to the kept copy, so no third
    /// copy of it is made; a file the copy doesn't match is copied.
    #[test]
    fn the_staged_program_is_a_link_to_the_kept_copy() {
        use std::os::unix::fs::MetadataExt;
        let d = std::env::temp_dir().join(format!("validator-linux-stage-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (root, _) = installed_package(&d);
        let lib = root.join("usr/lib/6529-validator");
        let copy = d.join("kept-lib");
        copy_tree(&super::super::Log::new(None), &lib, &copy).unwrap();
        std::fs::write(copy.join("release.json"), b"another size").unwrap();
        let list = std::fs::read_to_string(d.join("info/6529-validator.list")).unwrap();
        let s = d.join("s");
        stage(&list, (&root, &s), &|_| false, Some((&lib, &copy))).unwrap();
        let ino = |p: &Path| std::fs::metadata(p).unwrap().ino();
        let staged = s.join("usr/lib/6529-validator");
        assert_eq!(ino(&staged.join("validator")), ino(&copy.join("validator")), "a link to the kept copy");
        assert_ne!(ino(&staged.join("release.json")), ino(&copy.join("release.json")), "copied: it differs");
        assert_eq!(std::fs::read(staged.join("release.json")).unwrap(), b"{\"version\":\"A\"}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A throwaway dpkg root in `d/root` (lib a link to usr/lib, as on a
    /// merged /usr), the updater's folder `d/own`, this boot's ID, and the
    /// [`Host`] that acts on them.
    fn dpkg_root(d: &Path) -> Host {
        let root = d.join("root");
        let admin = root.join("var/lib/dpkg");
        std::fs::create_dir_all(admin.join("info")).unwrap();
        std::fs::create_dir_all(admin.join("updates")).unwrap();
        std::fs::write(admin.join("status"), "").unwrap();
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
        std::fs::create_dir_all(d.join("own")).unwrap();
        std::fs::create_dir_all(d.join("data")).unwrap();
        std::fs::write(d.join("boot_id"), "0f6e8c2a-1d3b-4c5d-9e7f-a1b2c3d4e5f6\n").unwrap();
        Host {
            dpkg: vec![
                "dpkg".into(),
                format!("--root={}", root.display()),
                "--force-not-root".into(),
                "--force-script-chrootless".into(),
                "--log=/dev/null".into(),
            ],
            dpkg_query: vec!["dpkg-query".into(), format!("--admindir={}", admin.display())],
            systemctl: None,
            lib: root.join("usr/lib/6529-validator"),
            units: root.join("lib/systemd/system"),
            info: admin.join("info"),
            root,
            config: vec![],
            boot_id: d.join("boot_id"),
        }
    }

    /// Release A installed in `host`'s root, its way back kept (the
    /// service `service` before the install), then B's install left
    /// unfinished: unpacked (a dependency missing) or half configured (its
    /// postinst fails). A's postinst ends the record of the upgrade, as
    /// the .deb's does; B's prerm copies it to `d/seen`, so a test sees
    /// what the postinst was told. `with_deb`: the .deb of A is kept too.
    fn a_then_b_unfinished(d: &Path, host: &Host, service: &str, half_configured: bool, with_deb: bool) -> PathBuf {
        let a_postinst = format!("rm -f \"$DPKG_ROOT/../own/{BEFORE_UPGRADE}\"");
        let a_preinst = "[ ! -e \"$DPKG_ROOT/../fail-preinst\" ]";
        let a = release_deb(d, "A", "the program of A", "", &[("postinst", &a_postinst), ("preinst", a_preinst)]);
        let (ok, words) = dpkg_in(&host.root, &["--install", &a.display().to_string()]);
        assert!(ok, "{words}");
        let (log, kept) = (super::super::Log::new(None), d.join("own/kept"));
        keep(&log, &kept, (&host.lib, &host.units), "A", service, host.mark().as_deref()).unwrap();
        if with_deb {
            keep_deb(&log, host, &kept, "A");
            assert!(kept_deb(&kept, "A").is_some(), "the .deb of A is kept");
        }
        let b_prerm = format!("cp \"$DPKG_ROOT/../own/{BEFORE_UPGRADE}\" \"$DPKG_ROOT/../seen\" 2>/dev/null; exit 0");
        let (depends, postinst) = if half_configured { ("", "exit 1") } else { ("6529-no-such-package", "exit 0") };
        let b = release_deb(d, "B", "the program of B", depends, &[("postinst", postinst), ("prerm", &b_prerm)]);
        let (ok, words) = dpkg_in(&host.root, &["--install", &b.display().to_string()]);
        assert!(!ok && package_unfinished(&host.status()), "{} {words}", host.status());
        assert_eq!(std::fs::read(host.lib.join("validator")).unwrap(), b"the program of B");
        a
    }

    /// An empty list: the line names no file.
    fn no_list() -> releases::Feed {
        releases::Feed {
            format: 1,
            sequence: 1,
            published: "2026-11-09T12:00:00Z".into(),
            download_page: None,
            min_supported: None,
            deadline: None,
            deadline_reason: None,
            unsafe_versions: vec![],
            checkpoints: vec![],
            beacon_checkpoint: None,
            backup_duty: None,
            rule_starts: vec![],
            content: None,
            releases: vec![],
        }
    }

    fn have_dpkg() -> bool {
        Command::new("dpkg").arg("--version").output().is_ok_and(|o| o.status.success())
    }

    #[test]
    fn crossing_a_cutoff_while_stopping_resumes_only_an_eligible_active_release() {
        use super::super::tests::{program, release};
        use std::os::unix::fs::PermissionsExt;
        if !have_dpkg() {
            eprintln!("no dpkg here");
            return;
        }
        let d = std::env::temp_dir().join(format!("validator-linux-resume-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut host = dpkg_root(&d);
        let deb = release_deb(&d, "B", "the validator of B", "", &[]);
        let (ok, words) = dpkg_in(&host.root, &["--install", &deb.display().to_string()]);
        assert!(ok, "{words}");
        let mut feed = no_list();
        feed.releases.push(release("B", program(&host.lib, "B")));
        let systemctl = d.join("systemctl");
        host.systemctl = Some(systemctl.to_string_lossy().into_owned());
        let (data, log) = (node_api::DataDir::new(d.join("data")), super::super::Log::new(None));
        for (state, eligible) in [("active", true), ("active", false), ("inactive", true)] {
            let events = d.join("events");
            std::fs::write(&events, "").unwrap();
            let script = format!(
                r#"#!/bin/sh
echo "$1" >> "$(dirname "$0")/events"
echo {state}
"#
            );
            std::fs::write(&systemctl, script).unwrap();
            std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755)).unwrap();
            let saw = |event| std::fs::read_to_string(&events).unwrap().lines().any(|line| line == event);
            let check = |v: &str| {
                if (v == "A" && !saw("stop")) || (v == "B" && eligible) {
                    Ok(())
                } else {
                    Err("withdrawn".into())
                }
            };
            let ctx = Ctx { data: &data, own: &d, feed: &feed, log: &log, still: &|| true, check_launch: &check };
            assert!(stop_for_back(&ctx, &host, "A").is_err());
            assert!(saw("stop"));
            assert_eq!(saw("start"), state == "active" && eligible);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn recovery_checks_after_stopping_and_unpacking_before_starting_the_service() {
        use std::os::unix::fs::PermissionsExt;
        if !have_dpkg() {
            eprintln!("no dpkg here");
            return;
        }
        for when in ["before", "stopped", "copied", "unpacked", "copy-failed"] {
            let d = std::env::temp_dir().join(format!("validator-linux-withdrawn-{}-{when}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            let mut host = dpkg_root(&d);
            a_then_b_unfinished(&d, &host, "active", false, when == "unpacked");
            let systemctl = d.join("systemctl");
            std::fs::write(&systemctl, "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$(dirname \"$0\")/service-log\"\n")
                .unwrap();
            std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755)).unwrap();
            host.systemctl = Some(systemctl.to_string_lossy().into_owned());
            let (data, feed, log) = (node_api::DataDir::new(d.join("data")), no_list(), super::super::Log::new(None));
            let own = d.join("own");
            let events = || std::fs::read_to_string(d.join("service-log")).unwrap_or_default();
            let program = || std::fs::read(host.lib.join("validator")).unwrap();
            let refused = std::cell::Cell::new(false);
            if when == "copy-failed" {
                std::fs::rename(own.join("kept/lib"), own.join("missing")).unwrap();
            }
            let check = |v: &str| {
                assert_eq!(v, "A");
                let barred = match when {
                    "before" => true,
                    "stopped" => events().contains("stop"),
                    // A newer verified list can disappear before the file fallback.
                    "unpacked" => program() == b"the program of A" && !refused.replace(true),
                    _ => program() == b"the program of A",
                };
                if barred {
                    Err("The minimum changed.".into())
                } else {
                    Ok(())
                }
            };
            let ctx = Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &check };
            let result = if when == "unpacked" {
                go_back(&ctx, &host, Install::Deb(node_api::install::DebArch::Amd64), "A", None, false)
            } else {
                restore(&ctx, &host, "A", None)
            };
            let why = result.unwrap_err();
            if when != "copy-failed" {
                assert!(why.contains("6529.io/validator"), "{why}");
            }
            assert_eq!(events().contains("stop"), when != "before");
            assert!(!events().contains("start"));
            assert_eq!(program() == b"the program of A", matches!(when, "copied" | "unpacked"));
            if when == "unpacked" {
                assert!(package_unfinished(&host.status()));
                assert!(!own.join(BEFORE_UPGRADE).exists());
            }
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// Going back with the kept .deb, as the updater does it: the postinst
    /// of A is told the service's state from before the install (here
    /// inactive: an administrator disabled and stopped it), the record is
    /// ended, config.toml goes back while nothing runs, and dpkg's record
    /// is A's, finished, with nothing to block.
    #[test]
    fn going_back_tells_the_postinst_the_state_kept_before_the_install() {
        if !have_dpkg() {
            eprintln!("no dpkg here");
            return;
        }
        let d = std::env::temp_dir().join(format!("validator-linux-go-back-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let host = dpkg_root(&d);
        a_then_b_unfinished(&d, &host, "inactive", true, true);
        let (data, feed, log) = (node_api::DataDir::new(d.join("data")), no_list(), super::super::Log::new(None));
        let own = d.join("own");
        let ctx = Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let config: super::super::ConfigWrite<'_> = Some((b"[update]\nauto = true\n".as_slice(), None));
        go_back(&ctx, &host, Install::Deb(node_api::install::DebArch::Amd64), "A", config, false).unwrap();
        assert!(package_installed(&host.status()), "{}", host.status());
        let (ok, words) = dpkg_in(&host.root, &["--verify", PACKAGE]);
        assert!(ok && words.trim().is_empty(), "dpkg's record is A's: {words}");
        assert_eq!(std::fs::read(host.lib.join("validator")).unwrap(), b"the program of A");
        let seen = std::fs::read_to_string(d.join("seen")).expect("B's prerm saw the record");
        assert_eq!(seen, "inactive 0f6e8c2a-1d3b-4c5d-9e7f-a1b2c3d4e5f6 0\n", "the state before the install");
        assert!(!own.join(BEFORE_UPGRADE).exists(), "A's postinst ended it");
        assert_eq!(std::fs::read(d.join("data/config.toml")).unwrap(), b"[update]\nauto = true\n");
        assert!(!own.join(BACK_UNFINISHED_FILE).exists());
        assert_eq!(back_mark_line(&own, &host), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Without a kept .deb, or one dpkg can't unpack, the files go back,
    /// a record written for dpkg and never read goes, and while dpkg's
    /// record stays unfinished the holder's line blocks the updater with
    /// the command that finishes it; once it is finished, nothing blocks.
    #[test]
    fn without_a_deb_dpkg_installs_the_files_go_back_and_the_line_blocks() {
        if !have_dpkg() {
            eprintln!("no dpkg here");
            return;
        }
        for with_deb in [false, true] {
            let d = std::env::temp_dir().join(format!("validator-linux-files-back-{}-{with_deb}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            let host = dpkg_root(&d);
            let a = a_then_b_unfinished(&d, &host, "active", false, with_deb);
            // The kept .deb's preinst now fails: dpkg can't unpack it.
            std::fs::write(d.join("fail-preinst"), "").unwrap();
            let (data, feed, log) = (node_api::DataDir::new(d.join("data")), no_list(), super::super::Log::new(None));
            let own = d.join("own");
            let ctx =
                Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
            go_back(&ctx, &host, Install::Deb(node_api::install::DebArch::Amd64), "A", None, false).unwrap();
            assert_eq!(std::fs::read(host.lib.join("validator")).unwrap(), b"the program of A", "the files");
            assert!(package_unfinished(&host.status()), "{}", host.status());
            assert!(!own.join(BEFORE_UPGRADE).exists(), "the record written for dpkg goes");
            let line = back_mark_line(&own, &host).expect("the holder's line blocks");
            if with_deb {
                let deb = own.join("kept/deb/6529-validator.deb");
                assert!(line.ends_with(&format!("Run sudo dpkg -i {} in a terminal to finish it.", deb.display())));
            } else {
                assert!(line.ends_with("download the .deb of A and install it with sudo dpkg -i."), "{line}");
            }
            assert!(!back_finished(&own, &host));
            // A day on, unfinished still: not shown, but kept.
            let mark = own.join(BACK_UNFINISHED_FILE);
            let day_ago = std::time::SystemTime::now() - UNFINISHED_FOR - std::time::Duration::from_secs(60);
            std::fs::File::options().write(true).open(&mark).unwrap().set_modified(day_ago).unwrap();
            assert_eq!(back_mark_line(&own, &host), None, "shown for a day at most");
            assert!(mark.exists() && !back_finished(&own, &host));
            // The holder runs it (here A's own .deb, as downloaded): not an
            // install by hand, which the state takes in once.
            std::fs::remove_file(d.join("fail-preinst")).unwrap();
            let (ok, words) = dpkg_in(&host.root, &["--install", &a.display().to_string()]);
            assert!(ok, "{words}");
            assert_eq!(back_mark_line(&own, &host), None, "finished: nothing blocks");
            assert!(back_finished(&own, &host), "kept until the state takes it in");
            std::fs::remove_file(&mark).unwrap();
            assert!(!back_finished(&own, &host));
            // The package removed: the line has nothing left to say.
            std::fs::write(&mark, "a line\n").unwrap();
            let (ok, words) = dpkg_in(&host.root, &["--remove", PACKAGE]);
            assert!(ok, "{words}");
            assert_eq!(back_mark_line(&own, &host), None);
            assert!(!mark.exists());
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// rc.15 re-check, F2-d: after the wait, going back runs without dpkg's
    /// front end lock, which another install still holds. dpkg refuses to
    /// unpack the kept .deb, the files go back, and dpkg's record, finished,
    /// is still the newer release's: no holder's line blocks, and the
    /// result line says what happened. With the lock, dpkg goes back and
    /// nothing is said.
    #[test]
    fn going_back_without_the_lock_says_dpkg_still_lists_the_newer_release() {
        if !have_dpkg() {
            eprintln!("no dpkg here");
            return;
        }
        // The lock held by another install; free; free, but the kept .deb's
        // preinst fails, so dpkg refuses it for its own reason.
        for (held, refused) in [(true, false), (false, false), (false, true)] {
            let d =
                std::env::temp_dir().join(format!("validator-linux-no-lock-{}-{held}-{refused}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            let host = dpkg_root(&d);
            let a_preinst = "[ ! -e \"$DPKG_ROOT/../fail-preinst\" ]";
            let a = release_deb(&d, "A", "the program of A", "", &[("preinst", a_preinst)]);
            let (ok, words) = dpkg_in(&host.root, &["--install", &a.display().to_string()]);
            assert!(ok, "{words}");
            let (log, kept) = (super::super::Log::new(None), d.join("own/kept"));
            keep(&log, &kept, (&host.lib, &host.units), "A", "active", host.mark().as_deref()).unwrap();
            keep_deb(&log, &host, &kept, "A");
            let b = release_deb(&d, "B", "the program of B", "", &[]);
            let (ok, words) = dpkg_in(&host.root, &["--install", &b.display().to_string()]);
            assert!(ok && package_installed(&host.status()), "{words}");
            // Another install holds the lock (apt, as it does).
            let lock = held.then(|| hold(&host.root.join("var/lib/dpkg/lock-frontend")));
            if refused {
                std::fs::write(d.join("fail-preinst"), "").unwrap();
            }
            let (data, feed) = (node_api::DataDir::new(d.join("data")), no_list());
            let own = d.join("own");
            let ctx =
                Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
            go_back(&ctx, &host, Install::Deb(node_api::install::DebArch::Amd64), "A", None, false).unwrap();
            drop(lock);
            assert_eq!(std::fs::read(host.lib.join("validator")).unwrap(), b"the program of A");
            assert!(package_installed(&host.status()), "{}", host.status());
            assert_eq!(back_mark_line(&own, &host), None, "nothing blocks: dpkg's record is finished");
            let note = std::fs::read_to_string(own.join(BACK_NOTE_FILE)).ok().and_then(|t| note_of(&t));
            if held {
                assert!(record_names_other(&host), "dpkg's record is B's");
                assert_eq!(note, Some(("A".to_string(), back_note("A", NO_LOCK))));
                assert!(note.unwrap().1.contains("another install held the computer's package system"));
            } else if refused {
                assert!(record_names_other(&host), "dpkg's record is B's");
                assert_eq!(note, Some(("A".to_string(), back_note("A", DEB_FAILED))), "not the lock's fault");
            } else {
                assert!(!record_names_other(&host), "dpkg went back: its record is A's");
                assert_eq!(note, None);
            }
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// dpkg's front end lock on `path`, held as apt holds it, by this
    /// process, until the file returned is dropped.
    fn hold(path: &Path) -> std::fs::File {
        use std::os::fd::AsRawFd;
        let f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path).unwrap();
        // SAFETY: an all-zero flock is a valid value of the plain C struct.
        #[allow(unsafe_code)]
        let mut fl: libc::flock = unsafe { std::mem::zeroed() };
        fl.l_type = libc::F_WRLCK as libc::c_short;
        fl.l_whence = libc::SEEK_SET as libc::c_short;
        // SAFETY: an open descriptor and a flock that lives across the call.
        #[allow(unsafe_code)]
        let r = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_OFD_SETLK, &fl) };
        assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
        f
    }

    /// While dpkg runs (the holder's command, perhaps), the holder's line
    /// holds as it was, for a day at most, so no run in between reads the
    /// program dpkg replaces as installed by hand.
    #[test]
    fn the_line_holds_while_dpkg_runs() {
        let own = std::env::temp_dir().join(format!("validator-linux-busy-line-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&own);
        std::fs::create_dir_all(&own).unwrap();
        assert_eq!(back_line_while_busy(&own), None, "no line");
        let mark = own.join(BACK_UNFINISHED_FILE);
        std::fs::write(&mark, "Going back left it unfinished. Run the command.\n").unwrap();
        assert_eq!(back_line_while_busy(&own).as_deref(), Some("Going back left it unfinished. Run the command."));
        let day_ago = std::time::SystemTime::now() - UNFINISHED_FOR - std::time::Duration::from_secs(60);
        std::fs::File::options().write(true).open(&mark).unwrap().set_modified(day_ago).unwrap();
        assert_eq!(back_line_while_busy(&own), None, "a day at most");
        std::fs::write(&mark, "\n").unwrap();
        assert_eq!(back_line_while_busy(&own), None, "an empty line");
        let _ = std::fs::remove_dir_all(&own);
    }

    /// A validator that didn't run when the way back was kept, and whose
    /// unit is still disabled and stopped, was left so by the scripts: the
    /// administrator starts it by hand. One that ran, runs now, or is
    /// enabled is watched as ever.
    #[test]
    fn a_disabled_unit_that_didnt_run_and_still_doesnt_was_left_stopped() {
        let (boot, other) = ("0f6e8c2a-1d3b-4c5d-9e7f-a1b2c3d4e5f6", "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f");
        let (kept, minute) = (format!("{boot} 5000"), Some(std::time::Duration::from_secs(60)));
        let kept = Some(("inactive", kept.as_str()));
        assert!(left_as_it_was(kept, minute, Some(&format!("{boot} 5000")), "inactive\n", "disabled\n"));
        // systemd loaded the unit again since: it says it never started.
        assert!(left_as_it_was(kept, minute, Some(&format!("{boot} 0")), "inactive", "disabled"));
        type Case<'a> = (Option<(&'a str, &'a str)>, String, &'a str, &'a str);
        let cases: [Case<'_>; 9] = [
            (Some(("active", "x 1")), "x 1".into(), "inactive", "disabled"),
            // Started since the way back was kept (and stopped again).
            (kept, format!("{boot} 9000"), "inactive", "disabled"),
            (kept, format!("{other} 5000"), "inactive", "disabled"),
            // systemd's own words: failed, or none, isn't stopped.
            (kept, format!("{boot} 5000"), "failed", "disabled"),
            (kept, format!("{boot} 5000"), "", "disabled"),
            (kept, format!("{boot} 5000"), "active", "disabled"),
            (kept, format!("{boot} 5000"), "inactive", "enabled"),
            (kept, format!("{boot} 5000"), "inactive", ""),
            (None, format!("{boot} 5000"), "inactive", "disabled"),
        ];
        for (kept, mark, active, enabled) in cases {
            assert!(!left_as_it_was(kept, minute, Some(&mark), active, enabled), "{kept:?} {mark} {active} {enabled}");
        }
        assert!(!left_as_it_was(kept, minute, None, "inactive", "disabled"), "no mark now");
        assert!(!left_as_it_was(Some(("inactive", "")), minute, Some(""), "inactive", "disabled"), "no mark kept");
    }

    /// Going back that leaves dpkg's record of the package unfinished
    /// stops the computer's other package installs: the holder's line says
    /// the one command that finishes it, for a day at most, and only while
    /// dpkg still shows it unfinished.
    #[test]
    fn a_way_back_that_leaves_the_package_unfinished_says_what_to_run() {
        for a in ["iU ", "iF ", "iH ", "iW ", "it ", "iFR", "iiR", "iUR"] {
            assert!(package_unfinished(a), "{a}");
        }
        for a in ["ii ", "hi ", "un ", "rc ", "pn ", "", "i"] {
            assert!(!package_unfinished(a), "{a}");
        }
        let deb = Path::new("/var/lib/6529-validator-updater/kept/deb/6529-validator.deb");
        let with = back_unfinished_line(Some(deb), "0.1.0-rc.15", Some("6529-validator_0.1.0_amd64.deb"));
        assert!(
            with.ends_with(
                "Run sudo dpkg -i /var/lib/6529-validator-updater/kept/deb/6529-validator.deb in a terminal \
                            to finish it."
            ),
            "{with}"
        );
        // Without a kept .deb: the release before's own, by name. Never
        // apt's repair, which can offer to remove the validator.
        let without = back_unfinished_line(None, "0.1.0-rc.15", Some("6529-validator_0.1.0_amd64.deb"));
        assert!(
            without.ends_with(
                "download the .deb of 0.1.0-rc.15 and run sudo dpkg -i ./6529-validator_0.1.0_amd64.deb \
                               in a terminal."
            ),
            "{without}"
        );
        let unnamed = back_unfinished_line(None, "0.1.0-rc.15", None);
        assert!(unnamed.contains("download the .deb of 0.1.0-rc.15 and install it with sudo dpkg -i"), "{unnamed}");
        for line in [&with, &without, &unnamed] {
            assert!(line.starts_with("Going back left this validator's package install unfinished"), "{line}");
            assert!(!line.contains("fix-broken") && !line.contains("apt") && !line.contains(" iU"), "{line}");
        }
        let hour = std::time::Duration::from_secs(3600);
        assert_eq!(back_blocked(&with, hour, "iU ").as_deref(), Some(with.as_str()));
        assert_eq!(back_blocked(&with, hour, "ii "), None, "finished since");
        assert_eq!(back_blocked(&with, UNFINISHED_FOR, "iU "), None, "a day at most");
        assert_eq!(back_blocked("", hour, "iU "), None);
    }
}
