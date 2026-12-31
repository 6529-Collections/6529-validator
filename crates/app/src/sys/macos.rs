//! macOS: the app's own validator as the user's LaunchAgent (what
//! `launcher.sh` did before the app had a window), or the system daemon of
//! `sudo validator service install`; the app's LaunchAgent for Start at
//! login.

use crate::agentfile::{self, For};
use crate::autostart::{mac_plist, MAC_LABEL};
use crate::control::{self, Command, Manager};
use crate::instance::{self, Answer, Own, Place};
use crate::pages::Os;
use crate::state::Service;
use crate::update::{self, NotSwapped};
use crate::{Args, Headless, Setup};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

pub(super) fn app_dir_impl() -> PathBuf {
    home().join("Library").join("Application Support").join(crate::NAME)
}

fn exe() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("6529 Validator"))
}

/// A notice with the app's icon and an OK button (NSAlert), in front: the
/// app may already be in the menu bar only, with no window. Returns when
/// it is closed.
pub fn show_notice(first: &str, rest: &str) {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSAlert, NSApplication};
    use objc2_foundation::NSString;
    let Some(mtm) = MainThreadMarker::new() else { return };
    let app = NSApplication::sharedApplication(mtm);
    // `activate` is macOS 14's; this one works on every macOS the app runs on.
    #[allow(deprecated)]
    app.activateIgnoringOtherApps(true);
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str(first));
    alert.setInformativeText(&NSString::from_str(rest));
    alert.runModal();
}

/// Where this copy runs from (crate::instance::Place): its program's
/// path, whether that is in the app's update folder, and whether that
/// volume is read-only.
pub fn place() -> Place {
    let p = exe();
    Place::at(&p, read_only(&p), &app_dir_impl())
}

/// The app to open in place of this copy, when this copy runs from the
/// app's update folder (Place::Kept): the one in Applications, else in the
/// holder's own Applications folder ([`update::app_instead`]). Only by its
/// path: LaunchServices, asked for the app by name or bundle ID, can pick
/// this very copy (B138).
pub fn app_instead() -> Option<PathBuf> {
    let candidates = [PathBuf::from("/Applications"), home().join("Applications")].map(|f| f.join(update::MAC_BUNDLE));
    update::app_instead(&exe(), &app_dir_impl(), &candidates)
}

/// Opens the app at `app` once this copy has quit, in the menu bar only
/// when `background`: the log's words.
///
/// # Errors
///
/// The shell that opens it couldn't start: this copy runs on.
pub fn open_after_quit(app: &Path, background: bool) -> std::io::Result<String> {
    try_reopen_after(std::process::id(), app, background)
}

/// Whether the volume of `p` is mounted read-only (a disk image, macOS's
/// temporary copy). Not known: no.
fn read_only(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return false };
    // SAFETY: statfs fills the zeroed structure for the NUL-terminated path.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return false;
    }
    u64::from(st.f_flags) & (libc::MNT_RDONLY as u64) != 0
}

/// `Contents/Resources/validator` of this app (debug builds: of
/// `VALIDATOR_APP_QA_BUNDLE`'s, the bundle a test build stands in for).
fn validator() -> PathBuf {
    #[cfg(debug_assertions)]
    if let Some(b) = std::env::var_os("VALIDATOR_APP_QA_BUNDLE") {
        return PathBuf::from(b).join("Contents").join("Resources").join("validator");
    }
    exe()
        .parent()
        .and_then(Path::parent)
        .map(|c| c.join("Resources").join("validator"))
        .unwrap_or_else(|| PathBuf::from("validator"))
}

fn uid() -> u32 {
    // SAFETY: getuid cannot fail.
    unsafe { libc::getuid() }
}

/// The words' "can't add ..." for the validator's and the updater's
/// LaunchAgents, and for Start at login's.
const BACKGROUND_ITEM: &str = "its background item";
const LOGIN_ITEM: &str = "its login item";

/// What this copy found of the validator's agent when it opened
/// ([`prepare`]), for Report a problem.
static AGENT_SEEN: Mutex<Option<control::AgentSeen>> = Mutex::new(None);

fn note_seen(seen: control::AgentSeen) {
    if let Ok(mut s) = AGENT_SEEN.lock() {
        *s = Some(seen);
    }
}

/// What the app found of the validator's agent when it opened: none before
/// it has looked, nor with the system daemon.
pub fn agent_seen() -> Option<control::AgentSeen> {
    AGENT_SEEN.lock().ok().and_then(|s| s.clone())
}

/// The holder's own Start, Stop or Restart worked: a first sighting of the
/// agent switched off with no Stop on file ([`control::FIRST_OFF_FILE`])
/// is forgotten, since the agent's state is the holder's from here.
pub fn holder_chose() {
    let _ = std::fs::remove_file(super::app_dir().join(control::FIRST_OFF_FILE));
}

fn agent_plist() -> PathBuf {
    home().join("Library").join("LaunchAgents").join(format!("{}.plist", control::MAC_AGENT))
}

/// Where the validator is: the system daemon's folder when the daemon is
/// installed, else the user's own (the app's LaunchAgent), or `--data-dir`.
pub fn setup(args: &Args) -> Setup {
    if args.data_dir.is_none() && Path::new(crate::MAC_DAEMON_PLIST).exists() {
        return Setup {
            data_dir: PathBuf::from(crate::MAC_DAEMON_DATA_DIR),
            manager: Manager::MacDaemon { validator: validator() },
            os: Os::MacDaemon,
        };
    }
    let data_dir = args.data_dir.clone().unwrap_or_else(|| crate::mac_agent_data_dir(&home()));
    Setup {
        data_dir: data_dir.clone(),
        manager: Manager::MacAgent { uid: uid(), plist: agent_plist(), validator: validator(), data_dir },
        os: Os::Mac,
    }
}

/// Whether this is the app from the disk image, with its validator inside.
pub fn installed(args: &Args) -> bool {
    args.data_dir.is_none() && validator().is_file()
}

fn launchctl(args: &[&str]) -> std::io::Result<std::process::Output> {
    std::process::Command::new("/bin/launchctl").args(args).stdin(Stdio::null()).output()
}

/// Whether the holder stopped the agent (`launchctl disable`).
fn agent_disabled() -> bool {
    let Ok(out) = launchctl(&["print-disabled", &format!("gui/{}", uid())]) else { return false };
    control::launchd_disabled(&String::from_utf8_lossy(&out.stdout), control::MAC_AGENT)
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The first time: `validator init --mode home`. Every time: the folder
/// kept out of Time Machine (a restored key with an old signer state can
/// sign twice), a failure a line in the log, and the LaunchAgent written
/// and started, unless the holder stopped it.
/// What `launcher.sh` did. Never from the disk image or macOS's temporary
/// copy (B138): the agent would name a program that goes away, so the
/// window says to open the app from Applications instead. The log's lines
/// for what it restarted.
///
/// # Errors
///
/// What failed, in the holder's words; for a refused write of the agent's
/// file, also the log's line with who owns its folder and the file.
pub fn prepare(setup: &Setup) -> Result<Vec<String>, super::NotPrepared> {
    let Manager::MacAgent { uid, plist, .. } = &setup.manager else { return Ok(Vec::new()) };
    if let Some(words) = place().move_words() {
        return Err(words.into());
    }
    // The updater can be replacing the app as it opens: nothing starts the
    // validator from an app being moved, and no swap begins while this
    // loads or restarts it (update::SwapMark::shared). The watch (revive)
    // starts it later if a swap outlasts the wait.
    let until = Instant::now() + SWAP_WAIT;
    let _no_swap = loop {
        // Nothing once this copy is quitting: the next copy prepares.
        if instance::quitting() {
            return Ok(Vec::new());
        }
        match update::SwapMark::shared(&super::app_dir()) {
            Some(g) => break g,
            None if Instant::now() < until => std::thread::sleep(Duration::from_secs(1)),
            None => return Ok(Vec::new()),
        }
    };
    // Open again after Quit for an update: the agent is this app's to look
    // after from here, and the updater's again once the app quits.
    update::end_quit_for_update(&super::app_dir());
    let data = &setup.data_dir;
    let v = validator();
    if !data.join("config.toml").exists() {
        let out = std::process::Command::new(&v)
            .args(["init", "--data-dir"])
            .arg(data)
            .args(["--mode", "home"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| set_up_failed(&e.to_string()))?;
        if !out.status.success() {
            return Err(set_up_failed(String::from_utf8_lossy(&out.stderr).trim()).into());
        }
    }
    // At every open, not the first alone: a folder first set up in
    // Terminal, or one a restore brought back, is kept out of Time Machine
    // too (a restored key with an old signer state can sign twice). The
    // validator does the same at each start; a failure here is a line in
    // the log, never a stop.
    let tmutil =
        std::process::Command::new("/usr/bin/tmutil").arg("addexclusion").arg(data).stdin(Stdio::null()).output();
    let time_machine = match tmutil {
        Ok(out) if out.status.success() => None,
        Ok(out) => Some(format!(
            "tmutil addexclusion {} exited with {}: {}",
            data.display(),
            out.status.code().map_or("a signal".to_string(), |c| c.to_string()),
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) => Some(format!("tmutil addexclusion {} didn't run: {e}", data.display())),
    };
    let _ = std::fs::create_dir_all(data.join("logs"));
    let template = v.parent().map(|r| r.join(format!("{}.plist", control::MAC_AGENT)));
    let template =
        template.and_then(|t| std::fs::read_to_string(t).ok()).ok_or("the app's LaunchAgent template is missing")?;
    let want = template
        .replace("{{BINARY}}", &xml(&v.display().to_string()))
        .replace("{{DATA_DIR}}", &xml(&data.display().to_string()));
    let target = format!("gui/{uid}/{}", control::MAC_AGENT);
    let mut lines: Vec<String> = time_machine.into_iter().collect();
    // Whether launchd had the agent before this open changed anything
    // (control::AgentSeen).
    let was_loaded = loaded(&target);
    // An agent loaded from another file: loaded again from this one below.
    let mut rewritten = false;
    if std::fs::read_to_string(plist).ok().as_deref() != Some(want.as_str()) {
        // Written whole and renamed into place: a file that belongs to root
        // is replaced; a folder that isn't the holder's is the error, with
        // the Terminal line that gives it back (agentfile).
        agentfile::write_agent(plist, &want, For { me: *uid, home: &home(), item: BACKGROUND_ITEM })?;
        rewritten = loaded(&target);
        // The agent loaded from the old file runs on until it is booted
        // out, and launchd lets it go only once its validator has stopped.
        // Wait for that: rc.8 looked at once, found it still loaded, and
        // never loaded the new file, so the window said the service was not
        // running (B155; rc.8's new template rewrote every rc.7 agent's).
        let _ = launchctl(&["bootout", &target]);
        wait_unloaded(&target, UNLOAD_WAIT);
    }
    let (stop_on_file, switched_off) = (control::stopped_on_file(data).is_some(), agent_disabled());
    // The first open that finds it switched off with no Stop on file, kept
    // until the holder's own Start, Stop or Restart (holder_chose): the Stop
    // put on file below reads as the holder's from the next open on.
    let now = unix_now();
    let first_file = super::app_dir().join(control::FIRST_OFF_FILE);
    let kept = std::fs::read_to_string(&first_file).ok().and_then(|t| control::parse_first_off(&t));
    let first_off_unix = control::first_off(kept, switched_off, stop_on_file, now);
    if first_off_unix != kept {
        if let Err(e) = std::fs::write(&first_file, format!("{now}\n")) {
            lines.push(format!("service: {} couldn't be written: {e}", first_file.display()));
        }
    }
    // What this open found, in the log every time, and for Report a problem
    // (report::agent_line).
    let mut seen = control::AgentSeen {
        at_unix: now,
        loaded: was_loaded,
        switched_off,
        stop_on_file,
        load_failed: None,
        first_off_unix,
    };
    lines.push(control::agent_seen_line(&seen));
    note_seen(seen.clone());
    // The holder's Stop (control::agent_at_open): launchd's flag with no
    // record goes on file; the record holds on a Mac a stopped folder was
    // copied to, where launchd has no flag and loads the agent at login
    // (its run waits there).
    let at = control::agent_at_open(stop_on_file, switched_off);
    if at.record_stop {
        record(&v, data, "record-stop");
    }
    if at.disable {
        let _ = launchctl(&["disable", &target]);
        if loaded(&target) {
            let _ = launchctl(&["bootout", &target]);
        }
    }
    if at.stays_stopped || instance::quitting() {
        return Ok(lines);
    }
    let mut started = false;
    if !loaded(&target) {
        // The words macOS's own settings use (update::agent_not_loaded_words);
        // launchctl's own in the log, with what the open
        // found (its exit code only in a report).
        if let Err(e) = load(*uid, plist, &target, &update::AGENT_LOAD_WAITS) {
            seen.load_failed = Some(e);
            let log = Some(control::agent_seen_line(&seen));
            note_seen(seen);
            return Err(super::NotPrepared { words: update::agent_not_loaded_words(), log });
        }
        // Loaded, it starts at once (RunAtLoad); one that does not is
        // started here rather than a minute later by the watch (revive).
        if !wait_running(&target, RUN_WAIT) {
            let _ = launchctl(&["kickstart", &target]);
        }
        started = true;
        if rewritten {
            lines.push(control::AGENT_FILE_LINE.to_string());
        }
    }
    if !instance::quitting() {
        lines.extend(restart_after_update(&v, data, &target, started));
    }
    Ok(lines)
}

/// How long [`prepare`] gives an agent it loaded to start its validator.
const RUN_WAIT: Duration = Duration::from_secs(10);

/// How long [`prepare`] waits for an update of the app under way: as long
/// as the updater lets one take (crates/validator's `SWAP_LIMIT`), though
/// its checks and the swap take a minute or two.
const SWAP_WAIT: Duration = Duration::from_secs(15 * 60);

/// The validator's agent's ExitTimeOut: how long launchd can take to let it
/// go once it is told to.
const EXIT_WAIT: Duration = Duration::from_secs(60);

/// Waits up to `within` until launchd says the agent runs.
fn wait_running(target: &str, within: Duration) -> bool {
    let until = Instant::now() + within;
    loop {
        let running = launchctl(&["print", target])
            .is_ok_and(|o| o.status.success() && control::launchd_running(&String::from_utf8_lossy(&o.stdout)));
        if running || Instant::now() >= until {
            return running;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// How long [`prepare`] waits for an agent it booted out to go: the
/// validator stops within seconds of its SIGTERM (the agent's ExitTimeOut,
/// a minute, is launchd's own limit).
const UNLOAD_WAIT: Duration = Duration::from_secs(20);

/// When this app last loaded or started the agent itself (Unix seconds):
/// [`revive`] leaves it a minute to come up.
static STARTED_AT: AtomicU64 = AtomicU64::new(0);

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Whether launchd has the agent loaded (`launchctl print`).
fn loaded(target: &str) -> bool {
    launchctl(&["print", target]).is_ok_and(|o| o.status.success())
}

/// Waits up to `within` until launchd no longer has `target` loaded.
fn wait_unloaded(target: &str, within: Duration) {
    let until = Instant::now() + within;
    while loaded(target) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// `launchctl bootstrap gui/UID PLIST`. launchd refuses it for a moment
/// while an agent of the same label is still going (exit 5, input/output
/// error, or 37, operation already in progress): tried again after each of
/// `waits`, and an agent loaded by then counts as loaded.
fn load(uid: u32, plist: &Path, target: &str, waits: &[Duration]) -> Result<(), control::LaunchctlFailed> {
    bootstrap(uid, plist, target, waits)?;
    STARTED_AT.store(unix_now(), Ordering::Relaxed);
    Ok(())
}

/// [`load`]'s `launchctl bootstrap`, for any of the app's agents. The last
/// try's failure, with what launchctl said.
fn bootstrap(uid: u32, plist: &Path, target: &str, waits: &[Duration]) -> Result<(), control::LaunchctlFailed> {
    let domain = format!("gui/{uid}");
    let plist = plist.display().to_string();
    let mut failed = None;
    for wait in std::iter::once(Duration::ZERO).chain(waits.iter().copied()) {
        std::thread::sleep(wait);
        failed = match launchctl(&["bootstrap", &domain, &plist]) {
            Ok(o) if o.status.success() => None,
            Ok(o) => Some(control::LaunchctlFailed::exited(o.status.code(), &o.stderr)),
            Err(e) => Some(control::LaunchctlFailed { shown: e.to_string(), said: String::new() }),
        };
        if failed.is_none() || loaded(target) {
            return Ok(());
        }
    }
    Err(failed.unwrap_or_default())
}

/// Quit for an update (the app's menus): the user's LaunchAgent booted out
/// and gone, not disabled, so nothing runs from inside the app and Finder
/// can replace it (it refused while the validator ran from the bundle). It
/// is not the holder's Stop (B143): the app loads the agent again when it
/// opens (revive, B155), launchd at the next login, and the updater 12
/// hours on at most ([`update::QUIT_MARK`]). The log's words.
///
/// # Errors
///
/// The agent was still loaded after the wait.
pub fn quit_for_update(setup: &Setup) -> Result<String, String> {
    let Manager::MacAgent { uid, .. } = &setup.manager else {
        return Ok("the system service keeps running (it needs an administrator to stop)".into());
    };
    let target = format!("gui/{uid}/{}", control::MAC_AGENT);
    // First, so no run of the updater loads it again while the holder
    // replaces the app (update::QUIT_MARK); the next open takes it off.
    let marked = match update::note_quit_for_update(&super::app_dir()) {
        Ok(()) => String::new(),
        Err(e) => format!(" (the mark that keeps the updater from starting it couldn't be written: {e})"),
    };
    if !loaded(&target) {
        return Ok(format!("the validator's LaunchAgent was not loaded{marked}"));
    }
    let _ = launchctl(&["bootout", &target]);
    wait_unloaded(&target, UNLOAD_WAIT);
    if loaded(&target) {
        return Err(format!("still loaded after 20 seconds{marked}"));
    }
    Ok(format!("the validator's LaunchAgent is unloaded until the app opens again, 12 hours at most{marked}"))
}

/// An update replaces the app at the same path, so the agent's file above is
/// unchanged (unless the template changed, as in 0.28.1: [`prepare`] then
/// writes and loads the new file) and launchd keeps running the program it
/// started with. As the launcher does (language round 4): restart the agent
/// on this copy's program when the version it last started differs, or
/// isn't known (a release before this one kept no record of it), and keep
/// this copy's in `run/app-version`, in the launcher's form. The log's line
/// when it restarted the agent, or tried.
fn restart_after_update(v: &Path, data: &Path, target: &str, started: bool) -> Option<String> {
    let version = version_of(v);
    let stamp = data.join("run").join("app-version");
    let last = std::fs::read_to_string(&stamp).ok();
    let last = last.as_deref().map(str::trim).filter(|l| !l.is_empty());
    let current = last == Some(version.as_str());
    let mut restarted = false;
    let mut line = None;
    if !started && !current {
        let result = match launchctl(&["kickstart", "-k", target]) {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(format!("exit code {}", o.status.code().unwrap_or(-1))),
            Err(e) => Err(e.to_string()),
        };
        restarted = result.is_ok();
        STARTED_AT.store(unix_now(), Ordering::Relaxed);
        line = Some(control::restarted_at_open_line(last, &version, &result));
    }
    // A8: not restarted on this program, so the next open tries again.
    if control::stamp_after_open(started, current, restarted) {
        let _ = std::fs::create_dir_all(data.join("run"));
        let _ = std::fs::write(&stamp, format!("{version}\n"));
    }
    line
}

/// This release's version, as its own validator says it, within
/// [`VERSION_WAIT`]: "unknown" when it can't say, or hangs.
fn version_of(v: &Path) -> String {
    let unknown = || "unknown".to_string();
    let Ok(mut child) = std::process::Command::new(v)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return unknown();
    };
    let until = Instant::now() + VERSION_WAIT;
    loop {
        match child.try_wait() {
            Ok(Some(st)) if st.success() => {
                let mut out = String::new();
                let _ = child.stdout.take().map(|mut o| o.read_to_string(&mut out));
                let out = out.trim();
                return if out.is_empty() { unknown() } else { out.to_string() };
            }
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(100)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return unknown();
            }
            Ok(Some(_)) | Err(_) => return unknown(),
        }
    }
}

/// How long [`version_of`] gives a validator to say its version.
const VERSION_WAIT: Duration = Duration::from_secs(10);

/// The holder's Stop put on file or taken off it by the bundle's own
/// validator (`validator service record-stop|clear-stop`), as every other
/// Stop and Start does.
fn record(v: &Path, data: &Path, word: &str) {
    let _ = std::process::Command::new(v).args(["service", word, "--data-dir"]).arg(data).stdin(Stdio::null()).output();
}

/// The first run's `validator init` failed: the words the old launcher
/// used (language gate, round 6), with what `init` said.
fn set_up_failed(detail: &str) -> String {
    format!(
        "6529 Validator couldn't set itself up. Open it again, and if it fails again, report it on \
         6529.io/validator with this message. {detail}"
    )
}

/// The user's own LaunchAgent found loaded and not running (`service` is
/// [`Service::Changing`]), started with `launchctl kickstart`, or found not
/// loaded and not switched off ([`Service::Down`], B155), loaded with
/// `launchctl bootstrap`, when `revive` says so (crate::control::Revive):
/// never when the holder stopped the validator (the agent disabled, which
/// is [`Service::Stopped`], or [`control::STOPPED_FILE`] in its folder),
/// and not within a minute of the app's own start of it. The log's line
/// when it tried. The system daemon is left to launchd: starting it needs
/// an administrator.
pub fn revive(setup: &Setup, service: Service, revive: &mut control::Revive) -> Option<String> {
    let Manager::MacAgent { uid, plist, .. } = &setup.manager else { return None };
    // Nothing once this copy is quitting: the next copy sees to it.
    if instance::quitting() {
        return None;
    }
    let now = unix_now();
    let fresh = now.saturating_sub(STARTED_AT.load(Ordering::Relaxed)) < control::REVIVE_IDLE_SECS;
    let idle = match service {
        _ if fresh => None,
        Service::Changing => Some(control::Idle::NotRunning),
        Service::Down => Some(control::Idle::NotLoaded),
        _ => None,
    };
    let stopped = idle.is_some() && (control::stopped_on_file(&setup.data_dir).is_some() || agent_disabled());
    let why = revive.look(now, idle, stopped)?;
    let idle = idle?;
    let target = format!("gui/{uid}/{}", control::MAC_AGENT);
    let result = match idle {
        control::Idle::NotRunning => match launchctl(&["kickstart", &target]) {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(format!("exit code {}", o.status.code().unwrap_or(-1))),
            Err(e) => Err(e.to_string()),
        },
        // The log's line: launchctl's words too.
        control::Idle::NotLoaded => load(*uid, plist, &target, &update::AGENT_LOAD_WAITS).map_err(|e| e.to_string()),
    };
    if result.is_ok() {
        STARTED_AT.store(now, Ordering::Relaxed);
    }
    Some(control::revive_line(idle, why, &result))
}

/// Whether the user's own LaunchAgent runs process `pid` now: the validator
/// that wrote `run/api.json` is this agent's, so what answers at its
/// address is the agent's validator, of whatever release (B156).
pub fn agent_runs(setup: &Setup, pid: Option<u32>) -> bool {
    let (Manager::MacAgent { uid, .. }, Some(pid)) = (&setup.manager, pid) else { return false };
    launchctl(&["print", &format!("gui/{uid}/{}", control::MAC_AGENT)])
        .is_ok_and(|o| o.status.success() && control::launchd_pid(&String::from_utf8_lossy(&o.stdout)) == Some(pid))
}

/// The user's own LaunchAgent runs a validator of another release than this
/// app (B156: an update replaced the app while it ran, and its unchanged
/// file restarted nothing): restarted once (`launchctl kickstart -k`), loaded
/// again from its file a minute on if it still is, then left to the log,
/// as `watch` says (crate::control::OldService). `other` is the page's
/// answer (`Some(true)`: another release), `running` the release it named.
/// Never when the holder stopped the validator, nor within a minute of the
/// app's own start of it. The log's line when it acted.
pub fn restart_older(
    setup: &Setup,
    service: Service,
    other: Option<bool>,
    running: Option<&str>,
    watch: &mut control::OldService,
) -> Option<String> {
    let Manager::MacAgent { uid, plist, .. } = &setup.manager else { return None };
    if instance::quitting() {
        return None;
    }
    let now = unix_now();
    let fresh = now.saturating_sub(STARTED_AT.load(Ordering::Relaxed)) < control::REVIVE_IDLE_SECS;
    let other = other.filter(|_| service == Service::Running && !fresh);
    if other == Some(true) && (control::stopped_on_file(&setup.data_dir).is_some() || agent_disabled()) {
        return None;
    }
    let what = watch.look(now, other)?;
    let target = format!("gui/{uid}/{}", control::MAC_AGENT);
    let result = match what {
        control::Outdated::Restart => match launchctl(&["kickstart", "-k", &target]) {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(format!("exit code {}", o.status.code().unwrap_or(-1))),
            Err(e) => Err(e.to_string()),
        },
        control::Outdated::Reload => {
            let _ = launchctl(&["bootout", &target]);
            wait_unloaded(&target, UNLOAD_WAIT);
            // The log's line: launchctl's words too.
            load(*uid, plist, &target, &update::AGENT_LOAD_WAITS).map_err(|e| e.to_string())
        }
        control::Outdated::GiveUp => Ok(()),
    };
    if what != control::Outdated::GiveUp && result.is_ok() {
        STARTED_AT.store(now, Ordering::Relaxed);
    }
    Some(control::outdated_line(what, running, crate::RELEASE, &result))
}

/// The validator's state, as launchd reports it.
pub fn service_state(setup: &Setup) -> Service {
    match &setup.manager {
        Manager::MacAgent { uid, .. } => match launchctl(&["print", &format!("gui/{uid}/{}", control::MAC_AGENT)]) {
            Ok(o) if o.status.success() => {
                if control::launchd_running(&String::from_utf8_lossy(&o.stdout)) {
                    Service::Running
                } else {
                    // Loaded and not running: launchd starts it again
                    // after its ThrottleInterval, or the app does (revive).
                    Service::Changing
                }
            }
            Ok(_) if agent_disabled() => Service::Stopped,
            Ok(_) => Service::Down,
            Err(_) => Service::Unknown,
        },
        Manager::MacDaemon { .. } => match launchctl(&["print", &format!("system/{}", control::MAC_DAEMON)]) {
            Ok(o) if o.status.success() && control::launchd_running(&String::from_utf8_lossy(&o.stdout)) => {
                Service::Running
            }
            Ok(o) if o.status.success() => Service::Changing,
            Ok(_) => Service::Stopped,
            Err(_) => Service::Unknown,
        },
        Manager::WindowsService { .. } => Service::Unknown,
    }
}

/// Runs one command.
///
/// # Errors
///
/// It could not start, or failed (other than harmlessly).
pub fn run(cmd: &Command) -> Result<(), String> {
    let out = match std::process::Command::new(&cmd.program).args(&cmd.args).stdin(Stdio::null()).output() {
        Ok(out) => out,
        // The Stop's record that can't be written, even by a program that
        // can't start: launchd's flag holds the Stop (control::agent_at_open).
        Err(_) if control::goes_on_without(cmd) => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", cmd.program.display())),
    };
    let code = out.status.code().unwrap_or(-1);
    if out.status.success() || control::harmless_failure(cmd, code) {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    // osascript's "User canceled." (-128) at the password prompt.
    if err.contains("(-128)") {
        return Err("The password prompt was closed, so nothing changed.".into());
    }
    Err(if err.is_empty() { format!("exit code {code}") } else { err })
}

fn login_plist() -> PathBuf {
    home().join("Library").join("LaunchAgents").join(format!("{MAC_LABEL}.plist"))
}

/// Whether the app starts at login.
pub fn autostart_enabled() -> bool {
    login_plist().is_file()
}

/// Starts the app at login, or not. Removing the file is enough: launchd
/// reads the folder at the next login. Not on from the disk image or
/// macOS's temporary copy (B138): the next login would start nothing, and
/// the app's first run turns it on later, from Applications.
///
/// # Errors
///
/// The file could not be written or removed, or this copy runs from a
/// place that goes away.
pub fn set_autostart(on: bool) -> Result<(), String> {
    let p = login_plist();
    let here = place();
    if on && !here.lasting() {
        return Err(format!("left off: this copy runs from {}, which goes away", here.where_words()));
    }
    if on {
        agentfile::write_agent(&p, &mac_plist(&exe()), For { me: uid(), home: &home(), item: LOGIN_ITEM })
            .map_err(|e| e.log)
    } else {
        match std::fs::remove_file(&p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("{}: {e}", p.display())),
        }
    }
}

/// After the app moved: the login item names it again, unless this copy
/// runs from a place that goes away.
pub fn refresh_autostart() {
    if !place().lasting() {
        return;
    }
    let p = login_plist();
    if let Ok(text) = std::fs::read_to_string(&p) {
        if text != mac_plist(&exe()) {
            let _ = agentfile::write(&p, &mac_plist(&exe()));
        }
    }
}

/// Opens a web link in the default browser.
pub fn open_external(url: &str) {
    if super::is_web_link(url) {
        let _ = std::process::Command::new("/usr/bin/open").arg(url).spawn();
    }
}

/// "macOS 15.1", for a report.
pub fn os_version() -> String {
    let out = std::process::Command::new("/usr/bin/sw_vers").arg("-productVersion").output();
    match out {
        Ok(o) if o.status.success() => format!("macOS {}", String::from_utf8_lossy(&o.stdout).trim()),
        _ => "macOS".to_string(),
    }
}

/// Puts `text` on the clipboard (Report a problem, the Log view's copy),
/// through `pbcopy`.
///
/// # Errors
///
/// `pbcopy` could not run.
pub fn copy_text(text: &str) -> Result<(), String> {
    use std::io::Write as _;
    let mut child = std::process::Command::new("/usr/bin/pbcopy")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    child.stdin.take().ok_or("no stdin")?.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    let st = child.wait().map_err(|e| e.to_string())?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("pbcopy ended with {st}"))
    }
}

/// The user's Downloads folder.
pub fn downloads_dir() -> std::path::PathBuf {
    std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir).join("Downloads")
}

/// Opens `dir` in Finder (the service's log folder).
///
/// # Errors
///
/// It is not there, or Finder could not be asked.
pub fn open_folder(dir: &std::path::Path) -> Result<(), String> {
    if !dir.is_dir() {
        return Err(format!("{} is not there", dir.display()));
    }
    std::process::Command::new("/usr/bin/open").arg(dir).spawn().map(|_| ()).map_err(|e| e.to_string())
}

/// The hold on the app's name (instance::unix).
pub use crate::instance::unix::Held as Instance;

/// The first app holds the lock, and `on_ask` runs whenever a later copy
/// asks (crate::instance::answer). A later one, started at login, by hand
/// or by Finder, or one whose check failed, asks the first on its socket
/// (instance::unix::single_instance_in): an older release quits for it, and
/// one from the disk image or macOS's temporary copy quits for a copy from
/// a folder that lasts; otherwise the first comes to the front and the
/// later one exits, with a notice when the first doesn't answer or can't
/// hand over (a release before 0.1.0-rc.14). Asking never starts a
/// program: rc.7 asked LaunchServices (`open -b`), which started copies
/// without end (B138). Opening the app from Finder while it runs seldom
/// gets here: macOS brings the running one forward itself (tao's `Reopen`
/// event). With the log's line.
pub fn single_instance(background: bool, on_ask: impl Fn(Answer) + Send + 'static) -> instance::Checked<Instance> {
    // Where this app is, before an update can move it (reopen_for_update).
    let _ = bundle();
    let own = Own { place: place(), release: crate::RELEASE };
    instance::unix::single_instance_in(&app_dir_impl(), own, place_of, background, on_ask)
}

/// Where process `pid`, the copy that holds the app's name, runs from: its
/// program (`proc_pidpath`) and that volume. `None` when macOS doesn't say.
fn place_of(pid: u32) -> Option<Place> {
    let p = program_of(pid)?;
    Some(Place::at(&p, read_only(&p), &app_dir_impl()))
}

/// The program process `pid` runs.
fn program_of(pid: u32) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    let pid = libc::c_int::try_from(pid).ok()?;
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let size = u32::try_from(buf.len()).ok()?;
    // SAFETY: proc_pidpath writes at most `size` bytes into `buf` and
    // returns how many.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), size) };
    let n = usize::try_from(n).ok().filter(|&n| n > 0 && n <= buf.len())?;
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(&buf[..n])))
}

/// The menu bar's icon size to draw (shown at 18 points).
pub fn small_icon_px() -> u32 {
    32
}

/// Nothing to do on macOS: tao's event loop has no window of its own
/// there (B102 is Windows'). No log lines.
pub fn quiet_helper_windows() -> Vec<String> {
    Vec::new()
}

/// WKWebView is part of macOS.
pub fn webview_available() -> bool {
    true
}

/// The validator program inside the app.
pub fn validator_program(_setup: &Setup) -> Option<PathBuf> {
    Some(validator())
}

/// Windows only (B136): the Windows user the .msi was installed for.
pub fn installed_for() -> Option<String> {
    None
}

/// Windows only (B136): on a Mac, `validator open` in Terminal opens the
/// system service's page.
///
/// # Errors
///
/// Always.
pub fn allow_this_user(_setup: &Setup) -> Result<(), String> {
    Err("On a Mac, run validator open in Terminal; it asks for your password.".into())
}

// ------------------------------------------------------------ Update now --
// crate::update: the checked disk image, its notarization, the new app's
// Developer ID, and the swap of this app's bundle: Install now and Go back
// in the window, and the updater's `--install-dmg` and `--roll-back`
// (crate::Headless).

/// This app's bundle (`…/6529 Validator.app`), three folders up from its
/// program, as it was when this copy first asked (at start, in
/// [`single_instance`]): an update moves the bundle this copy runs from,
/// and the app then at that path is the new one. Debug builds only:
/// `VALIDATOR_APP_QA_BUNDLE` names another (packaging/QA-desktop.md: a test
/// build replaces an installed release).
fn bundle() -> Option<PathBuf> {
    static AT_START: OnceLock<Option<PathBuf>> = OnceLock::new();
    AT_START
        .get_or_init(|| {
            #[cfg(debug_assertions)]
            if let Some(b) = std::env::var_os("VALIDATOR_APP_QA_BUNDLE") {
                return Some(PathBuf::from(b));
            }
            let b = exe().parent()?.parent()?.parent()?.to_path_buf();
            b.extension().is_some_and(|e| e == "app").then_some(b)
        })
        .clone()
}

/// `codesign -dv`'s identifier and team of `path`. Debug builds only:
/// `VALIDATOR_APP_QA_TEAM` stands in for this app's own team when the test
/// build has none.
fn signed_as(path: &Path, mine: bool) -> (Option<String>, Option<String>) {
    let out = std::process::Command::new("/usr/bin/codesign")
        .args(["-dv", "--verbose=2"])
        .arg(path)
        .stdin(Stdio::null())
        .output();
    #[allow(unused_mut)]
    let mut ids = out.map(|o| update::codesign_fields(&String::from_utf8_lossy(&o.stderr))).unwrap_or_default();
    #[cfg(debug_assertions)]
    if mine && ids.1.is_none() {
        if let Ok(t) = std::env::var("VALIDATOR_APP_QA_TEAM") {
            ids = (Some(update::MAC_BUNDLE_ID.into()), Some(t));
        }
    }
    let _ = mine;
    ids
}

/// `codesign --verify --deep --strict` of the app at `app`: its tool's
/// words when it fails.
fn verify(app: &Path) -> Result<String, String> {
    tool("/usr/bin/codesign", &["--verify".as_ref(), "--deep".as_ref(), "--strict".as_ref(), app.as_os_str()])
}

/// Whether the app at `app` passes the checks a new app passes before
/// anything of it runs: [`verify`], then its bundle ID and Developer ID
/// team against `mine`, this app's own ([`update::may_replace`]). What
/// [`update::mend_kept`] asks of an app in the update folder before it runs
/// its validator.
fn passes_checks(app: &Path, mine: &(Option<String>, Option<String>)) -> bool {
    verify(app).is_ok() && update::may_replace(&signed_as(app, false), mine, crate::TEST_FEED).is_ok()
}

/// Runs a system tool; its words when it fails.
fn tool(program: &str, args: &[&std::ffi::OsStr]) -> Result<String, String> {
    let o = std::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    if o.status.success() {
        Ok(text)
    } else {
        Err(format!("{program} exited {}: {}", o.status.code().unwrap_or(-1), text.trim()))
    }
}

/// Whether this user may write `p` (a folder).
fn writable(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return false };
    // SAFETY: a NUL-terminated path.
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

/// The disk image mounted read-only and out of sight, detached when
/// dropped.
struct Mounted(PathBuf);

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = tool("/usr/bin/hdiutil", &["detach".as_ref(), self.0.as_os_str(), "-force".as_ref()]);
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// Reserve an empty folder for this attach. An earlier mount can still
/// be in use. Its name alone can't tell us whose disk image it is.
fn reserve_mount(own: &Path, stamp: u128) -> Result<PathBuf, NotSwapped> {
    let mount = own.join(format!("mount-{}-{stamp}", std::process::id()));
    std::fs::create_dir(&mount)
        .map_err(|e| NotSwapped::again(format!("The app couldn't make {} ({e}).", mount.display())))?;
    Ok(mount)
}

/// What came of Install (or Go back): the release now in place, and the
/// log's words. The caller quits; the new app opens by itself.
pub struct Swapped {
    /// The log's line.
    pub words: String,
}

/// Who replaces the app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    /// Install now or Go back, in this app: it quits, and the new app opens
    /// once it has.
    App,
    /// The updater's run of this program with no window (crate::Headless):
    /// nothing opens in Finder, and the app, if it runs, is asked to quit
    /// and open the new one. An app that doesn't run stays closed.
    Updater,
}

/// "Install now" on a Mac, and the updater's `--install-dmg`: the checked
/// disk image `dmg` installed over this app.
///
/// 1. This app's bundle may be replaced by this user (else, for Install
///    now, the disk image opens in Finder, and the page says what to do).
/// 2. No other swap is under way ([`update::SwapMark`], held to the end).
/// 3. The disk image is notarized: `spctl` accepts its stapled ticket.
/// 4. Its app, copied out with `ditto`, passes `codesign --verify --deep
///    --strict`, is [`update::MAC_BUNDLE_ID`] signed by this app's own
///    Developer ID team, and is release `want`, by the software ID of its
///    release.json ([`update::check_staged`]).
/// 5. The swap ([`swap`]); `from` is kept for Go back.
///
/// A test-feed build ([`crate::TEST_FEED`]) leaves out the notarization and
/// the team, which its test releases, signed ad hoc, don't have; its log's
/// words say so.
///
/// # Errors
///
/// In the page's words, with whether a later try can work. Nothing was
/// changed, unless the words say otherwise.
pub fn install_dmg(
    setup: &Setup,
    dmg: &Path,
    from: &str,
    want: &update::Wanted,
    by: By,
) -> Result<Swapped, NotSwapped> {
    let test_feed = crate::TEST_FEED;
    let bundle = bundle().ok_or_else(|| {
        NotSwapped::never("This copy of the app doesn't run from an app bundle, so it can't replace itself.")
    })?;
    // The copy an update keeps, opened from the Dock: it never replaces
    // itself. Before anything stops or moves. `again`, not `never`: the
    // updater leaves a release after a `never`, and its next try, once the
    // app in Applications has run, installs it.
    update::may_swap_out(&bundle, &super::app_dir(), "nothing was installed").map_err(NotSwapped::again)?;
    let mine = signed_as(&bundle, true);
    if mine.1.is_none() && !test_feed {
        return Err(NotSwapped::never(update::same_maker(&mine, &mine).unwrap_err()));
    }
    let folder = bundle.parent().unwrap_or(Path::new("/Applications")).to_path_buf();
    let folder_name =
        |or: &str| folder.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| or.into());
    // An account that can't replace the app here, or an app on another disk
    // (a swap across volumes can't happen): the updater stops at once.
    // Install now checks the image as an install does, and gives it to
    // Finder only once it passed (update::swap_or_finder).
    let mut finder = None;
    if !writable(&folder) || !writable(&bundle) {
        let cant = format!("This Mac account can't replace apps in {}.", folder.display());
        if by == By::Updater {
            return Err(NotSwapped::again(format!("{cant} Nothing was installed.")));
        }
        finder = Some(format!(
            "{cant} The download is open in Finder: choose Quit for an update in the menu, then drag the app to {}.",
            folder_name("Applications")
        ));
    }
    let app_dir = super::app_dir();
    if finder.is_none() && update::same_volume(&bundle, &update::own_dir(&app_dir)) == Some(false) {
        if by == By::Updater {
            return Err(NotSwapped::never(format!("{} Nothing was installed.", update::OTHER_DISK)));
        }
        finder = Some(format!(
            "{} The download is open in Finder: choose Quit for an update in the menu, then drag the app to {}.",
            update::OTHER_DISK,
            folder_name("its folder")
        ));
    }
    let _mark = update::SwapMark::take(&app_dir)?;
    // The updater keeps the release it checked it installs over. An app in
    // the update folder runs only once it passes this app's checks.
    let expect = (by == By::Updater).then_some(from);
    let checked = |app: &Path| passes_checks(app, &mine);
    let mut words: Vec<String> = update::mend_kept(&app_dir, expect, &checked).into_iter().collect();
    // Another swap may have run while this one waited for the mark: an
    // install goes only over the release it was checked to go over, the
    // updater's `--from` and Install now's ready.from alike.
    update::in_place_is(&bundle, from)?;
    if test_feed {
        words.push(update::TEST_FEED_CHECKS.to_string());
    } else {
        tool(
            "/usr/sbin/spctl",
            &[
                "-a".as_ref(),
                "-t".as_ref(),
                "open".as_ref(),
                "--context".as_ref(),
                "context:primary-signature".as_ref(),
                dmg.as_os_str(),
            ],
        )
        .map_err(|e| {
            NotSwapped::never(format!(
                "macOS doesn't accept the disk image's notarization, so nothing was installed. ({e})"
            ))
        })?;
    }
    let own = update::own_dir(&app_dir);
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let mount = reserve_mount(&own, stamp)?;
    let attached = tool(
        "/usr/bin/hdiutil",
        &[
            "attach".as_ref(),
            "-nobrowse".as_ref(),
            "-readonly".as_ref(),
            "-noautoopen".as_ref(),
            "-mountpoint".as_ref(),
            mount.as_os_str(),
            dmg.as_os_str(),
        ],
    );
    if let Err(e) = attached {
        let _ = std::fs::remove_dir(&mount);
        return Err(NotSwapped::again(format!("The disk image couldn't be opened, so nothing was installed. ({e})")));
    }
    let mounted = Mounted(mount);
    let src = mounted.0.join(update::MAC_BUNDLE);
    if !src.is_dir() {
        return Err(NotSwapped::never(format!(
            "The disk image has no {}, so nothing was installed.",
            update::MAC_BUNDLE
        )));
    }
    // Copied to update/new, checked there, then swapped in; on any failure
    // update/new goes, so no later run finds the app there.
    let swapped = update::stage_and_swap(
        &own,
        move |staged| {
            let copied = tool("/usr/bin/ditto", &[src.as_os_str(), staged.as_os_str()]);
            drop(mounted);
            copied
                .map(|_| ())
                .map_err(|e| NotSwapped::again(format!("The new app couldn't be copied out of the disk image. ({e})")))
        },
        |staged| {
            update::check_staged(
                staged,
                |s| verify(s).map(|_| ()),
                |s| update::may_replace(&signed_as(s, false), &mine, test_feed),
                want,
            )
        },
        |staged| {
            update::swap_or_finder(
                staged,
                finder.as_deref(),
                || {
                    let _ = std::process::Command::new("/usr/bin/open").arg(dmg).spawn();
                },
                |s| swap(setup, &bundle, s, from, by),
            )
        },
    )?;
    words.push(swapped.words);
    Ok(Swapped { words: words.join("; ") })
}

/// Go back's kept release, after the repair of a swap cut short with this
/// app's own checks ([`update::kept_after_mend`]), and the repair's words.
/// A copy in the app's update folder is refused before the repair.
///
/// # Errors
///
/// In the page's words: this copy is in the update folder, or another swap
/// holds the mark past its wait.
pub fn kept_for_going_back() -> Result<(Option<String>, Option<update::Kept>), String> {
    let own = bundle();
    let mine = own.as_ref().map(|b| signed_as(b, true)).unwrap_or_default();
    let checked = |app: &Path| passes_checks(app, &mine);
    update::kept_after_mend(&super::app_dir(), own.as_deref(), &checked).map_err(|e| e.words)
}

/// "Go back", and the updater's `--roll-back`: the release kept from
/// before the update, checked the same way, swapped in for `target`, by
/// default this app; the release it replaces is kept in its place. The
/// updater runs the kept release's own program, never the release that
/// failed, so it names the app to replace.
///
/// # Errors
///
/// In the page's words, with whether a later try can work; nothing was
/// changed.
pub fn rollback_mac(setup: &Setup, target: Option<&Path>, to: Option<&str>, by: By) -> Result<Swapped, NotSwapped> {
    let app_dir = super::app_dir();
    let bundle = match target {
        Some(b) => b.to_path_buf(),
        None => bundle().ok_or_else(|| {
            NotSwapped::never("This copy of the app doesn't run from an app bundle, so it can't replace itself.")
        })?,
    };
    // Never an app in the update folder (the kept app, opened from the Dock,
    // or one in new/, which the repair below can move): before the repair,
    // the mark or the stop. The holder's Go back refused it already, before
    // its own repair (kept_for_going_back); this holds for the updater's.
    // `never`, as for the kept app's own check below: the same way back
    // from the same place can't work later. Install refuses as `again`.
    update::may_swap_out(&bundle, &app_dir, "nothing changed").map_err(NotSwapped::never)?;
    let _mark = update::SwapMark::take(&app_dir)?;
    // The team the kept app must have: the replaced app's. The updater's
    // way back runs from the kept app, which the updater checked against
    // its own team first; when the release that failed is too damaged to
    // say, the kept app's own team counts instead (codesign still checks
    // its signature).
    let mut mine = signed_as(&bundle, true);
    if mine.1.is_none() && target.is_some() {
        if let Some(own) = self::bundle() {
            mine = signed_as(&own, true);
        }
    }
    let checked = |app: &Path| passes_checks(app, &mine);
    let mended = update::mend_kept(&app_dir, to, &checked);
    // Another swap may have run while this one waited for the mark. The
    // holder's Go back then quits for the app in place, which opens once
    // this one has, as after a swap; when it can't be opened, this app
    // stays open and says so.
    if let Some(to) = to {
        if update::version_in(&bundle).as_deref() == Some(to) {
            let opened = match by {
                By::App => {
                    try_reopen_after(std::process::id(), &bundle, false).map(|w| format!("; {w}")).map_err(|e| {
                        NotSwapped::never(format!(
                            "{to} is in place already, but it couldn't be opened ({e}). Quit this app, then open 6529 \
                             Validator."
                        ))
                    })?
                }
                By::Updater => String::new(),
            };
            return Ok(Swapped { words: format!("the app in place is {to} already{opened}") });
        }
    }
    let kept =
        update::kept(&app_dir).ok_or_else(|| NotSwapped::never("No earlier release is kept on this computer."))?;
    let prev_dir = update::own_dir(&app_dir).join("previous");
    let prev = prev_dir.join(update::MAC_BUNDLE);
    // Before anything stops: a swap across volumes can't happen.
    if update::same_volume(&bundle, &prev_dir) == Some(false) {
        return Err(NotSwapped::never(format!("{} Nothing changed.", update::OTHER_DISK)));
    }
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if real(&prev) == real(&bundle) {
        return Err(NotSwapped::never(format!(
            "{} is the release kept, not the app to replace, so nothing changed.",
            bundle.display()
        )));
    }
    // Its signature and team before its validator says its release.
    verify(&prev).map_err(|e| {
        NotSwapped::never(format!("The kept app's signature doesn't check out, so nothing changed. ({e})"))
    })?;
    update::may_replace(&signed_as(&prev, false), &mine, crate::TEST_FEED).map_err(NotSwapped::never)?;
    let prev_release = update::version_in(&prev);
    if let Some(to) = to.filter(|t| prev_release.as_deref() != Some(*t)) {
        return Err(NotSwapped::never(match prev_release {
            Some(v) => format!("The app kept is {v}, not {to}, so nothing changed."),
            // Its validator didn't answer: never taken for a known release.
            None => "The app kept for going back doesn't say which release it is, so nothing changed.".into(),
        }));
    }
    // The release replaced, as its own validator names it; Go back's is
    // this app's.
    let replaced = update::version_in(&bundle).unwrap_or_else(|| {
        if target.is_none() {
            crate::RELEASE.into()
        } else {
            "unknown".into()
        }
    });
    // Stopped before anything moves; then the kept app moves to new/, so
    // the swap keeps the replaced one in its place (update::mend_kept puts
    // it back if this is cut short).
    let stopped = stop_agent(setup)?;
    let staging_dir = update::own_dir(&app_dir).join("new");
    let staged = staging_dir.join(update::MAC_BUNDLE);
    let moved = update::clear_dir(&staging_dir)
        .and_then(|()| std::fs::create_dir_all(&staging_dir))
        .and_then(|()| std::fs::File::open(update::own_dir(&app_dir))?.sync_all())
        .and_then(|()| std::fs::rename(&prev, &staged))
        .and_then(|()| {
            update::sync_moved(&prev, &staged).inspect_err(|_| {
                let _ = std::fs::rename(&staged, &prev).and_then(|()| update::sync_moved(&staged, &prev));
            })
        });
    if let Err(e) = moved {
        let (again, _) = start_agent(setup);
        return Err(NotSwapped::again(format!(
            "The kept app couldn't be staged ({e}). The installed app stayed in place. Then {again}."
        )));
    }
    let r = swap_stopped(setup, &bundle, &staged, &replaced, by, stopped);
    if r.is_err() && staged.exists() {
        let _ = std::fs::rename(&staged, &prev).and_then(|()| update::sync_moved(&staged, &prev));
    }
    let mended = mended.map(|m| format!("{m}; ")).unwrap_or_default();
    // The holder's Go back: the program put back gets a new identity, so the
    // updater takes it for an install by hand and doesn't install the
    // release gone back from again. The updater's own way back records its
    // refusal itself.
    let marked = match (&r, by) {
        (Ok(_), By::App) => {
            match update::mark_installed_by_hand(&bundle.join("Contents").join("Resources").join("validator")) {
                Ok(()) => "; its program is marked as installed by hand".to_string(),
                Err(e) => format!("; its program couldn't be marked as installed by hand ({e})"),
            }
        }
        _ => String::new(),
    };
    r.map(|s| Swapped { words: format!("{mended}back to {}: {}{marked}", kept.version, s.words) })
}

/// The updater's job for this program, with no window (crate::Headless):
/// the log's words once the app is replaced. Only the app's own
/// LaunchAgent: a Mac set up in Terminal runs the system daemon, which
/// updates by hand.
///
/// # Errors
///
/// [`install_dmg`]'s and [`rollback_mac`]'s.
pub fn headless(job: &Headless, setup: &Setup) -> Result<String, NotSwapped> {
    // setup() takes `--data-dir` for the app's agent's folder, so the
    // daemon's file is looked at here.
    if Path::new(crate::MAC_DAEMON_PLIST).exists() || !matches!(setup.manager, Manager::MacAgent { .. }) {
        return Err(NotSwapped::never(
            "This computer runs the validator as a system service, which updates by hand, so nothing was installed.",
        ));
    }
    match job {
        Headless::InstallDmg { dmg, from, want } => install_dmg(setup, dmg, from, want, By::Updater),
        Headless::RollBack { bundle, to } => rollback_mac(setup, bundle.as_deref(), to.as_deref(), By::Updater),
    }
    .map(|s| s.words)
}

/// The validator's LaunchAgent loaded again (after an update's swap, or
/// a swap that failed after it was stopped): the log's words, and whether
/// it was loaded here. It runs no program of the app's: on a way back, the
/// one in place can be the release that failed.
fn start_agent(setup: &Setup) -> (String, bool) {
    let Manager::MacAgent { uid, plist, .. } = &setup.manager else {
        return ("no LaunchAgent to start".into(), false);
    };
    let target = format!("gui/{uid}/{}", control::MAC_AGENT);
    // The holder's Stop holds through an update and a Go back. launchd's
    // flag alone goes on file at the app's next open
    // (control::agent_at_open), or at once by the updater, whose own
    // program keeps it (crates/validator, src/updater/macos.rs).
    if control::stopped_on_file(&setup.data_dir).is_some() || agent_disabled() {
        return ("the validator stays stopped, as the holder left it".into(), false);
    }
    // Loaded again since it stopped, by something else: it can run the
    // program that moved, so it restarts on the one in place.
    if loaded(&target) {
        return match launchctl(&["kickstart", "-k", &target]) {
            Ok(o) if o.status.success() => {
                ("the validator's LaunchAgent was loaded again meanwhile; restarted on the app in place".into(), true)
            }
            _ => ("the validator's LaunchAgent was loaded again meanwhile, and didn't restart".into(), false),
        };
    }
    // Right after the swap's bootout, launchd can refuse the label for a
    // while: tried for about 30 seconds (17 Nov: one failed try left the
    // validator down until the app opened).
    // Its words can reach the page (an update that failed): launchctl's
    // exit code only.
    match load(*uid, plist, &target, &update::AGENT_START_WAITS) {
        Ok(()) => ("the validator's LaunchAgent started".into(), true),
        Err(e) => (control::agent_not_started_words(&e), false),
    }
}

/// The validator's agent now runs the program of the app at `bundle`: its
/// release goes in `run/app-version`, as an open of the app writes it
/// ([`restart_after_update`]), so the new app's first open doesn't restart
/// the validator once more while the updater watches it, unless the agent's
/// template changed (0.28.1: Standard, 8192 open files): then [`prepare`]
/// writes the new file and loads the agent again, one more restart, and the
/// running validator keeps the old file's settings until that open.
fn note_agent_release(bundle: &Path, data: &Path) {
    let version = version_of(&bundle.join("Contents").join("Resources").join("validator"));
    if version == "unknown" {
        return;
    }
    let _ = std::fs::create_dir_all(data.join("run"));
    let _ = std::fs::write(data.join("run").join("app-version"), format!("{version}\n"));
}

/// Opens the app at `bundle` once process `pid` has ended; the log's words.
fn reopen_after(pid: u32, bundle: &Path, background: bool) -> String {
    try_reopen_after(pid, bundle, background)
        .unwrap_or_else(|e| format!("it couldn't be opened ({e}); open 6529 Validator"))
}

/// [`reopen_after`], or why the shell that opens it couldn't start.
fn try_reopen_after(pid: u32, bundle: &Path, background: bool) -> std::io::Result<String> {
    use std::os::unix::process::CommandExt as _;
    std::process::Command::new("/bin/sh")
        .args(["-c", &update::reopen_command(pid, bundle, background)])
        // Its own process group: launchd ends the rest of a job's group
        // when the job's program ends, and Start at login is a job.
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| "it opens once this app has quit".to_string())
}

/// The updater put a new release where this app was
/// ([`instance::QUIT_FOR_UPDATE`]): the new app opens once this one has
/// quit, in the menu bar only when this one showed no window. The log's
/// words.
pub fn reopen_for_update(background: bool) -> String {
    match bundle() {
        Some(b) => reopen_after(std::process::id(), &b, background),
        None => "this copy runs from no app bundle, so nothing opens".into(),
    }
}

/// The validator's LaunchAgent stopped before its app moves (it runs from
/// inside the app): the log's words.
///
/// # Errors
///
/// It was still loaded after its exit timeout, so it runs on and nothing
/// moves.
fn stop_agent(setup: &Setup) -> Result<String, NotSwapped> {
    let Manager::MacAgent { uid, .. } = &setup.manager else {
        return Ok("the system service keeps running (it needs an administrator to stop)".into());
    };
    let target = format!("gui/{uid}/{}", control::MAC_AGENT);
    if !loaded(&target) {
        return Ok("the validator's LaunchAgent was not loaded".into());
    }
    let _ = launchctl(&["bootout", &target]);
    // launchd lets it go within its ExitTimeOut, a minute: a release that
    // stops slowly is still replaced.
    wait_unloaded(&target, UNLOAD_WAIT + EXIT_WAIT);
    if loaded(&target) {
        // Restarted, so it doesn't stay down if launchd lets it go later.
        let (again, _) = start_agent(setup);
        return Err(NotSwapped::again(format!(
            "The validator didn't stop within {} seconds, so nothing changed. Then {again}.",
            (UNLOAD_WAIT + EXIT_WAIT).as_secs()
        )));
    }
    Ok("the validator's LaunchAgent is stopped".into())
}

// ditto has closed the files but they may still be buffered. Flush the
// checked copy from leaves up, including the directory entries for links
// without following them to another location.
fn sync_bundle(dir: &Path) -> std::io::Result<()> {
    if !std::fs::symlink_metadata(dir)?.is_dir() {
        return Err(std::io::ErrorKind::NotADirectory.into());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            sync_bundle(&entry.path())?;
        } else if kind.is_file() {
            std::fs::File::open(entry.path())?.sync_all()?;
        } else if !kind.is_symlink() {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
    }
    std::fs::File::open(dir)?.sync_all()
}

/// Replaces `bundle` with `staged`, the validator's agent stopped first
/// ([`stop_agent`], then [`swap_stopped`]).
fn swap(setup: &Setup, bundle: &Path, staged: &Path, from: &str, by: By) -> Result<Swapped, NotSwapped> {
    sync_bundle(staged)
        .and_then(|()| std::fs::File::open(staged.parent().ok_or(std::io::ErrorKind::InvalidInput)?)?.sync_all())
        .map_err(|e| NotSwapped::again(format!("The new app couldn't be saved ({e}), so nothing was installed.")))?;
    let stopped = stop_agent(setup)?;
    swap_stopped(setup, bundle, staged, from, by, stopped)
}

/// Trades the folders at `a` and `b` in one step (renamex_np with
/// RENAME_SWAP, APFS), so neither path stands empty: an error of kind
/// `Unsupported` on a volume that can't.
fn exchange(a: &Path, b: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(std::io::Error::other);
    let (a, b) = (c(a)?, c(b)?);
    // SAFETY: two NUL-terminated paths that outlive the call.
    if unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) } == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::ENOTSUP) {
        return Err(std::io::Error::new(std::io::ErrorKind::Unsupported, e));
    }
    Err(e)
}

/// With the validator's agent stopped (`stopped`, the log's words): the
/// renames ([`update::swap_bundles`]: the app kept as `from`, the new one
/// in its place, everything put back on a failure), then the agent started
/// on the program in place, and the new app opened once the old one has
/// quit ([`By`]).
fn swap_stopped(
    setup: &Setup,
    bundle: &Path,
    staged: &Path,
    from: &str,
    by: By,
    stopped: String,
) -> Result<Swapped, NotSwapped> {
    let note = match update::swap_bundles(&super::app_dir(), bundle, staged, from, &exchange) {
        Ok(note) => note.map(|n| format!("; {n}")).unwrap_or_default(),
        Err(e) => {
            let (again, _) = start_agent(setup);
            return Err(NotSwapped { words: format!("{} Then {again}.", e.words), ..e });
        }
    };
    // The validator on the new program now, even if the new app doesn't
    // open; the new app finds it running.
    let (started, loaded_here) = start_agent(setup);
    if loaded_here {
        note_agent_release(bundle, &setup.data_dir);
    }
    let opened = match by {
        By::App => reopen_after(std::process::id(), bundle, false),
        By::Updater => instance::unix::ask_app_to_quit(&app_dir_impl()),
    };
    let kept = update::kept(&super::app_dir())
        .filter(|k| k.name == update::MAC_BUNDLE && k.version == from)
        .map(|_| format!(", {from} kept"))
        .unwrap_or_default();
    Ok(Swapped { words: format!("{stopped}; {} replaced{kept}{note}; {started}; {opened}", bundle.display()) })
}

// ------------------------------------------------------ The updater's agent --

/// Whether the updater runs now, or an update of the app is under way:
/// unloading its agent then would end a run that installs, watches a new
/// release or goes back.
fn updater_busy(target: &str) -> bool {
    let running = launchctl(&["print", target])
        .is_ok_and(|o| o.status.success() && control::launchd_running(&String::from_utf8_lossy(&o.stdout)));
    running || (loaded(target) && update::swap_under_way(&super::app_dir()))
}

/// The log's line when [`updater_busy`] holds.
const UPDATER_BUSY: &str =
    "updater: its LaunchAgent stays as it is while the updater runs; the app looks again in a minute";

fn updater_plist_path() -> PathBuf {
    home().join("Library").join("LaunchAgents").join(format!("{}.plist", update::UPDATER_AGENT))
}

/// The updater's LaunchAgent ([`update::UPDATER_AGENT`]), beside the
/// validator's own once [`prepare`] made that one: written with this app's
/// validator and the validator's data folder, and loaded, whatever the
/// holder's Stop (the updater keeps a stopped validator stopped). A file
/// that changed is loaded again, but not while the updater runs, nor while
/// an update is installed: unloading it would end a run that installs,
/// watches a new release or goes back. The app looks again in a minute
/// then, and after a look that failed, whose words the window shows
/// ([`update::UpdaterLook`]); else every 15 minutes, so an agent taken out
/// of launchd meanwhile is loaded again. A loaded agent the validator says
/// hasn't run for an hour (`silent`) is started once, then said to be stuck
/// ([`update::loaded_updater`]). After a failed look, a load is tried once,
/// without the waits. With the system daemon, which updates by hand, it is
/// removed.
pub fn prepare_updater(setup: &Setup, silent: bool, look: &update::UpdaterLook) -> update::UpdaterSet {
    use update::UpdaterSet;
    // Nothing once this copy is quitting: the next copy sees to it.
    if instance::quitting() {
        return UpdaterSet::Done(None);
    }
    let path = updater_plist_path();
    let Manager::MacAgent { uid, data_dir, .. } = &setup.manager else { return remove_updater(&path) };
    if !place().lasting() || !data_dir.join("config.toml").is_file() {
        return UpdaterSet::Done(None);
    }
    let target = format!("gui/{uid}/{}", update::UPDATER_AGENT);
    let want = update::updater_plist(&validator(), data_dir);
    let mut line = None;
    if std::fs::read_to_string(&path).ok().as_deref() != Some(want.as_str()) {
        if updater_busy(&target) {
            return UpdaterSet::Busy(UPDATER_BUSY.into());
        }
        if let Err(e) = agentfile::write_agent(&path, &want, For { me: *uid, home: &home(), item: BACKGROUND_ITEM }) {
            return UpdaterSet::Failed {
                words: update::updater_unwritten_words(&e.words, &e.log),
                log: format!(
                    "updater: its LaunchAgent couldn't be written ({}), so updates don't install by themselves; the \
                     app tries again in a minute",
                    e.log
                ),
            };
        }
        if loaded(&target) {
            let _ = launchctl(&["bootout", &target]);
            wait_unloaded(&target, UNLOAD_WAIT);
        }
        line = Some("updater: its LaunchAgent is written".to_string());
    }
    if loaded(&target) {
        // Loaded, and the validator says it hasn't run for an hour (only of
        // a file this look didn't just write): started once, then stuck.
        let running = || {
            launchctl(&["print", &target])
                .is_ok_and(|o| o.status.success() && control::launchd_running(&String::from_utf8_lossy(&o.stdout)))
        };
        let silent = silent && line.is_none();
        return match update::loaded_updater(silent, look.kicked(), silent && running()) {
            update::LoadedUpdater::Leave => UpdaterSet::Done(line),
            update::LoadedUpdater::Kick => {
                let kicked = launchctl(&["kickstart", &target]).is_ok_and(|o| o.status.success());
                UpdaterSet::Kicked(format!(
                    "updater: its LaunchAgent is loaded but hasn't run for an hour; {}",
                    if kicked { "started it now" } else { "starting it didn't work" }
                ))
            }
            update::LoadedUpdater::Watch => UpdaterSet::Kicked(
                "updater: its LaunchAgent runs, but hasn't finished a run for an hour; looked at again in 5 minutes"
                    .into(),
            ),
            update::LoadedUpdater::Stuck => UpdaterSet::Failed {
                words: update::UPDATER_STUCK_WORDS.into(),
                log: "updater: its LaunchAgent is loaded and was started, but still hasn't finished a run for an \
                      hour; the page asks for a report"
                    .into(),
            },
        };
    }
    // After a failed look, once: a load that fails for good (6529 Collection
    // LLC off under Allow in the Background) needn't hold up the app's
    // looks each minute.
    let waits: &[std::time::Duration] = if look.failing() { &[] } else { &update::AGENT_LOAD_WAITS };
    match bootstrap(*uid, &path, &target, waits) {
        Ok(()) => UpdaterSet::Done(Some(format!(
            "updater: its LaunchAgent is loaded; it runs every {} minutes",
            update::UPDATER_EVERY_SECS / 60
        ))),
        // The page's words as ever (the exit code); launchctl's own in the
        // log.
        Err(e) => UpdaterSet::Failed {
            words: update::updater_unloaded_words(&e.shown),
            log: format!(
                "updater: its LaunchAgent couldn't be loaded ({e}), so updates don't install by themselves; the app \
                 tries again in a minute"
            ),
        },
    }
}

/// The updater's LaunchAgent unloaded and its file removed. The log's line
/// when there was one.
fn remove_updater(path: &Path) -> update::UpdaterSet {
    use update::UpdaterSet;
    let target = format!("gui/{}/{}", uid(), update::UPDATER_AGENT);
    if !loaded(&target) && !path.exists() {
        return UpdaterSet::Done(None);
    }
    if updater_busy(&target) {
        return UpdaterSet::Busy(UPDATER_BUSY.into());
    }
    let _ = launchctl(&["bootout", &target]);
    let _ = std::fs::remove_file(path);
    UpdaterSet::Done(Some("updater: its LaunchAgent is removed, since the system service updates by hand".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(what: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("va-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn an_attach_needs_its_own_empty_folder() {
        let own = dir("mount");
        std::fs::create_dir_all(&own).unwrap();
        let first = reserve_mount(&own, 1).unwrap();
        std::fs::write(first.join("keep"), b"busy").unwrap();
        assert!(reserve_mount(&own, 1).is_err());
        let second = reserve_mount(&own, 2).unwrap();
        assert_ne!(first, second);
        assert!(std::fs::read_dir(second).unwrap().next().is_none());
        assert_eq!(std::fs::read(first.join("keep")).unwrap(), b"busy");
        std::fs::remove_dir_all(own).unwrap();
    }

    #[test]
    fn the_checked_bundle_syncs_without_following_links() {
        let d = dir("sync-bundle");
        let staged = d.join(update::MAC_BUNDLE);
        bundle_fixture(&staged, "0.1.0-rc.15");
        let res = staged.join("Contents/Resources");
        std::os::unix::fs::symlink("missing", res.join("link")).unwrap();
        sync_bundle(&staged).unwrap();
        assert_eq!(std::fs::read_link(res.join("link")).unwrap(), Path::new("missing"));
        assert_eq!(sync_bundle(&res.join("fixture")).unwrap_err().kind(), std::io::ErrorKind::NotADirectory);
        std::fs::remove_dir_all(&d).unwrap();
    }

    // Only inert fixtures. version_in reads release.json in a test build.
    fn bundle_fixture(path: &Path, version: &str) {
        let res = path.join("Contents/Resources");
        std::fs::create_dir_all(&res).unwrap();
        std::fs::write(res.join("release.json"), format!(r#"{{"version":"{version}"}}"#)).unwrap();
        std::fs::write(res.join("fixture"), version).unwrap();
    }

    fn is_fixture(path: &Path) -> bool {
        path.join("Contents/Resources/fixture").is_file()
    }

    fn check_reopened(d: &Path, bundle: &Path, current: &str, prior: &str) {
        let own = update::own_dir(d);
        let prev = own.join("previous").join(update::MAC_BUNDLE);
        let (repair, kept) = update::kept_after_mend(d, Some(bundle), &is_fixture).unwrap();
        assert_eq!(repair, None, "a second repair must do nothing");
        let kept = kept.unwrap();
        assert_eq!(kept.name, update::MAC_BUNDLE);
        assert_eq!(kept.version, prior);
        for (app, expected) in [(bundle, current), (prev.as_path(), prior)] {
            assert_eq!(update::version_in(app).as_deref(), Some(expected));
            assert_eq!(std::fs::read_to_string(app.join("Contents/Resources/fixture")).unwrap(), expected);
        }
        assert!(!own.join("previous.old").exists());
        assert!(!own.join("new").join(update::MAC_BUNDLE).exists());
    }

    #[test]
    fn native_exchange_repairs_the_replaced_bundle_before_the_next_update() {
        let d = dir("native-exchange");
        let own = update::own_dir(&d);
        let bundle = d.join("Applications").join(update::MAC_BUNDLE);
        let staged = own.join("new").join(update::MAC_BUNDLE);
        bundle_fixture(&bundle, "0.1.0-rc.14");
        bundle_fixture(&staged, "0.1.0-rc.15");
        {
            let _mark = update::SwapMark::take(&d).unwrap();
            assert_eq!(update::swap_bundles(&d, &bundle, &staged, "0.1.0-rc.14", &exchange), Ok(None));
        }
        check_reopened(&d, &bundle, "0.1.0-rc.15", "0.1.0-rc.14");

        // Leave the exact layout after the next APFS exchange and before
        // moving the replaced bundle to previous/. Reopen under a fresh mark.
        bundle_fixture(&staged, "0.1.0-rc.16");
        {
            let _mark = update::SwapMark::take(&d).unwrap();
            std::fs::rename(own.join("previous"), own.join("previous.old")).unwrap();
            std::fs::create_dir(own.join("previous")).unwrap();
            exchange(&staged, &bundle).unwrap();
        }
        {
            let _mark = update::SwapMark::take(&d).unwrap();
            assert!(update::mend_kept(&d, Some("0.1.0-rc.15"), &is_fixture).is_some());
        }
        check_reopened(&d, &bundle, "0.1.0-rc.16", "0.1.0-rc.15");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn two_renames_recover_a_missing_kept_record_on_mac() {
        let d = dir("native-two-renames");
        let own = update::own_dir(&d);
        let bundle = d.join("Applications").join(update::MAC_BUNDLE);
        let staged = own.join("new").join(update::MAC_BUNDLE);
        bundle_fixture(&bundle, "0.1.0-rc.14");
        bundle_fixture(&staged, "0.1.0-rc.15");
        {
            let _mark = update::SwapMark::take(&d).unwrap();
            let unsupported = |_: &Path, _: &Path| Err(std::io::ErrorKind::Unsupported.into());
            let note = update::swap_bundles(&d, &bundle, &staged, "0.1.0-rc.14", &unsupported).unwrap();
            assert!(note.is_some());
        }
        check_reopened(&d, &bundle, "0.1.0-rc.15", "0.1.0-rc.14");

        // Both bundles are in place, but the record has yet to be published.
        std::fs::remove_file(own.join("previous/previous.json")).unwrap();
        assert!(update::kept(&d).is_none());
        let (repair, kept) = update::kept_after_mend(&d, Some(&bundle), &is_fixture).unwrap();
        assert!(repair.is_some());
        assert_eq!(kept.unwrap().version, "0.1.0-rc.14");
        check_reopened(&d, &bundle, "0.1.0-rc.15", "0.1.0-rc.14");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The updater's LaunchAgent is a property list launchd reads.
    #[test]
    fn the_updaters_agent_lints() {
        let d = dir("updater-plist");
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(format!("{}.plist", update::UPDATER_AGENT));
        std::fs::write(
            &p,
            update::updater_plist(
                Path::new("/Applications/6529 Validator.app/Contents/Resources/validator"),
                Path::new("/Users/a & b/Library/Application Support/6529-validator"),
            ),
        )
        .unwrap();
        let out = std::process::Command::new("/usr/bin/plutil").arg("-lint").arg(&p).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
        let json = std::process::Command::new("/usr/bin/plutil")
            .args(["-convert", "json", "-o", "-"])
            .arg(&p)
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        assert_eq!(v["Label"], "io.6529.validator.updater");
        assert_eq!(v["StartInterval"], 900);
        assert_eq!(v["RunAtLoad"], true);
        assert_eq!(
            v["ProgramArguments"],
            serde_json::json!([
                "/Applications/6529 Validator.app/Contents/Resources/validator",
                "update",
                "install-ready",
                "--data-dir",
                "/Users/a & b/Library/Application Support/6529-validator"
            ])
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// What macOS tells of a running process: this test's own program,
    /// and where it runs from.
    #[test]
    fn the_holder_is_seen_through_its_process_id() {
        let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let seen = program_of(std::process::id()).map(|p| std::fs::canonicalize(&p).unwrap_or(p));
        assert_eq!(seen.as_deref(), Some(exe.as_path()));
        assert_eq!(place_of(std::process::id()), Some(Place::Lasting));
        assert_eq!(place_of(u32::MAX), None);
    }

    #[test]
    fn this_build_runs_from_a_folder_that_lasts() {
        // target/debug: neither the disk image nor macOS's temporary copy.
        assert_eq!(place(), Place::Lasting);
        // macOS 11 and later mount the system volume read-only.
        assert!(read_only(Path::new("/System")));
        assert!(!read_only(&std::env::temp_dir()));
    }

    // A small signed app with a validator that answers --version. Its
    // release.json has no version, so the check must run the program.
    fn test_bundle(path: &Path, version: &str) -> update::Wanted {
        let contents = path.join("Contents");
        let resources = contents.join("Resources");
        let programs = contents.join("MacOS");
        let program = programs.join("validator-app");
        let validator = resources.join("validator");
        std::fs::create_dir_all(&resources).unwrap();
        std::fs::create_dir_all(&programs).unwrap();
        let record = format!(r#"{{"build":"{version}"}}"#);
        std::fs::write(resources.join("release.json"), &record).unwrap();
        std::fs::write(
            contents.join("Info.plist"),
            format!(
                r#"<plist version="1.0"><dict>
                <key>CFBundleExecutable</key><string>validator-app</string>
                <key>CFBundleIdentifier</key><string>{}</string>
                <key>CFBundlePackageType</key><string>APPL</string>
                <key>CFBundleVersion</key><string>{version}</string>
                </dict></plist>"#,
                update::MAC_BUNDLE_ID
            ),
        )
        .unwrap();
        let source = path.with_extension("c");
        std::fs::write(
            &source,
            format!("#include <stdio.h>\nint main(void) {{ puts(\"validator {version}\"); return 0; }}\n"),
        )
        .unwrap();
        tool("/usr/bin/cc", &[source.as_os_str(), "-o".as_ref(), program.as_os_str()]).unwrap();
        std::fs::remove_file(source).unwrap();
        std::fs::copy(&program, &validator).unwrap();
        for item in [validator.as_path(), path] {
            tool(
                "/usr/bin/codesign",
                &["--force".as_ref(), "--timestamp=none".as_ref(), "--sign".as_ref(), "-".as_ref(), item.as_os_str()],
            )
            .unwrap();
        }
        update::Wanted { version: version.into(), software_id: commit::keccak256(record.as_bytes()), known: Vec::new() }
    }

    #[test]
    fn signed_apps_can_trade_places_and_recover_an_interrupted_trade() {
        let root = dir("app update ü");
        let app_dir = root.join("app");
        let own = update::own_dir(&app_dir);
        let bundle = root.join("Applications").join(update::MAC_BUNDLE);
        let staged = own.join("new").join(update::MAC_BUNDLE);
        let previous = own.join("previous").join(update::MAC_BUNDLE);
        let first = test_bundle(&bundle, "1.0.0");
        let mine = signed_as(&bundle, false);
        assert_eq!(mine, (Some(update::MAC_BUNDLE_ID.into()), None));
        let test_maker = |p: &Path| update::may_replace(&signed_as(p, false), &mine, true);
        let checked = |p: &Path| verify(p).is_ok() && test_maker(p).is_ok();
        let check =
            |p: &Path, want: &update::Wanted| update::check_staged(p, |b| verify(b).map(|_| ()), test_maker, want);
        let running = |now: &str, back: &str| {
            assert!(checked(&bundle) && checked(&previous));
            assert_eq!(update::version_in(&bundle).as_deref(), Some(now));
            assert_eq!(update::version_in(&previous).as_deref(), Some(back));
            assert_eq!(update::kept(&app_dir).unwrap().version, back);
            assert!(!staged.exists());
        };

        let second = test_bundle(&staged, "1.0.1");
        assert!(update::may_replace(&signed_as(&staged, false), &mine, false).is_err());
        assert!(check(&staged, &first).is_err());
        check(&staged, &second).unwrap();
        let swap = |from: &str| {
            assert_eq!(update::swap_bundles(&app_dir, &bundle, &staged, from, &exchange), Ok(None));
        };
        swap("1.0.0");
        running("1.0.1", "1.0.0");

        // Interrupt a second install just after the atomic exchange.
        let third = test_bundle(&staged, "1.0.2");
        check(&staged, &third).unwrap();
        std::fs::rename(own.join("previous"), own.join("previous.old")).unwrap();
        std::fs::create_dir(own.join("previous")).unwrap();
        exchange(&staged, &bundle).unwrap();
        assert!(update::mend_kept(&app_dir, Some("1.0.1"), &checked).is_some());
        assert_eq!(update::mend_kept(&app_dir, Some("1.0.1"), &checked), None);
        running("1.0.2", "1.0.1");

        // Go back, refuse a changed app and install a fresh successor.
        std::fs::rename(&previous, &staged).unwrap();
        check(&staged, &second).unwrap();
        swap("1.0.2");
        running("1.0.1", "1.0.2");
        let last = test_bundle(&staged, "1.0.3");
        std::fs::write(staged.join("Contents/Resources/release.json"), b"changed").unwrap();
        assert!(verify(&staged).is_err());
        assert!(check(&staged, &last).is_err());
        std::fs::remove_dir_all(&staged).unwrap();
        running("1.0.1", "1.0.2");
        test_bundle(&staged, "1.0.3");
        check(&staged, &last).unwrap();
        swap("1.0.1");
        running("1.0.3", "1.0.1");
        std::fs::remove_dir_all(root).unwrap();
    }
}
