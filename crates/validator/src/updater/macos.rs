//! The updater on a Mac: the app's own validator
//! (`6529 Validator.app/Contents/Resources/validator`), run as the user by
//! the LaunchAgent `io.6529.validator.updater`, which the app writes beside
//! the validator's own agent.
//!
//! The app's program replaces the app, as Install now does: the updater
//! runs `Contents/MacOS/validator-app --install-dmg COPY --from VERSION
//! --release VERSION --software-id ID --known VERSION=ID ...`, with no
//! window: the release to install, and the list's others, as the
//! updater's verified list gives them. That run checks the disk image's
//! notarization, the new app's signature with codesign, its bundle ID, its
//! Developer ID team, and that it is the release named, by the software ID
//! of its release.json.
//! Then it stops the validator's agent, puts the new app in place of the
//! app in one step, moves the app it replaced to the app's folder
//! (`update/previous`, the way back), and starts the agent on the new
//! program. The open app, if any, quits and opens the new one; the updater
//! then looks for it, and opens the app in the menu bar itself when it ran
//! before the swap (an install's or a way back's) and doesn't open again
//! ([`Mac::open_app_again`]), as the Windows updater does after its
//! installer. Going back swaps the apps with the kept release's own program
//! (`--roll-back`), so the release that failed doesn't make the swap. The
//! swap still runs that release's `validator --version` to read which
//! release is in place, as every swap does with the app it replaces.
//! Nothing in the app's update folder runs before it passes codesign, the
//! bundle ID and the team of this program's app ([`check_app`]).
//!
//! Everything here is the user's, the updater's folder too: on a Mac the
//! updater can keep nothing from the validator, and claims nothing of the
//! kind. A user who can't replace the app (a standard account, with the app
//! in /Applications) gets one line instead ([`blocked_line`]).

// Compiled in every system's tests (src/updater/mod.rs), so its rules are
// tested on every machine; only a Mac runs it.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use super::{Ctx, Log, System};
use node_api::install::Install;
use node_api::sm::auto::Installed;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The app's name, as its bundle and the app's folder name it.
const APP: &str = "6529 Validator";

/// The longest the app's program may take to replace the app. Its own
/// waits are at most 2 minutes for the open app to finish with the
/// validator's agent and 80 seconds for the validator to stop; the checks
/// of the disk image and the copy of the new app take a minute or two.
pub const SWAP_LIMIT: Duration = Duration::from_secs(15 * 60);

/// How many times going back is tried when it ends for a passing cause,
/// such as a validator that didn't stop in time.
const BACK_TRIES: u32 = 3;

/// The wait between them.
const BACK_WAIT: Duration = Duration::from_secs(30);

/// The app's swap mark in its update folder, as crates/app's
/// `update::SWAP_MARK`: the process that replaces the app's bundle holds it
/// locked (Install now, Go back, `--install-dmg` and `--roll-back`).
const SWAP_MARK: &str = "swapping";

/// How long the updater waits for the app's swap mark, as the app does
/// (crates/app's `update::SWAP_MARK_WAIT`).
const SWAP_MARK_WAIT: Duration = Duration::from_secs(120);

/// How a program the updater ran ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    /// Its exit code; `None` when a signal ended it.
    pub code: Option<i32>,
    /// What it wrote on standard output.
    pub stdout: String,
    /// What it wrote on standard error.
    pub stderr: String,
}

/// Runs a program with its arguments and waits, at most the time given.
/// `Err` says how it ended when it couldn't start or didn't end in time.
type Runner = Box<dyn Fn(&Path, &[OsString], Duration) -> Result<Ran, End>>;

/// Whether the app at a path passes the checks before anything of it runs;
/// the words when not.
type AppCheck = Box<dyn Fn(&Path) -> Result<(), String>>;

/// Loads the validator's own agent for the node's data folder given, unless
/// the holder stopped it, and returns the log's words. With `true`, the app
/// moved under the agent, so an agent found loaded restarts.
type AgentStarter = Box<dyn Fn(&Path, bool) -> String>;

/// Each run's look at the validator's own agent for the node's data folder
/// given ([`keep_agent`]): the log's words when it did something.
type AgentKeeper = Box<dyn Fn(&Path) -> Option<String>>;

/// The pids of the processes that run the app's program at a bundle as the
/// app ([`apps_running`]).
type AppsRunning = Box<dyn Fn(&Path) -> Vec<u32>>;

/// Whether launchd has the app's Start at login job ([`LOGIN_AGENT`]) for
/// user `uid`, running the program of the app at the bundle given
/// ([`login_job`]).
type LoginJob = Box<dyn Fn(u32, &Path) -> bool>;

/// Runs one command that opens the app ([`app_start_argv`]), within
/// [`OPEN_LIMIT`] ([`start_app`]): why not, when it fails.
type AppStarter = Box<dyn Fn(&[String]) -> Result<(), String>>;

/// How often [`Mac::open_app_again`] looks for the app, and how many times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AppWaits {
    /// Between looks.
    every: Duration,
    /// Looks for the app to open again by itself, after the first: the app
    /// a swap asked to quit opens the new one once it has ended, and waits
    /// up to a minute for that (crates/app's `update::reopen_command`).
    itself: u32,
    /// Looks for an app the updater opened, after the first.
    opened: u32,
}

/// [`AppWaits`]: a look every 2 seconds, for 90 seconds for the app's own
/// reopen, then 20 for each of the updater's.
const APP_WAITS: AppWaits = AppWaits { every: Duration::from_secs(2), itself: 45, opened: 10 };

/// The longest a command that opens the app (`launchctl`, `open`) may take
/// before it is stopped: a hung one would hold up this run, and every run
/// after it.
const OPEN_LIMIT: Duration = Duration::from_secs(30);

/// The app's own LaunchAgent, Start at login (crates/app's
/// `autostart::MAC_LABEL`): `validator-app --background` at login, with no
/// KeepAlive, so nothing starts it again after the app quits.
const LOGIN_AGENT: &str = "io.6529.validator.app";

/// The app's flag for the menu bar alone, with no window (crates/app's
/// `autostart::BACKGROUND`).
const BACKGROUND: &str = "--background";

/// The app's flags for the updater's runs of its program (crates/app's
/// `parse_headless`): such a run swaps apps, and is no app in the menu bar.
const UPDATE_RUNS: [&str; 2] = ["--install-dmg", "--roll-back"];

/// The updater on this Mac.
pub struct Mac {
    /// `…/6529 Validator.app`, as this program found it when it started.
    bundle: PathBuf,
    /// The updater's folder (`node_api::install::updater_dir`), in the
    /// app's folder.
    own: PathBuf,
    /// Runs the app's program; a test's stand-in.
    run: Runner,
    /// Whether this user may write a folder; a test's stand-in.
    writable: fn(&Path) -> bool,
    /// The volume a path is on, when the system says; a test's stand-in.
    volume: fn(&Path) -> Option<u64>,
    /// Loads the validator's agent after a swap cut short; a test's
    /// stand-in.
    start_agent: AgentStarter,
    /// Loads the validator's agent at each run when the holder means it to
    /// run and nothing runs it ([`keep_agent`]); a test's stand-in.
    keep: AgentKeeper,
    /// The wait before going back again ([`BACK_WAIT`]).
    wait: Duration,
    /// Whether an app in the app's update folder may run ([`check_app`]);
    /// a test's stand-in.
    check: AppCheck,
    /// How long [`Mac::clear_failing`] waits for the app's swap mark
    /// ([`SWAP_MARK_WAIT`]).
    mark_wait: Duration,
    /// The app's processes ([`apps_running`]); a test's stand-in.
    apps: AppsRunning,
    /// Whether launchd's Start at login job runs this app ([`login_job`]);
    /// a test's stand-in.
    login_job: LoginJob,
    /// Runs a command that opens the app ([`start_app`]); a test's
    /// stand-in.
    start_app: AppStarter,
    /// [`Mac::open_app_again`]'s waits ([`APP_WAITS`]).
    app_waits: AppWaits,
}

/// This Mac's updater, when this program is the app's own validator.
pub fn here() -> Option<Mac> {
    let bundle = bundle_of(&std::env::current_exe().ok()?)?;
    let own = node_api::install::updater_dir_here(Install::MacApp)?;
    // The team of the app in place, this program's own, as the app's check
    // takes it: read before any swap of this run can put another app there.
    let team = codesign_ids(&bundle).1;
    Some(Mac {
        bundle,
        own,
        run: Box::new(run_program),
        writable: may_write,
        volume: volume_of,
        start_agent: Box::new(load_agent),
        keep: Box::new(keep_agent),
        wait: BACK_WAIT,
        check: Box::new(move |app| check_app(app, team.as_deref())),
        mark_wait: SWAP_MARK_WAIT,
        apps: Box::new(apps_running),
        login_job: Box::new(login_job),
        start_app: Box::new(|argv| start_app(argv, OPEN_LIMIT)),
        app_waits: APP_WAITS,
    })
}

/// The validator's own LaunchAgent (the app's), loaded unless the holder
/// stopped it: on file, or switched off in launchd, which then goes on file
/// too, as the app puts it. The app's swap starts it; this is for a run of
/// the app's program cut short before it did. Never while an update of the
/// app holds its mark (the app's `update::SwapMark`). `moved`: an agent
/// found loaded restarts, on the app in place.
#[cfg(unix)]
fn load_agent(data: &Path, moved: bool) -> String {
    use std::os::unix::fs::MetadataExt as _;
    if super::stopped_on_file(&node_api::DataDir::new(data)) != Some(false) {
        return "the validator stays stopped, as the holder left it".into();
    }
    if Path::new(DAEMON_PLIST).exists() {
        return "this Mac runs the validator as a system service, so the app's agent stays as it is".into();
    }
    let own = node_api::install::updater_dir_here(Install::MacApp);
    let (swapping, _no_swap) = own.as_deref().map_or((false, None), hold_no_swap);
    if swapping {
        return "an update of the app is under way, which starts the validator's agent".into();
    }
    // The data folder is the user's own, and launchd's domain is the user's.
    let (Some(home), Ok(meta)) = (std::env::var_os("HOME"), std::fs::metadata(data)) else {
        return "the validator's agent is left to the app, which starts it when it opens".into();
    };
    let domain = format!("gui/{}", meta.uid());
    let target = format!("{domain}/{AGENT}");
    if launchctl(&["print", &target]).is_ok_and(|o| o.status.success()) {
        if !moved {
            return "the validator's agent is loaded".into();
        }
        return match launchctl(&["kickstart", "-k", &target]) {
            Ok(o) if o.status.success() => "the validator's agent restarted on the app in place".into(),
            _ => "the validator's agent is loaded, and didn't restart".into(),
        };
    }
    if launchd_off(&domain) {
        return match crate::service::record_in(data, true) {
            Ok(()) => "the validator stays stopped, as the holder left it; the Stop is on file now".into(),
            Err(e) => format!("the validator stays stopped, as the holder left it ({e})"),
        };
    }
    // Asked again before each try: the holder's Stop during the waits ends
    // them.
    let still = || super::stopped_on_file(&node_api::DataDir::new(data)) == Some(false);
    match bootstrap(&domain, &target, &agent_plist(Path::new(&home)), &BOOTSTRAP_WAITS, &still) {
        LoadEnd::Loaded => "the validator's agent is loaded again".into(),
        LoadEnd::NotWanted => {
            "the holder stopped the validator while its agent was being loaded: it stays stopped".into()
        }
        LoadEnd::Failed(why) => {
            format!("the validator's agent couldn't be loaded ({why}); the updater's next run tries again")
        }
    }
}

#[cfg(not(unix))]
fn load_agent(_data: &Path, _moved: bool) -> String {
    "no launchd on this system".into()
}

/// The validator's own LaunchAgent's label (crates/app `control::MAC_AGENT`).
const AGENT: &str = "io.6529.validator.agent";

/// The system daemon's file (`sudo validator service install`): then the
/// app's agent is none of the updater's business.
const DAEMON_PLIST: &str = "/Library/LaunchDaemons/io.6529.validator.plist";

/// The validator's own agent's file in the home folder `home`.
fn agent_plist(home: &Path) -> PathBuf {
    home.join("Library").join("LaunchAgents").join(format!("{AGENT}.plist"))
}

/// The app's mark of Quit for an update in its update folder (crates/app
/// `update::QUIT_MARK`): the holder replaces the app in Finder, which
/// refuses while the validator runs from it.
const QUIT_MARK: &str = "quit-for-update";

/// After Quit for an update, no run of the updater loads the validator's
/// agent again until the app next opens, which takes the mark off, or for
/// this long at most: the holder's time to replace the app, whenever they
/// get to it. After it the validator runs again from the app in place, so a
/// Quit for an update left as it was doesn't stop it for good.
pub const QUIT_HOLD: u64 = 12 * 60 * 60;

/// The updater's record, in its folder, of its last failed load of the
/// validator's agent: `<Unix seconds>\n<why>` ([`LoadFailed`]).
const LOAD_FAILED_FILE: &str = "agent-load-failed";

/// After a failed load of the validator's agent, the next runs within this
/// long try once, without [`BOOTSTRAP_WAITS`]: a load that fails for good
/// (6529 Collection LLC switched off under Allow in the Background, in
/// System Settings' Login Items) would cost each run 30 seconds.
pub const LOAD_FAILED_RECENT: u64 = 60 * 60;

/// [`LOAD_FAILED_FILE`]: when the last load failed, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadFailed {
    /// When (Unix seconds).
    pub at: u64,
    /// Why, as the log said it.
    pub why: String,
}

impl LoadFailed {
    /// The record's bytes, read back; `None` for anything else.
    pub fn parse(bytes: &[u8]) -> Option<LoadFailed> {
        let (at, why) = std::str::from_utf8(bytes).ok()?.split_once('\n')?;
        Some(LoadFailed { at: at.trim().parse().ok()?, why: why.trim().to_string() })
    }

    /// Its bytes.
    pub fn bytes(&self) -> Vec<u8> {
        format!("{}\n{}\n", self.at, self.why).into_bytes()
    }
}

/// The waits of a load at `now` after the last failed one, `last`: none
/// within [`LOAD_FAILED_RECENT`] of it, else [`BOOTSTRAP_WAITS`].
pub fn load_waits(last: Option<&LoadFailed>, now: u64) -> &'static [Duration] {
    if last.is_some_and(|l| now.saturating_sub(l.at) < LOAD_FAILED_RECENT) {
        &[]
    } else {
        &BOOTSTRAP_WAITS
    }
}

/// How a load of the validator's agent came out ([`retry_load`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadEnd {
    /// launchd has it.
    Loaded,
    /// The holder stopped it, or chose Quit for an update, meanwhile: no
    /// try after that.
    NotWanted,
    /// Every try failed: the last one's words.
    Failed(String),
}

/// A load tried once, then again after each of `waits` while it fails, each
/// try first asking `still` whether the holder still means it to run (a
/// Stop, or Quit for an update, can come during the waits). A try that
/// fails, with launchd having the agent by then (`loaded`), counts as
/// loaded. `sleep` waits; a test's stand-in.
pub fn retry_load(
    waits: &[Duration],
    still: &dyn Fn() -> bool,
    try_once: &mut dyn FnMut() -> Result<(), String>,
    loaded: &dyn Fn() -> bool,
    sleep: &dyn Fn(Duration),
) -> LoadEnd {
    let mut failed = String::new();
    for (i, wait) in std::iter::once(Duration::ZERO).chain(waits.iter().copied()).enumerate() {
        if i > 0 {
            sleep(wait);
            if !still() {
                return LoadEnd::NotWanted;
            }
        }
        match try_once() {
            Ok(()) => return LoadEnd::Loaded,
            Err(_) if loaded() => return LoadEnd::Loaded,
            Err(why) => failed = why,
        }
    }
    LoadEnd::Failed(failed)
}

/// The app's swap mark held shared, as the app's own `SwapMark::shared`
/// holds it, made when missing so the hold really keeps a swap from
/// beginning: `(swapping, hold)`, `swapping` while a swap holds it.
fn hold_no_swap(own: &Path) -> (bool, Option<std::fs::File>) {
    let dir = app_dir(own).join("update");
    let opened = std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(SWAP_MARK)));
    // A mark that can't be made or locked holds no swap either.
    let Ok(file) = opened else { return (false, None) };
    match file.try_lock_shared() {
        Ok(()) => (false, Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => (true, None),
        Err(std::fs::TryLockError::Error(_)) => (false, Some(file)),
    }
}

/// The waits between tries of `launchctl bootstrap`: launchd refuses one
/// for a moment after a bootout of the same label (exit 5 or 37). About 30
/// seconds in all, with backoff, as the app's start of the agent after a
/// swap (crates/app `update::AGENT_START_WAITS`).
pub const BOOTSTRAP_WAITS: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(15),
];

/// What a run of the updater does about the validator's own agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
    /// Nothing: it is loaded, or isn't the updater's to load now.
    Leave,
    /// Put the holder's Stop on file and leave it stopped: launchd has the
    /// agent switched off with no Stop on file (an older app's Stop, or
    /// one whose record couldn't be written).
    RecordStop,
    /// Load it: the holder means it to run, and launchd doesn't have it.
    Load,
}

/// The facts [`keep_step`] reads first, all from files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepFacts {
    /// The holder's intent as the data folder keeps it
    /// (`service_sm::intent::read`); `None`: a file can't be looked at.
    pub intent: Option<node_api::sm::intent::Intent>,
    /// The agent's file is in `~/Library/LaunchAgents`: the app set it up.
    pub agent_file: bool,
    /// The system daemon is installed.
    pub daemon: bool,
    /// An update of the app holds its swap mark: the swap starts the agent.
    pub swapping: bool,
    /// How long ago the holder chose Quit for an update, by the app's mark;
    /// `None`: no mark, or one dated ahead of the clock.
    pub quit_ago: Option<u64>,
}

/// What each run does about the validator's own agent. Only the holder's
/// [`Intent::Run`](node_api::sm::intent::Intent::Run) loads it, the state
/// in which the validator runs and starts with the machine: a Stop on file
/// or a folder not set up yet stays as it is, as every install leaves them
/// (service-sm's intent machine; nothing here changes its rules). Nor
/// while the system daemon runs the validator, an update of the app is
/// under way (its swap starts the agent), or within [`QUIT_HOLD`] of Quit
/// for an update. `loaded` and `disabled` ask launchd, and are asked only
/// when they count, in that order.
pub fn keep_step(f: KeepFacts, loaded: impl FnOnce() -> bool, disabled: impl FnOnce() -> bool) -> Keep {
    let run = f.intent == Some(node_api::sm::intent::Intent::Run);
    let held = f.quit_ago.is_some_and(|ago| ago < QUIT_HOLD);
    if !run || !f.agent_file || f.daemon || f.swapping || held || loaded() {
        return Keep::Leave;
    }
    if disabled() {
        return Keep::RecordStop;
    }
    Keep::Load
}

/// The holder's intent as the data folder `data` keeps it, `None` when a
/// file there can't be looked at (which leaves the validator as it is).
pub fn intent_in(data: &Path) -> Option<node_api::sm::intent::Intent> {
    use node_api::sm::intent::{read, Files, NEW_FILE, STOPPED_FILE};
    let on_file = |name: &str| match std::fs::symlink_metadata(data.join(name)) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    };
    Some(read(Files { stopped: on_file(STOPPED_FILE)?, new: on_file(NEW_FILE)? }))
}

/// How long ago, at `now` (Unix seconds), the holder chose Quit for an
/// update, by the time of the app's mark beside the updater's folder
/// `own`.
pub fn quit_ago(own: &Path, now: u64) -> Option<u64> {
    let at = std::fs::metadata(app_dir(own).join("update").join(QUIT_MARK)).ok()?.modified().ok()?;
    now.checked_sub(at.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs())
}

/// Runs launchctl with `args`, nothing on its input.
#[cfg(unix)]
fn launchctl(args: &[&str]) -> std::io::Result<std::process::Output> {
    std::process::Command::new("/bin/launchctl").args(args).stdin(std::process::Stdio::null()).output()
}

/// Whether launchd has the validator's agent switched off in `domain`.
#[cfg(unix)]
fn launchd_off(domain: &str) -> bool {
    launchctl(&["print-disabled", domain])
        .is_ok_and(|o| crate::service::launchd_disabled(&String::from_utf8_lossy(&o.stdout), AGENT))
}

/// `launchctl bootstrap DOMAIN PLIST` ([`retry_load`]): tried again after
/// each of `waits` while it fails and `still` says the holder means the
/// validator to run.
#[cfg(unix)]
fn bootstrap(domain: &str, target: &str, plist: &Path, waits: &[Duration], still: &dyn Fn() -> bool) -> LoadEnd {
    let plist = plist.display().to_string();
    let mut try_once = || match launchctl(&["bootstrap", domain, &plist]) {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!("launchctl exit code {}", o.status.code().unwrap_or(-1))),
        Err(e) => Err(format!("launchctl couldn't run ({e})")),
    };
    let loaded = || launchctl(&["print", target]).is_ok_and(|o| o.status.success());
    retry_load(waits, still, &mut try_once, &loaded, &std::thread::sleep)
}

/// Each run's look at the validator's own agent ([`keep_step`]): loaded
/// again when the holder means it to run and launchd doesn't have it, as
/// after a swap whose start of it failed (17 Nov: updated, and nothing ran
/// until the app was opened). The log's words when it did something;
/// nothing when it is loaded, or stays as it is. Held under the app's swap
/// mark, shared, so no swap begins meanwhile.
#[cfg(unix)]
fn keep_agent(data: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt as _;
    let own = node_api::install::updater_dir_here(Install::MacApp)?;
    let (swapping, _no_swap) = hold_no_swap(&own);
    // The data folder is the user's own, and launchd's domain is the user's.
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty())?;
    let uid = std::fs::metadata(data).ok()?.uid();
    let plist = agent_plist(Path::new(&home));
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let facts = KeepFacts {
        intent: intent_in(data),
        agent_file: plist.is_file(),
        daemon: Path::new(DAEMON_PLIST).exists(),
        swapping,
        quit_ago: quit_ago(&own, now()),
    };
    let (domain, target) = (format!("gui/{uid}"), format!("gui/{uid}/{AGENT}"));
    match keep_step(facts, || launchctl(&["print", &target]).is_ok_and(|o| o.status.success()), || launchd_off(&domain))
    {
        Keep::Leave => None,
        Keep::RecordStop => Some(match crate::service::record_in(data, true) {
            Ok(()) => {
                "the validator's agent is switched off in launchd: it stays stopped, and the Stop is on file now".into()
            }
            Err(e) => format!("the validator's agent is switched off in launchd: it stays stopped ({e})"),
        }),
        Keep::Load => {
            // Asked again before each try: a Stop, or Quit for an update,
            // during the waits ends them.
            let still = || {
                intent_in(data) == Some(node_api::sm::intent::Intent::Run)
                    && quit_ago(&own, now()).is_none_or(|ago| ago >= QUIT_HOLD)
            };
            let record = own.join(LOAD_FAILED_FILE);
            let last = std::fs::read(&record).ok().and_then(|b| LoadFailed::parse(&b));
            let end = bootstrap(&domain, &target, &plist, load_waits(last.as_ref(), now()), &still);
            keep_said(&record, last.as_ref(), end, now())
        }
    }
}

/// What the log says of a load at `now` that ended so, after the last
/// failed one, `last`, kept in `record`: a failure once for as long as it
/// fails the same way, and again when its words change.
#[cfg_attr(not(unix), allow(dead_code))]
fn keep_said(record: &Path, last: Option<&LoadFailed>, end: LoadEnd, now: u64) -> Option<String> {
    match end {
        LoadEnd::Loaded => {
            let _ = std::fs::remove_file(record);
            Some("the validator's agent wasn't loaded, and the holder means it to run: loaded again".into())
        }
        LoadEnd::NotWanted => {
            Some("the holder stopped the validator while its agent was being loaded: it stays stopped".into())
        }
        LoadEnd::Failed(why) => {
            let again = last.is_some_and(|l| l.why == why);
            let _ = std::fs::write(record, LoadFailed { at: now, why: why.clone() }.bytes());
            (!again).then(|| {
                format!(
                    "the validator's agent isn't loaded, and couldn't be loaded ({why}); each run tries again, and \
                     says so here once while it fails the same way"
                )
            })
        }
    }
}

#[cfg(not(unix))]
fn keep_agent(_data: &Path) -> Option<String> {
    None
}

/// The app's bundle, when `exe` is its validator
/// (`….app/Contents/Resources/validator`).
pub fn bundle_of(exe: &Path) -> Option<PathBuf> {
    match Install::of("macos", std::env::consts::ARCH, exe)? {
        Install::MacApp => Some(exe.parent()?.parent()?.parent()?.to_path_buf()),
        _ => None,
    }
}

/// The line for a Mac account that can't replace the app in `folder`: the
/// Update page's Install now opens the download in Finder, and replacing
/// the app there asks for an administrator's name and password.
pub fn blocked_line(folder: &Path) -> String {
    let name = folder.file_name().map_or_else(|| folder.display().to_string(), |n| n.to_string_lossy().into_owned());
    format!(
        "This Mac account can't replace {APP} in {name}, so updates don't install by themselves. Install each one \
         from the Update page, with an administrator's name and password."
    )
}

/// The line for an app on another volume than this account's home folder,
/// where the updater keeps its copy and the app keeps the release before:
/// the swap moves apps by renames, which can't cross volumes. Install now
/// opens the download in Finder there.
pub fn other_disk_line() -> String {
    format!(
        "{APP} is on a different disk from this Mac account's home folder, so updates don't install by \
         themselves. Install each one from the Update page."
    )
}

/// The volume `p`, or its nearest folder that exists, is on.
#[cfg(unix)]
fn volume_of(p: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    p.ancestors().find_map(|q| std::fs::metadata(q).ok()).map(|m| m.dev())
}

#[cfg(not(unix))]
fn volume_of(_p: &Path) -> Option<u64> {
    None
}

/// Whether this user may write `p`, as access(2) answers for the user:
/// `test -w`, so the validator stays free of unsafe code.
fn may_write(p: &Path) -> bool {
    std::process::Command::new("/bin/test")
        .arg("-w")
        .arg(p)
        .stdin(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// This user's ID: the updater runs as the app's user.
#[cfg(unix)]
#[allow(unsafe_code)]
fn my_uid() -> u32 {
    // SAFETY: getuid has no preconditions and can't fail.
    unsafe { libc::getuid() }
}

#[cfg(not(unix))]
fn my_uid() -> u32 {
    0
}

/// The command that opens the app at `bundle` again in the menu bar for
/// user `uid`: launchd's Start at login job when it runs this app
/// (`login_job`), as at login; else `open -g`, which leaves whatever is in
/// front where it is, with the app's `--background`.
pub fn app_start_argv(uid: u32, login_job: bool, bundle: &Path) -> Vec<String> {
    if login_job {
        return vec!["/bin/launchctl".into(), "kickstart".into(), format!("gui/{uid}/{LOGIN_AGENT}")];
    }
    vec!["/usr/bin/open".into(), "-g".into(), bundle.display().to_string(), "--args".into(), BACKGROUND.into()]
}

/// The app's program in `bundle`.
fn app_program(bundle: &Path) -> PathBuf {
    bundle.join("Contents").join("MacOS").join("validator-app")
}

/// Whether `launchctl print`'s words for a job (`print`) say it runs
/// `program`: its `program = ` line, or else the first of its `arguments`.
pub fn login_job_runs(print: &str, program: &Path) -> bool {
    let lines: Vec<&str> = print.lines().map(str::trim).collect();
    let named = lines.iter().find_map(|l| l.strip_prefix("program = "));
    let first = lines.iter().position(|l| *l == "arguments = {").and_then(|i| lines.get(i + 1).copied());
    named.or(first).is_some_and(|p| Path::new(p) == program)
}

/// Whether launchd has the app's Start at login job for user `uid`, and it
/// runs the program of the app at `bundle` ([`login_job_runs`]): a job
/// written by an app since moved elsewhere would open no app, or another.
#[cfg(unix)]
fn login_job(uid: u32, bundle: &Path) -> bool {
    let args: [OsString; 2] = ["print".into(), format!("gui/{uid}/{LOGIN_AGENT}").into()];
    run_named(Path::new("/bin/launchctl"), &args, OPEN_LIMIT, "launchctl")
        .is_ok_and(|r| r.code == Some(0) && login_job_runs(&r.stdout, &app_program(bundle)))
}

#[cfg(not(unix))]
fn login_job(_uid: u32, _bundle: &Path) -> bool {
    false
}

/// Runs `argv` (a command of [`app_start_argv`]) and waits, `limit` at
/// most ([`run_named`]): why not, when it fails or doesn't end in time.
fn start_app(argv: &[String], limit: Duration) -> Result<(), String> {
    let Some((program, args)) = argv.split_first() else { return Err("no command".into()) };
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    match run_named(Path::new(program), &args, limit, program) {
        Ok(ran) if ran.code == Some(0) => Ok(()),
        Ok(ran) => {
            let said = ran.stderr.trim();
            Err(format!(
                "{} ended with code {}{}",
                argv.join(" "),
                ran.code.map_or_else(|| "none (a signal)".into(), |c| c.to_string()),
                if said.is_empty() { String::new() } else { format!(": {said}") }
            ))
        }
        Err(End::Again(why) | End::Failed(why)) => Err(why),
        Err(End::Swapped) => Err(format!("{program} said nothing")),
    }
}

/// Of `procs`, each process's pid and program, the pids that run `program`
/// as the app: not the updater's runs of it ([`UPDATE_RUNS`]), by their
/// arguments (`args_of`, asked only of those). One whose arguments can't be
/// read isn't counted: macOS reads them for this user's processes only, so
/// that is another user's app, as with two people logged in.
pub fn app_pids(
    program: &Path,
    procs: impl IntoIterator<Item = (u32, Option<PathBuf>)>,
    args_of: impl Fn(u32) -> Option<Vec<String>>,
) -> Vec<u32> {
    procs
        .into_iter()
        .filter(|(_, p)| p.as_deref() == Some(program))
        .map(|(pid, _)| pid)
        .filter(|&pid| args_of(pid).is_some_and(|args| !args.iter().any(|a| UPDATE_RUNS.contains(&a.as_str()))))
        .collect()
}

/// The arguments, the program's first, in macOS's answer to
/// `kern.procargs2`: argc as a native int, the program's path, NULs to
/// align, then argc strings, each ended by a NUL (the environment follows).
/// `None` for an answer cut short.
pub fn procargs_argv(buf: &[u8]) -> Option<Vec<String>> {
    let (argc, rest) = buf.split_first_chunk::<4>()?;
    let argc = usize::try_from(i32::from_ne_bytes(*argc)).ok()?;
    let rest = &rest[rest.iter().position(|&b| b == 0)?..];
    let rest = &rest[rest.iter().position(|&b| b != 0)?..];
    let argv: Vec<String> =
        rest.split(|&b| b == 0).take(argc).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
    (argv.len() == argc).then_some(argv)
}

/// The pids of the processes that run the app's program at `bundle` as the
/// app ([`app_pids`]): of every process macOS lists, by its program
/// (`proc_pidpath`, which follows the program's folder when a swap moves
/// it) and its arguments.
#[cfg(target_os = "macos")]
fn apps_running(bundle: &Path) -> Vec<u32> {
    let program = app_program(bundle);
    let program = std::fs::canonicalize(&program).unwrap_or(program);
    // Each program of the app's name as the file system resolves it, as
    // the app's path is.
    let seen = |pid| {
        program_of(pid).map(|p| {
            if p.file_name() == program.file_name() {
                std::fs::canonicalize(&p).unwrap_or(p)
            } else {
                p
            }
        })
    };
    app_pids(&program, all_pids().into_iter().map(|pid| (pid, seen(pid))), args_of)
}

#[cfg(not(target_os = "macos"))]
fn apps_running(_bundle: &Path) -> Vec<u32> {
    Vec::new()
}

/// Every process's pid (`proc_listallpids`).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn all_pids() -> Vec<u32> {
    // SAFETY: with no buffer, proc_listallpids only counts.
    let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    let Ok(n) = usize::try_from(n) else { return Vec::new() };
    // Room for processes started meanwhile.
    let mut pids: Vec<libc::c_int> = vec![0; n + 64];
    let Ok(size) = libc::c_int::try_from(pids.len() * std::mem::size_of::<libc::c_int>()) else {
        return Vec::new();
    };
    // SAFETY: proc_listallpids writes at most `size` bytes into `pids` and
    // returns how many pids it wrote.
    let got = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), size) };
    let got = usize::try_from(got).unwrap_or(0).min(pids.len());
    pids[..got].iter().filter_map(|&p| u32::try_from(p).ok()).filter(|&p| p > 0).collect()
}

/// The program process `pid` runs (`proc_pidpath`), as crates/app's
/// `sys::macos::program_of`.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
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

/// The arguments of process `pid` (`kern.procargs2`, [`procargs_argv`]);
/// `None` when macOS doesn't say.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn args_of(pid: u32) -> Option<Vec<String>> {
    let pid = libc::c_int::try_from(pid).ok()?;
    let mut argmax: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
    // SAFETY: sysctl writes at most `size` bytes, one int, into `argmax`.
    let read = unsafe {
        libc::sysctl(mib.as_mut_ptr(), 2, std::ptr::from_mut(&mut argmax).cast(), &mut size, std::ptr::null_mut(), 0)
    };
    if read != 0 {
        return None;
    }
    let mut buf = vec![0u8; usize::try_from(argmax).ok()?];
    let mut size = buf.len();
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    // SAFETY: sysctl writes at most `size` bytes into `buf` and sets `size`
    // to how many it wrote.
    let read =
        unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &mut size, std::ptr::null_mut(), 0) };
    if read != 0 {
        return None;
    }
    buf.truncate(size);
    procargs_argv(&buf)
}

/// Runs `program` and waits, at most `limit`: then it is stopped, by its
/// own process, and the next run tries again ([`End::Again`]; the app
/// detaches the disk image it left).
fn run_program(program: &Path, args: &[OsString], limit: Duration) -> Result<Ran, End> {
    run_named(program, args, limit, "the app's program")
}

/// Only the updater's read end is nonblocking. The program still has an
/// ordinary pipe and can write while we collect the other stream.
#[cfg(unix)]
#[allow(unsafe_code)]
fn output_pipe() -> std::io::Result<(std::io::PipeReader, std::io::PipeWriter)> {
    use std::os::fd::AsRawFd as _;
    let (reader, writer) = std::io::pipe()?;
    let fd = reader.as_raw_fd();
    // SAFETY: reader owns this open descriptor through both calls. F_GETFL
    // takes no argument and F_SETFL takes the integer flags below.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((reader, writer))
}

/// Keep at most one extra byte to distinguish overly long output. Drain
/// both streams even then, so the app can finish an installation.
const OUTPUT_LIMIT: usize = 1024 * 1024;

fn read_chunk(pipe: &mut impl std::io::Read, bytes: &mut Vec<u8>) -> std::io::Result<bool> {
    use std::io::ErrorKind;
    let mut buf = [0; 16384];
    match pipe.read(&mut buf) {
        Ok(0) => Ok(true),
        Ok(n) => {
            bytes.extend_from_slice(&buf[..n.min(OUTPUT_LIMIT + 1 - bytes.len())]);
            Ok(false)
        }
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(false),
        Err(e) => Err(e),
    }
}

/// A single budget covers the program and both nonblocking readers. Read
/// one chunk per stream per pass. Only reap after both reach EOF so that
/// the process group remains ours to stop if the deadline expires.
fn collect_program(
    mut out: impl std::io::Read,
    mut err: impl std::io::Read,
    mut status: impl FnMut() -> std::io::Result<Option<std::process::ExitStatus>>,
    mut remaining: impl FnMut() -> Duration,
    mut pause: impl FnMut(Duration),
) -> std::io::Result<Option<Ran>> {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let (mut out_done, mut err_done) = (false, false);
    while !remaining().is_zero() {
        let before = (stdout.len(), stderr.len());
        out_done = out_done || read_chunk(&mut out, &mut stdout)?;
        err_done = err_done || read_chunk(&mut err, &mut stderr)?;
        let finished = if out_done && err_done { status()? } else { None };
        if let Some(s) = finished {
            if stdout.len() > OUTPUT_LIMIT || stderr.len() > OUTPUT_LIMIT {
                return Err(std::io::Error::other("the program's output was too long"));
            }
            return Ok(Some(Ran {
                code: s.code(),
                stdout: String::from_utf8(stdout).unwrap_or_default(),
                stderr: String::from_utf8(stderr).unwrap_or_default(),
            }));
        }
        if before == (stdout.len(), stderr.len()) {
            pause(remaining().min(Duration::from_millis(20)));
        }
    }
    Ok(None)
}

/// [`run_program`], with `what` naming the program in its words.
#[cfg(unix)]
fn run_named(program: &Path, args: &[OsString], limit: Duration, what: &str) -> Result<Ran, End> {
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};
    let until = Instant::now() + limit;
    let pipe = || output_pipe().map_err(|e| End::Again(format!("{what} couldn't set up output ({e})")));
    let (out, stdout) = pipe()?;
    let (err, stderr) = pipe()?;
    // Drop the command's copies of the writers as soon as it starts.
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .process_group(0)
        .spawn()
        .map_err(|e| {
            let why = format!("{what} couldn't run ({e})");
            if e.kind() == std::io::ErrorKind::NotFound {
                End::Failed(why)
            } else {
                End::Again(why)
            }
        })?;
    let result = collect_program(
        out,
        err,
        || child.try_wait(),
        || until.saturating_duration_since(Instant::now()),
        std::thread::sleep,
    );
    let why = match result {
        Ok(Some(ran)) => return Ok(ran),
        Ok(None) => format!("{what} didn't end within {}", span(limit)),
        Err(e) => {
            let why = format!("{what} couldn't be waited for ({e})");
            // A completed command may have returned an output error. Never
            // signal its group after reaping it.
            if !matches!(child.try_wait(), Ok(None)) {
                return Err(End::Again(why));
            }
            why
        }
    };
    kill_group(child.id());
    let _ = child.kill();
    // The readers are closed. Never wait for shutdown under the update lock.
    if matches!(child.try_wait(), Ok(None)) {
        let _ = std::thread::Builder::new().spawn(move || child.wait());
    }
    Err(End::Again(why))
}

#[cfg(not(unix))]
fn run_named(_program: &Path, _args: &[OsString], _limit: Duration, what: &str) -> Result<Ran, End> {
    Err(End::Failed(format!("{what} requires macOS")))
}

/// Stops process group `pgid` with SIGKILL: the app's program, which
/// leads it (`process_group(0)`), and the tools it started. killpg names
/// the group itself and nothing else. kill(1) is no substitute: procps'
/// reads `kill -KILL -PID` as a signal to the caller's own group.
#[cfg(unix)]
#[allow(unsafe_code)]
fn kill_group(pgid: u32) {
    // Never 0 or 1 (the caller's group, every process), which a child's
    // group can't be.
    let Some(pgid) = libc::pid_t::try_from(pgid).ok().filter(|p| *p > 1) else { return };
    // SAFETY: killpg takes two integers and touches no memory of ours.
    let _ = unsafe { libc::killpg(pgid, libc::SIGKILL) };
}

/// A time in the log's words: "15 minutes", "30 seconds", "1 second".
fn span(d: Duration) -> String {
    match d.as_secs() {
        s if s >= 120 => format!("{} minutes", s / 60),
        1 => "1 second".into(),
        s => format!("{s} seconds"),
    }
}

/// How the app's `--install-dmg` or `--roll-back` ended, with the reason
/// for the holder's line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// It replaced the app.
    Swapped,
    /// Nothing changed, for a passing cause.
    Again(String),
    /// Nothing changed, and a later try wouldn't help. When a swap failed
    /// half way, the app's words say where the app is.
    Failed(String),
}

/// The app's one line of JSON (crates/app's `update::ended`):
/// `{"outcome":"swapped|again|failed","why":"...","words":"..."}`, the last
/// such line on its standard output, and its words for the log. `why` is
/// the reason for the holder's line; the words, the whole story. Without a
/// line, the app's program crashed or was stopped, which is a passing
/// cause, except an exit code of 0: an app that doesn't know the updater's
/// words says nothing and ends 0, and that fails.
pub fn read_end(ran: &Ran) -> (End, Option<String>) {
    let line =
        ran.stdout.lines().rev().find_map(|l| {
            serde_json::from_str::<serde_json::Value>(l.trim()).ok().filter(|v| v["outcome"].is_string())
        });
    if let Some(v) = line {
        let words = v["words"].as_str().unwrap_or("").trim().to_string();
        let why = [v["why"].as_str(), Some(words.as_str()), Some("the app's program didn't say why")]
            .into_iter()
            .flatten()
            .map(str::trim)
            .find(|w| !w.is_empty())
            .unwrap_or_default()
            .to_string();
        let end = match v["outcome"].as_str() {
            Some("swapped") => End::Swapped,
            Some("again") => End::Again(why),
            _ => End::Failed(why),
        };
        return (end, Some(words));
    }
    // What it wrote on standard error goes to the log only. The app prints
    // its line on every way it ends but a crash or a kill, which are
    // passing; an app that doesn't know the updater's words ends 0.
    match ran.code {
        Some(0) => (End::Failed("the app's program didn't say how it ended".into()), None),
        Some(c) => (End::Again(format!("the app's program ended with code {c}")), None),
        None => (End::Again("the app's program was ended by a signal".into()), None),
    }
}

/// The release of the app at `bundle`, as its validator says it: the first
/// line of `Contents/Resources/validator --version`, `validator
/// 0.1.0-rc.91 …`, given [`RELEASE_SAYS_WITHIN`]. `None` for an app whose
/// validator isn't there, fails, says another thing or doesn't answer in
/// time (one being moved, or a broken one): such an app is never taken for
/// a known release. Its `release.json` says "0.1.0" for every candidate, so
/// it names no release; tests' stand-in apps, whose validator can't run,
/// use it.
fn release_of(bundle: &Path) -> Option<String> {
    let resources = bundle.join("Contents").join("Resources");
    if let Ok(ran) = run_program(&resources.join("validator"), &["--version".into()], RELEASE_SAYS_WITHIN) {
        let said = ran
            .stdout
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("validator "))
            .and_then(|l| l.split_whitespace().next());
        if let Some(v) = said.filter(|_| ran.code == Some(0)) {
            return Some(v.to_string());
        }
    }
    #[cfg(test)]
    {
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(resources.join("release.json")).ok()?).ok()?;
        return v["version"].as_str().map(str::to_string);
    }
    #[allow(unreachable_code)]
    None
}

/// How long [`release_of`] gives a validator to say its release.
const RELEASE_SAYS_WITHIN: Duration = Duration::from_secs(10);

/// The app's bundle ID (packaging/macos/Info.plist; crates/app's
/// `MAC_BUNDLE_ID`).
const BUNDLE_ID: &str = "io.6529.validator";

/// `Identifier=` and `TeamIdentifier=` of `codesign -dv`'s output for
/// `path`: `None` for one it doesn't give, or gives as "not set" (an ad
/// hoc or unsigned build).
fn codesign_ids(path: &Path) -> (Option<String>, Option<String>) {
    std::process::Command::new("/usr/bin/codesign")
        .args(["-dv", "--verbose=2"])
        .arg(path)
        .stdin(std::process::Stdio::null())
        .output()
        .map(|o| codesign_fields(&String::from_utf8_lossy(&o.stderr)))
        .unwrap_or_default()
}

/// The two fields from `codesign -dv`'s words, as crates/app's
/// `codesign_fields` reads them: each only when one line gives it and its
/// whole value is the field, the team ten capital letters and digits.
/// Anything else is none, which refuses ([`same_maker`] compares the team
/// exactly).
fn codesign_fields(text: &str) -> (Option<String>, Option<String>) {
    // The one line that starts with `key`; none for no line or two.
    let field = |key: &str| {
        let mut values = text.lines().filter_map(|l| l.strip_prefix(key));
        let v = values.next()?;
        (values.next().is_none() && !v.is_empty() && v != "not set" && !v.contains(char::is_whitespace))
            .then(|| v.to_string())
    };
    // A Developer ID team: ten capital letters and digits.
    let team = field("TeamIdentifier=")
        .filter(|t| t.len() == 10 && t.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()));
    (field("Identifier="), team)
}

/// Whether an app signed as `app` (its identifier and team) may run beside
/// this program, whose app has team `mine`: the app's bundle ID, and that
/// Developer ID team, never that of an ad hoc or unsigned build. A
/// test-feed build, whose test releases are signed ad hoc, asks the bundle
/// ID alone, as the app's own check does.
fn same_maker(app: &(Option<String>, Option<String>), mine: Option<&str>, test_feed: bool) -> Result<(), String> {
    if app.0.as_deref() != Some(BUNDLE_ID) {
        return Err(format!("it isn't 6529 Validator ({})", app.0.as_deref().unwrap_or("no identifier")));
    }
    if test_feed {
        return Ok(());
    }
    match (app.1.as_deref(), mine) {
        (_, None) => Err("the app in place has no Developer ID team to check it against".into()),
        (Some(a), Some(m)) if a == m => Ok(()),
        (a, Some(m)) => Err(format!("its Developer ID team is {}, not the app's {m}", a.unwrap_or("not set"))),
    }
}

/// The checks an app in the app's update folder passes before anything of
/// it runs, as a new app passes them before it is installed:
/// `codesign --verify --deep --strict`, then [`same_maker`] against `mine`,
/// the team of the app in place when this run started.
fn check_app(app: &Path, mine: Option<&str>) -> Result<(), String> {
    let verified = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(app)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("codesign couldn't run ({e})"))?;
    if !verified.status.success() {
        let words = String::from_utf8_lossy(&verified.stderr);
        return Err(format!("codesign refuses its signature ({})", words.trim()));
    }
    same_maker(&codesign_ids(app), mine, releases::TEST_FEED)
}

/// The app's swap mark in its update folder `update`, held for as long as
/// the file lives, trying for `within` as the app does (crates/app's
/// `SwapMark::take`).
///
/// # Errors
///
/// Another swap held it all that time, or the file can't be used.
fn take_swap_mark(update: &Path, within: Duration) -> Result<std::fs::File, String> {
    let path = update.join(SWAP_MARK);
    let file = std::fs::create_dir_all(update)
        .and_then(|()| std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&path))
        .map_err(|e| format!("{} couldn't be opened ({e})", path.display()))?;
    let until = Instant::now() + within;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(format!(
                    "another update of the app held the app's update folder for {} seconds",
                    within.as_secs()
                ));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(format!("{} couldn't be locked ({e})", path.display()));
            }
        }
    }
}

/// The app's folder (`~/Library/Application Support/6529 Validator`),
/// which holds the updater's, `own`.
fn app_dir(own: &Path) -> &Path {
    own.parent().unwrap_or(own)
}

impl Mac {
    /// The program of the app of release `to` kept for going back: in
    /// `update/previous/`, or where a swap cut short left it (`new/`, while
    /// a going back moved it; `previous.old/`), which the app's own run
    /// puts back first. The release is what the kept app's validator says,
    /// not a record, asked only of an app that passes [`check_app`]'s
    /// checks: an app there can be one an install copied out and stopped
    /// before its checks, so nothing there runs before them.
    fn kept(&self, log: &Log, own: &Path, to: &str) -> Result<PathBuf, String> {
        let dir = app_dir(own).join("update");
        let app = format!("{APP}.app");
        ["previous", "new", "previous.old"]
            .iter()
            .map(|d| dir.join(d).join(&app))
            .filter(|a| a.is_dir())
            .filter(|a| match (self.check)(a) {
                Ok(()) => true,
                Err(why) => {
                    log.line(&format!("{} isn't run: {why}", a.display()));
                    false
                }
            })
            .find(|a| release_of(a).as_deref() == Some(to))
            .map(|a| a.join("Contents").join("MacOS").join("validator-app"))
            .filter(|p| p.is_file())
            .ok_or_else(|| format!("no app of {to} is kept for going back"))
    }

    /// An app in the app's `update/new` or `update/previous.old` that fails
    /// [`check_app`]'s checks, moved aside within its folder and deleted:
    /// the kept release's program runs next, and an older release's own
    /// repair (rc.14's mend_kept) runs an app there unchecked. One that
    /// passes stays: it can be the kept release where a way back cut short
    /// left it.
    ///
    /// Only under the app's swap mark ([`take_swap_mark`]), let go before
    /// the kept program runs, which takes it itself: an Install now still
    /// copying into `new/`, or a Go back moving the kept app, holds it.
    ///
    /// # Errors
    ///
    /// The mark couldn't be taken, so the folder stays as it is and the
    /// kept program must not run yet: an older release's repair would run
    /// an app left there unchecked.
    fn clear_failing(&self, log: &Log, own: &Path) -> Result<(), String> {
        let dir = app_dir(own).join("update");
        let _mark =
            take_swap_mark(&dir, self.mark_wait).map_err(|why| format!("{why}, so that folder couldn't be cleared"))?;
        for folder in ["new", "previous.old"] {
            let app = dir.join(folder).join(format!("{APP}.app"));
            if std::fs::symlink_metadata(&app).is_err() {
                continue;
            }
            let Err(why) = (self.check)(&app) else { continue };
            let at = dir.join(folder);
            let aside = dir.join(format!("{folder}.left-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&aside);
            let gone = match std::fs::rename(&at, &aside) {
                Ok(()) => {
                    // The app's next install sweeps what can't be deleted now.
                    let _ = std::fs::remove_dir_all(&aside);
                    Ok(())
                }
                Err(_) => std::fs::remove_dir_all(&at),
            };
            log.line(&match gone {
                Ok(()) => format!("{} is removed before the kept release runs: {why}", app.display()),
                Err(e) => format!("{} couldn't be removed ({e}), and isn't run: {why}", app.display()),
            });
        }
        Ok(())
    }

    /// Runs the app's `program` with `args` and the node's data folder, its
    /// words in the log. A run that ends otherwise than swapped, though the
    /// app in place is release `to` by then (cut short after the swap,
    /// while it started the validator or asked the open app to quit),
    /// counts as swapped: the files say what is installed. `true` with it:
    /// the app moved under the validator's agent.
    fn run_app(&self, log: &Log, program: &Path, args: &[OsString], data: &Path, to: &str) -> (End, bool) {
        let mut all = args.to_vec();
        all.extend([OsString::from("--data-dir"), data.as_os_str().to_owned()]);
        let end = match (self.run)(program, &all, SWAP_LIMIT) {
            Err(end) => end,
            Ok(ran) => {
                for l in ran.stderr.lines().filter(|l| !l.trim().is_empty()) {
                    log.line(&format!("  the app: {l}"));
                }
                let (end, words) = read_end(&ran);
                if let Some(w) = words {
                    log.line(&format!("the app: {w}"));
                }
                end
            }
        };
        match end {
            End::Again(why) | End::Failed(why) if release_of(&self.bundle).as_deref() == Some(to) => {
                log.line(&format!("{why}, but the app in place is {to}, so it counts as done"));
                (End::Swapped, true)
            }
            end => (end, false),
        }
    }

    /// After the app's run: the validator's agent loaded unless the holder
    /// stopped it (a run cut short can leave it stopped), and a Stop made
    /// in launchd alone put on file, so the updater sees it.
    fn agent(&self, log: &Log, data: &Path, moved: bool) {
        log.line(&(self.start_agent)(data, moved));
    }

    /// After the app's run: [`Mac::agent`], then [`Mac::open_app_again`],
    /// with the app's pids from before the run (`before`), and whether the
    /// run put another app in place (`swapped`).
    fn after_run(&self, log: &Log, data: &Path, moved: bool, before: &[u32], swapped: bool) {
        self.agent(log, data, moved);
        self.open_app_again(log, before, swapped);
    }

    /// The app that ran before this run (`before`, its pids) back in the
    /// menu bar after a swap (`swapped`), an install's or a way back's. The
    /// swap asks it to quit, and it opens the new app once it has ended,
    /// which nothing checked: Macs that updated by themselves were left
    /// with no app until the holder opened it (reported on 0.29.0 and
    /// later), and Start at login (no KeepAlive) only opens it at the next
    /// login. So the updater looks for it for [`AppWaits::itself`], which
    /// gives the app's own reopen its minute, and opens it itself when it
    /// isn't there: by launchd's Start at login job when that runs this app
    /// ([`login_job`]), then once by `open -g` when the job fails or nothing
    /// shows ([`app_start_argv`]). Two at once do no harm: a second copy in
    /// the menu bar finds the first by its socket, and exits (crates/app's
    /// `instance::verdict`). The pids of `before` are the release replaced,
    /// on its way out, so only another counts.
    ///
    /// Nothing opens after a run that didn't swap, which asked no app to
    /// quit; nor an app that wasn't running, so the holder's Quit holds;
    /// nor within [`QUIT_HOLD`] of the holder's Quit for an update.
    fn open_app_again(&self, log: &Log, before: &[u32], swapped: bool) {
        if !swapped {
            return;
        }
        if before.is_empty() {
            log.line("the app wasn't open before this run, so it stays closed");
            return;
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        if quit_ago(&self.own, now).is_some_and(|ago| ago < QUIT_HOLD) {
            log.line("the holder chose Quit for an update, so the app stays closed");
            return;
        }
        let back = |pids: Vec<u32>| pids.into_iter().any(|p| !before.contains(&p));
        if self.app_seen(self.app_waits.itself, &back) {
            log.line("the app opened again by itself");
            return;
        }
        let uid = my_uid();
        let mut ways = Vec::new();
        if (self.login_job)(uid, &self.bundle) {
            ways.push(("launchd's Start at login job", app_start_argv(uid, true, &self.bundle)));
        }
        ways.push(("open -g", app_start_argv(uid, false, &self.bundle)));
        let mut failed = Vec::new();
        for (how, argv) in ways {
            match (self.start_app)(&argv) {
                Ok(()) if self.app_seen(self.app_waits.opened, &back) => {
                    log.line(&format!("the app is open again in the menu bar, by {how}"));
                    return;
                }
                Ok(()) => failed.push(format!(
                    "{how}: nothing showed within {}",
                    span(self.app_waits.every * self.app_waits.opened)
                )),
                Err(why) => failed.push(format!("{how}: {why}")),
            }
        }
        log.line(&format!("the app couldn't be opened again in the menu bar ({})", failed.join("; ")));
    }

    /// Whether the app's pids answer `back`: looked at once, then again
    /// `looks` times at most, every [`AppWaits::every`].
    fn app_seen(&self, looks: u32, back: &dyn Fn(Vec<u32>) -> bool) -> bool {
        for look in 0..=looks {
            if look > 0 {
                std::thread::sleep(self.app_waits.every);
            }
            if back((self.apps)(&self.bundle)) {
                return true;
            }
        }
        false
    }
}

/// The updater's LaunchAgent, its file in `home`, and the command that
/// takes it out of launchd for user `uid`.
pub fn agent_removal(home: &Path, uid: u32) -> (PathBuf, Vec<String>) {
    const UPDATER_AGENT: &str = "io.6529.validator.updater";
    let plist = home.join("Library").join("LaunchAgents").join(format!("{UPDATER_AGENT}.plist"));
    (plist, vec!["/bin/launchctl".into(), "bootout".into(), format!("gui/{uid}/{UPDATER_AGENT}")])
}

impl System for Mac {
    /// The agent's file goes first, then the agent leaves launchd, which
    /// ends this run with it.
    #[cfg(unix)]
    fn remove_self(&self) -> Vec<String> {
        // SAFETY: getuid has no preconditions and can't fail.
        #[allow(unsafe_code)]
        let uid = unsafe { libc::getuid() };
        let Some(home) = std::env::var_os("HOME") else { return vec!["HOME isn't set: the agent stays".into()] };
        let (plist, argv) = agent_removal(Path::new(&home), uid);
        let lines = [
            match std::fs::remove_file(&plist) {
                Ok(()) => format!("its agent's file {} is removed", plist.display()),
                Err(e) => format!("its agent's file {} couldn't be removed ({e})", plist.display()),
            },
            "its agent leaves launchd now, which ends this run".to_string(),
        ];
        // Into the log now: the bootout ends this run before the shell
        // could write them.
        let log = super::Log::new(Some(self.own.as_path()));
        for l in &lines {
            log.line(l);
        }
        let _ = std::process::Command::new(&argv[0]).args(&argv[1..]).status();
        Vec::new()
    }

    fn install(&self) -> Install {
        Install::MacApp
    }

    fn keep_validator(&self, data: &node_api::DataDir) -> Option<String> {
        (self.keep)(data.root())
    }

    fn installed_program(&self) -> PathBuf {
        self.bundle.join("Contents").join("Resources").join("validator")
    }

    fn own_dir(&self) -> Result<PathBuf, String> {
        std::fs::create_dir_all(&self.own).map_err(|e| format!("{} couldn't be made ({e})", self.own.display()))?;
        Ok(self.own.clone())
    }

    // config.toml put back on going back, as the user, never through a
    // link (`docs/releases-feed.md` section 10.4).
    #[cfg(target_os = "macos")]
    fn file_owner(&self, f: &std::fs::File) -> Option<(u32, u32, u32)> {
        super::unixfs::owner_of(f)
    }

    #[cfg(target_os = "macos")]
    fn puts_config(&self) -> bool {
        true
    }

    #[cfg(target_os = "macos")]
    fn put_config(&self, data: &Path, bytes: &[u8], owner: Option<(u32, u32, u32)>) -> Result<(), String> {
        super::unixfs::write_in(data, "config.toml", bytes, owner)
            .map_err(|e| format!("config.toml couldn't be put back ({e})"))
    }

    fn blocked(&self) -> Option<String> {
        let folder = self.bundle.parent()?;
        // The app's update folder is beside the updater's.
        if let (Some(a), Some(b)) = ((self.volume)(&self.bundle), (self.volume)(&self.own)) {
            if a != b {
                return Some(other_disk_line());
            }
        }
        if (self.writable)(folder) && (self.writable)(&self.bundle) {
            return None;
        }
        Some(blocked_line(folder))
    }

    fn check_release(&self, _copy: &Path, _: &str) -> Result<(), String> {
        // The app's own checks run in install_file: notarization, codesign,
        // the bundle ID and the team.
        Ok(())
    }

    fn keep_way_back(&self, _ctx: &Ctx<'_>, _from: &str) -> Result<(), String> {
        // The swap keeps the app it replaces in the app's folder.
        Ok(())
    }

    fn install_file(&self, ctx: &Ctx<'_>, copy: &Path, from: &str, to: &str) -> Installed {
        let program = self.bundle.join("Contents").join("MacOS").join("validator-app");
        if !ctx.still_installed(&format!("the install of {to}")) {
            return Installed::Later(node_api::sm::auto::BY_HAND.into());
        }
        // The new app must be the release the verified list names, by its
        // software ID (the app reads its release.json, and runs nothing).
        let Some(id) = ctx.feed.releases.iter().find(|r| r.version == to).map(|r| r.software_id.clone()) else {
            return Installed::Failed(format!("6529's release list doesn't name {to}"));
        };
        let mut args = vec![
            OsString::from("--install-dmg"),
            copy.as_os_str().to_owned(),
            "--from".into(),
            from.into(),
            "--release".into(),
            to.into(),
            "--software-id".into(),
            id.into(),
        ];
        // The list's other releases, so a refusal names the one the new app
        // is.
        for r in ctx.feed.releases.iter().filter(|r| r.version != to && r.software_id().is_some()) {
            args.extend(["--known".into(), format!("{}={}", r.version, r.software_id).into()]);
        }
        // The app's processes before the run: one that ran is opened again
        // after it, if the swap's own reopen doesn't bring it back.
        let before = (self.apps)(&self.bundle);
        if let Err(why) = (ctx.check_launch)(to) {
            return Installed::Later(why);
        }
        ctx.log.line(&format!("{} installs {to} over {from}", program.display()));
        let (end, moved) = self.run_app(ctx.log, &program, &args, ctx.data.root(), to);
        self.after_run(ctx.log, ctx.data.root(), moved, &before, end == End::Swapped);
        match end {
            End::Swapped => Installed::Done,
            End::Again(why) => Installed::Retry(why),
            End::Failed(why) => Installed::Failed(why),
        }
    }

    fn roll_back(&self, ctx: &Ctx<'_>, to: &str) -> Result<(), String> {
        // A way back cut short after its swap, run again: done already.
        if release_of(&self.bundle).as_deref() == Some(to) {
            ctx.check_repair_program(to, &self.installed_program())?;
            (ctx.check_launch)(to)?;
            ctx.log.line(&format!("the app in place is {to} already"));
            self.agent(ctx.log, ctx.data.root(), true);
            return Ok(());
        }
        let args = [
            OsString::from("--roll-back"),
            "--bundle".into(),
            self.bundle.as_os_str().to_owned(),
            "--to".into(),
            to.into(),
        ];
        // The app's processes before the first try, as for an install.
        let before = (self.apps)(&self.bundle);
        let mut tries = 0;
        let mut ran = false;
        loop {
            tries += 1;
            // Every try: the wait may be the holder's own install, which
            // this never goes back over.
            if !ctx.still_installed(&format!("going back to {to}")) {
                self.after_run(ctx.log, ctx.data.root(), false, &before, false);
                return Err(node_api::sm::auto::BY_HAND.into());
            }
            // A previous run can leave the agent stopped. A wait for the
            // swap mark alone hasn't run the app.
            let on_refusal = |_: &String| {
                if ran {
                    self.after_run(ctx.log, ctx.data.root(), false, &before, false);
                }
            };
            // Looking up the kept app runs its validator to read the version.
            // A previous try can move it, and the wait can cross midnight.
            (ctx.check_launch)(to).inspect_err(on_refusal)?;
            let program = self.kept(ctx.log, ctx.own, to).inspect_err(on_refusal)?;
            ctx.log.line(&format!("{} goes back to {to}", program.display()));
            // A folder that couldn't be cleared: the kept program waits for
            // the next try, as a passing cause.
            let (end, moved) = match self.clear_failing(ctx.log, ctx.own) {
                Ok(()) => {
                    let contents = program
                        .parent()
                        .and_then(Path::parent)
                        .ok_or_else(|| "the saved app is incomplete".to_string())
                        .inspect_err(on_refusal)?;
                    ctx.check_repair_program(to, &contents.join("Resources").join("validator"))
                        .inspect_err(on_refusal)?;
                    // The swap mark can take up to two minutes to get.
                    (ctx.check_launch)(to).inspect_err(on_refusal)?;
                    ran = true;
                    self.run_app(ctx.log, &program, &args, ctx.data.root(), to)
                }
                Err(why) => (End::Again(why), false),
            };
            // Any end but the app of `to` in place, from the holder's Install
            // now meanwhile: said as such, not as a failure.
            let swapped = matches!(end, End::Swapped) && release_of(&self.bundle).as_deref() == Some(to);
            if !swapped && !ctx.still_installed(&format!("going back to {to}")) {
                self.after_run(ctx.log, ctx.data.root(), moved, &before, end == End::Swapped);
                return Err(node_api::sm::auto::BY_HAND.into());
            }
            match end {
                End::Again(why) if tries < BACK_TRIES => {
                    ctx.log.line(&format!("going back to {to} waits {} seconds: {why}", self.wait.as_secs()));
                    std::thread::sleep(self.wait);
                    continue;
                }
                _ => self.after_run(ctx.log, ctx.data.root(), moved, &before, end == End::Swapped),
            }
            return match end {
                // The app in place must be `to`, as its own validator says.
                End::Swapped => match release_of(&self.bundle) {
                    Some(v) if v == to => Ok(()),
                    v => Err(format!("the app in place is {}, not {to}", v.as_deref().unwrap_or("of no release"))),
                },
                End::Again(why) | End::Failed(why) => Err(why),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    const A: &str = "0.1.0-rc.14";
    const B: &str = "0.1.0-rc.15";

    /// A folder in the temporary folder, removed at the end of the test.
    struct Temp(PathBuf);

    impl Temp {
        fn new(name: &str) -> Temp {
            let d = std::env::temp_dir().join(format!("validator-updater-mac-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Temp(d)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn ran(code: i32, stdout: &str) -> Result<Ran, End> {
        Ok(Ran { code: Some(code), stdout: stdout.into(), stderr: String::new() })
    }

    /// The updater for an app in `t/Applications`, with its folder in
    /// `t/home`, an app program that ends with each of `ends` in turn, and
    /// the programs and arguments each run was given.
    #[allow(clippy::type_complexity)]
    fn mac(t: &Path, ends: Vec<Result<Ran, End>>) -> (Mac, Rc<RefCell<Vec<(PathBuf, Vec<String>)>>>) {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let seen = calls.clone();
        let ends = RefCell::new(VecDeque::from(ends));
        let bundle = t.join("Applications").join("6529 Validator.app");
        let in_place = bundle.clone();
        let own = node_api::install::updater_dir(Install::MacApp, None, Some(&t.join("home"))).unwrap();
        let update = app_dir(&own).join("update");
        let run: Runner = Box::new(move |p: &Path, args: &[OsString], limit| {
            assert_eq!(limit, SWAP_LIMIT);
            let args: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
            seen.borrow_mut().push((p.to_path_buf(), args.clone()));
            let end = ends.borrow_mut().pop_front().expect("a run nobody expected");
            // A way back that swaps puts the release it names in place.
            let to = args.iter().position(|a| a == "--to").and_then(|i| args.get(i + 1));
            if let (Ok(r), Some(to)) = (&end, to) {
                if r.stdout.contains("\"swapped\"") {
                    app_of(&in_place, to);
                }
            }
            // A way back cut short after it moved the kept app to new/.
            if end.as_ref().is_ok_and(|r| r.stderr.contains("moved the kept app to new/")) {
                std::fs::create_dir_all(update.join("new")).unwrap();
                std::fs::rename(
                    update.join("previous").join("6529 Validator.app"),
                    update.join("new").join("6529 Validator.app"),
                )
                .unwrap();
            }
            end
        });
        let started = calls.clone();
        let m = Mac {
            bundle,
            own,
            run,
            writable: |_| true,
            volume: |_| Some(1),
            start_agent: Box::new(move |data: &Path, moved| {
                started.borrow_mut().push((data.to_path_buf(), vec![format!("the validator's agent, moved {moved}")]));
                "the validator's agent is loaded again".into()
            }),
            keep: Box::new(|data: &Path| Some(format!("kept {}", data.display()))),
            wait: Duration::ZERO,
            check: Box::new(|_| Ok(())),
            mark_wait: Duration::from_millis(500),
            apps: Box::new(|_| Vec::new()),
            login_job: Box::new(|_, _| false),
            start_app: Box::new(|_| panic!("no app was open")),
            app_waits: APP_WAITS,
        };
        (m, calls)
    }

    /// The app as `m` sees it: its pids `before` at the first look, then
    /// each of `after` in turn (the last at every look after it), and pid 9
    /// once a command that `shows` the app ran. launchd's Start at login job
    /// runs this app when `login`. Each command that opens the app answers
    /// with the next of `starts` (the last for every one after it): how it
    /// ends, and whether the app shows. The commands, in the list returned.
    #[allow(clippy::type_complexity)]
    fn apps(
        m: &mut Mac,
        before: Vec<u32>,
        after: Vec<Vec<u32>>,
        login: bool,
        starts: Vec<(Result<(), String>, bool)>,
    ) -> Rc<RefCell<Vec<Vec<String>>>> {
        let started = Rc::new(RefCell::new(Vec::new()));
        let shown = Rc::new(RefCell::new(false));
        let looks = RefCell::new(std::iter::once(before).chain(after).collect::<VecDeque<_>>());
        let (s, bundle) = (shown.clone(), m.bundle.clone());
        m.apps = Box::new(move |b: &Path| {
            assert_eq!(b, bundle);
            if *s.borrow() {
                return vec![9];
            }
            let mut l = looks.borrow_mut();
            if l.len() > 1 {
                l.pop_front().unwrap_or_default()
            } else {
                l.front().cloned().unwrap_or_default()
            }
        });
        let bundle = m.bundle.clone();
        m.login_job = Box::new(move |uid: u32, b: &Path| {
            assert_eq!((uid, b), (my_uid(), bundle.as_path()));
            login
        });
        let (s, all) = (started.clone(), RefCell::new(VecDeque::from(starts)));
        m.start_app = Box::new(move |argv: &[String]| {
            s.borrow_mut().push(argv.to_vec());
            let mut a = all.borrow_mut();
            let next = if a.len() > 1 { a.pop_front() } else { a.front().cloned() };
            let (end, appears) = next.expect("an answer");
            if appears {
                *shown.borrow_mut() = true;
            }
            end
        });
        m.app_waits = AppWaits { every: Duration::ZERO, itself: 45, opened: 10 };
        started
    }

    /// A command that opens the app, and the app shows.
    fn opens() -> Vec<(Result<(), String>, bool)> {
        vec![(Ok(()), true)]
    }

    /// The updater's log so far.
    fn log_of(own: &Path) -> String {
        std::fs::read_to_string(own.join("updater.log")).unwrap_or_default()
    }

    const SWAPPED: &str = "{\"outcome\":\"swapped\",\"words\":\"replaced\"}";

    /// The command `open -g` for the test's app.
    fn open_g(m: &Mac) -> Vec<String> {
        app_start_argv(my_uid(), false, &m.bundle)
    }

    /// The command that starts launchd's Start at login job.
    fn kickstart(m: &Mac) -> Vec<String> {
        app_start_argv(my_uid(), true, &m.bundle)
    }

    /// One install: the app's pids before the run, then after it, whether
    /// launchd's Start at login job runs this app, how the commands that
    /// open the app answer, how the run ends, and whether the holder chose
    /// Quit for an update just now. The commands that opened the app (the
    /// first is the open of `open_g` or `kickstart`), and the log.
    #[allow(clippy::type_complexity)]
    fn install(
        name: &str,
        (before, after): (Vec<u32>, Vec<Vec<u32>>),
        login: bool,
        starts: Vec<(Result<(), String>, bool)>,
        end: Result<Ran, End>,
        quit_mark: bool,
    ) -> (Vec<Vec<String>>, Vec<String>, Vec<String>, String) {
        let t = Temp::new(name);
        let data = node_api::DataDir::new(t.0.join("data"));
        let (mut m, _) = mac(&t.0, vec![end]);
        let started = apps(&mut m, before, after, login, starts);
        let own = m.own_dir().unwrap();
        if quit_mark {
            let update = app_dir(&own).join("update");
            std::fs::create_dir_all(&update).unwrap();
            std::fs::write(update.join(QUIT_MARK), b"").unwrap();
        }
        let log = Log::new(Some(&own));
        let feed = feed();
        let ctx = Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let _ = m.install_file(&ctx, &own.join("work").join("6529-Validator-0.1.0-rc.15.dmg"), A, B);
        let s = started.borrow().clone();
        (s, open_g(&m), kickstart(&m), log_of(&own))
    }

    /// 0.31.1: the app ran before the install and isn't running after it
    /// (its own reopen never came): the updater opens it once, in the menu
    /// bar, and says so. The app that ran before, still seen from where the
    /// swap moved it while it quits, isn't the app back.
    #[test]
    fn an_app_that_ran_before_and_didnt_come_back_is_opened_again() {
        for (i, after) in [vec![vec![]], vec![vec![7], vec![7], vec![]]].into_iter().enumerate() {
            let (started, open_g, _, log) =
                install(&format!("reopen-{i}"), (vec![7], after), false, opens(), ran(0, SWAPPED), false);
            assert_eq!(started, [open_g], "{log}");
            assert!(log.contains("the app is open again in the menu bar, by open -g"), "{log}");
        }
    }

    /// The app's own reopen brought it back, at once or a few looks later:
    /// the updater opens nothing.
    #[test]
    fn an_app_back_by_itself_isnt_opened_again() {
        for (i, after) in [vec![vec![8]], vec![vec![], vec![], vec![8]]].into_iter().enumerate() {
            let (started, _, _, log) =
                install(&format!("back-itself-{i}"), (vec![7], after), true, opens(), ran(0, SWAPPED), false);
            assert!(started.is_empty(), "{log}");
            assert!(log.contains("the app opened again by itself"), "{log}");
            assert!(!log.contains("menu bar"), "{log}");
        }
    }

    /// No app ran before the install (the holder quit it, or it hadn't
    /// opened since login), with Start at login on or off: it stays closed,
    /// and the updater starts no command, launchd's Start at login job
    /// neither.
    #[test]
    fn an_app_that_wasnt_running_stays_closed() {
        for (i, (after, login)) in [(vec![], true), (vec![], false), (vec![8], true)].into_iter().enumerate() {
            let (started, _, _, log) =
                install(&format!("not-running-{i}"), (vec![], vec![after]), login, opens(), ran(0, SWAPPED), false);
            assert!(started.is_empty(), "{log}");
            assert!(log.contains("the app wasn't open before this run, so it stays closed"), "{log}");
            assert!(!log.contains("opened again") && !log.contains("menu bar"), "{log}");
        }
    }

    /// A run that didn't swap (failed, a passing cause, or cut short) asked
    /// no app to quit: nothing opens, whether the app still runs or is gone
    /// (the holder quit it meanwhile).
    #[test]
    fn nothing_opens_after_a_run_that_didnt_swap() {
        let ends = || {
            vec![
                ran(1, "{\"outcome\":\"failed\",\"words\":\"Not notarized.\"}"),
                ran(75, "{\"outcome\":\"again\",\"words\":\"The validator didn't stop.\"}"),
                Err(End::Again("it didn't end within 15 minutes".into())),
                Err(End::Failed("it couldn't run".into())),
            ]
        };
        for (gone, after) in [(false, vec![7]), (true, vec![])] {
            for (i, end) in ends().into_iter().enumerate() {
                let name = format!("no-swap-{gone}-{i}");
                let (started, _, _, log) = install(&name, (vec![7], vec![after.clone()]), true, opens(), end, false);
                assert!(started.is_empty(), "{name}: {log}");
                assert!(!log.contains("opened again") && !log.contains("stays closed"), "{name}: {log}");
            }
        }
    }

    /// Within QUIT_HOLD of the holder's Quit for an update, the app stays
    /// closed.
    #[test]
    fn an_app_quit_for_an_update_stays_closed() {
        let (started, _, _, log) = install("quit-mark", (vec![7], vec![vec![]]), true, opens(), ran(0, SWAPPED), true);
        assert!(started.is_empty(), "{log}");
        assert!(log.contains("the holder chose Quit for an update, so the app stays closed"), "{log}");
    }

    /// launchd's Start at login job opens the app when it runs this app;
    /// `open -g` once more when the job fails or nothing shows, and alone
    /// when the job runs no app of this one's. Both failing: said once,
    /// with each one's words.
    #[test]
    fn the_login_job_opens_the_app_then_open_once_more() {
        let swap = || ran(0, SWAPPED);
        let gone = || (vec![7], vec![vec![]]);
        let (s, _, kick, log) = install("kick", gone(), true, opens(), swap(), false);
        assert_eq!(s, [kick], "{log}");
        assert!(log.contains("the app is open again in the menu bar, by launchd's Start at login job"), "{log}");
        // The job ran, and nothing showed: open -g once.
        let (s, open_g, kick, log) =
            install("kick-quiet", gone(), true, vec![(Ok(()), false), (Ok(()), true)], swap(), false);
        assert_eq!(s, [kick, open_g], "{log}");
        assert!(log.contains("the app is open again in the menu bar, by open -g"), "{log}");
        // The job failed.
        let failed = vec![(Err("launchctl ended with code 113".into()), false), (Ok(()), true)];
        let (s, open_g, kick, log) = install("kick-failed", gone(), true, failed, swap(), false);
        assert_eq!(s, [kick, open_g], "{log}");
        assert!(log.contains("the app is open again in the menu bar, by open -g"), "{log}");
        // No job of this app: open -g alone.
        let (s, open_g, _, log) = install("no-job", gone(), false, opens(), swap(), false);
        assert_eq!(s, [open_g], "{log}");
        // Both fail: one line, both reasons.
        let both = vec![(Err("launchctl ended with code 113".into()), false), (Err("open didn't end".into()), false)];
        let (s, _, _, log) = install("both-fail", gone(), true, both, swap(), false);
        assert_eq!(s.len(), 2, "{log}");
        assert!(
            log.contains(
                "the app couldn't be opened again in the menu bar (launchd's Start at login job: launchctl ended \
                 with code 113; open -g: open didn't end)"
            ),
            "{log}"
        );
        let quiet = vec![(Ok(()), false)];
        let (s, _, _, log) = install("never-shows", gone(), false, quiet, swap(), false);
        assert_eq!(s.len(), 1, "{log}");
        assert!(log.contains("open -g: nothing showed within 0 seconds"), "{log}");
    }

    /// Going back opens the app again as an install does: once when it ran
    /// before and isn't back, never when it came back by itself, wasn't
    /// running, or after tries that didn't swap, whether it still runs or
    /// is gone.
    #[test]
    #[allow(clippy::type_complexity)]
    fn going_back_opens_the_app_again_as_an_install_does() {
        let again = || ran(75, "{\"outcome\":\"again\",\"words\":\"The validator didn't stop.\"}");
        let swapped = || ran(0, "{\"outcome\":\"swapped\",\"words\":\"back\"}");
        let cases: Vec<(Vec<u32>, Vec<Vec<u32>>, Vec<Result<Ran, End>>, bool)> = vec![
            (vec![7], vec![vec![]], vec![swapped()], true),
            (vec![7], vec![vec![7], vec![]], vec![again(), swapped()], true),
            (vec![7], vec![vec![8]], vec![swapped()], false),
            (vec![], vec![vec![]], vec![swapped()], false),
            (vec![7], vec![vec![7]], vec![again(), again(), again()], false),
            (vec![7], vec![vec![]], vec![again(), again(), again()], false),
        ];
        for (i, (before, after, ends, want)) in cases.into_iter().enumerate() {
            let t = Temp::new(&format!("back-reopen-{i}"));
            let data = node_api::DataDir::new(t.0.join("data"));
            let (mut m, _) = mac(&t.0, ends);
            let started = apps(&mut m, before, after, false, opens());
            let own = m.own_dir().unwrap();
            let log = Log::new(Some(&own));
            let feed = feed();
            let ctx =
                Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
            keep(&m, A);
            let _ = m.roll_back(&ctx, A);
            let text = log_of(&own);
            assert_eq!(*started.borrow(), if want { vec![open_g(&m)] } else { vec![] }, "{i}: {text}");
            assert_eq!(text.contains("the app is open again in the menu bar"), want, "{i}: {text}");
        }
    }

    /// The app opens again by launchd's Start at login job when it runs
    /// this app, as at login; else with `open -g`, in the menu bar only.
    #[test]
    fn the_app_opens_by_its_login_job_or_by_open() {
        let bundle = Path::new("/Applications/6529 Validator.app");
        assert_eq!(app_start_argv(501, true, bundle), ["/bin/launchctl", "kickstart", "gui/501/io.6529.validator.app"]);
        assert_eq!(
            app_start_argv(501, false, bundle),
            ["/usr/bin/open", "-g", "/Applications/6529 Validator.app", "--args", "--background"]
        );
        assert_eq!(LOGIN_AGENT, "io.6529.validator.app", "crates/app's autostart::MAC_LABEL");
    }

    /// The Start at login job counts only when `launchctl print` says it
    /// runs this app's program: its `program` line, else its first argument.
    #[test]
    fn the_login_job_counts_only_when_it_runs_this_app() {
        let program = app_program(Path::new("/Applications/6529 Validator.app"));
        let print = |prog: Option<&str>, first: &str| {
            let mut p = String::from(
                "gui/501/io.6529.validator.app = {\n\tactive count = 0\n\tpath = \
                 /Users/a/Library/LaunchAgents/io.6529.validator.app.plist\n\tstate = not running\n\n",
            );
            if let Some(prog) = prog {
                p.push_str(&format!("\tprogram = {prog}\n"));
            }
            p.push_str(&format!(
                "\targuments = {{\n\t\t{first}\n\t\t--background\n\t}}\n\n\tinherited environment = {{\n\t\t\
                 SSH_AUTH_SOCK => /x\n\t}}\n}}\n"
            ));
            p
        };
        let here = "/Applications/6529 Validator.app/Contents/MacOS/validator-app";
        let moved = "/Users/a/Applications/6529 Validator.app/Contents/MacOS/validator-app";
        assert!(login_job_runs(&print(Some(here), here), &program));
        assert!(login_job_runs(&print(None, here), &program));
        assert!(!login_job_runs(&print(Some(moved), moved), &program));
        assert!(!login_job_runs(&print(None, moved), &program));
        assert!(!login_job_runs(&print(Some(moved), here), &program), "the program line comes first");
        assert!(!login_job_runs("", &program));
    }

    /// A command that opens the app ends within its limit, and says why
    /// when it fails: a hung `open` or `launchctl` would hold up every run.
    #[cfg(unix)]
    #[test]
    fn a_command_that_opens_the_app_is_stopped_at_its_limit() {
        let argv = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert_eq!(start_app(&argv(&["/bin/sh", "-c", "exit 0"]), Duration::from_secs(30)), Ok(()));
        assert_eq!(
            start_app(&argv(&["/bin/sh", "-c", "echo no >&2; exit 3"]), Duration::from_secs(30)),
            Err("/bin/sh -c echo no >&2; exit 3 ended with code 3: no".into())
        );
        let t0 = Instant::now();
        let e = start_app(&argv(&["/bin/sh", "-c", "sleep 30"]), Duration::from_secs(1)).unwrap_err();
        assert_eq!(e, "/bin/sh didn't end within 1 second");
        assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", t0.elapsed());
        assert!(start_app(&argv(&["/no/such/open"]), Duration::from_secs(1)).unwrap_err().contains("couldn't run"));
        assert_eq!(start_app(&[], Duration::from_secs(1)), Err("no command".into()));
        assert_eq!(OPEN_LIMIT, Duration::from_secs(30));
        assert_eq!(APP_WAITS.every * APP_WAITS.itself, Duration::from_secs(90));
    }

    /// Only the app's program, at the app's own path, counts as the app;
    /// the updater's `--install-dmg` and `--roll-back` runs of it don't,
    /// nor one whose arguments can't be read: another user's.
    #[test]
    fn the_apps_pids_leave_out_the_updaters_runs() {
        let program = Path::new("/Applications/6529 Validator.app/Contents/MacOS/validator-app");
        let at = |p: &str| Some(PathBuf::from(p));
        let procs = vec![
            (10, at("/Applications/6529 Validator.app/Contents/MacOS/validator-app")),
            (11, at("/Applications/6529 Validator.app/Contents/MacOS/validator-app")),
            (12, at("/Applications/6529 Validator.app/Contents/MacOS/validator-app")),
            (13, at("/Applications/6529 Validator.app/Contents/MacOS/validator-app")),
            (14, at("/u/update/previous/6529 Validator.app/Contents/MacOS/validator-app")),
            (15, at("/Applications/6529 Validator.app/Contents/Resources/validator")),
            (16, None),
            (17, at("/Applications/6529 Validator.app/Contents/MacOS/validator-app")),
        ];
        let args_of = |pid: u32| -> Option<Vec<String>> {
            let a = |v: &[&str]| -> Option<Vec<String>> { Some(v.iter().map(|s| (*s).to_string()).collect()) };
            match pid {
                10 => a(&["validator-app", "--background"]),
                11 => a(&["validator-app", "--install-dmg", "/x.dmg", "--from", "0.31.0", "--data-dir", "/d"]),
                12 => a(&["validator-app", "--roll-back", "--bundle", "/Applications/6529 Validator.app"]),
                17 => a(&["/Applications/6529 Validator.app/Contents/MacOS/validator-app"]),
                _ => None,
            }
        };
        assert_eq!(app_pids(program, procs, args_of), [10, 17]);
    }

    /// macOS's `kern.procargs2` answer: argc, the program's path, NULs,
    /// then the arguments and the environment.
    #[test]
    fn the_arguments_are_read_from_macos_answer() {
        let mut buf = 3i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"/Applications/6529 Validator.app/Contents/MacOS/validator-app\0\0\0\0");
        buf.extend_from_slice(b"validator-app\0--install-dmg\0/x.dmg\0HOME=/Users/a\0");
        assert_eq!(procargs_argv(&buf).unwrap(), ["validator-app", "--install-dmg", "/x.dmg"]);
        // Cut short: fewer arguments than argc says, or no argc at all.
        let mut short = 5i32.to_ne_bytes().to_vec();
        short.extend_from_slice(b"/p\0\0p\0a\0");
        assert_eq!(procargs_argv(&short), None);
        assert_eq!(procargs_argv(&[1, 0]), None);
    }

    /// On a Mac, this test's own process, read as [`apps_running`] reads
    /// the app's: it is listed, with its program and its arguments.
    #[cfg(target_os = "macos")]
    #[test]
    fn this_mac_lists_this_process_with_its_program_and_arguments() {
        let me = std::process::id();
        assert!(all_pids().contains(&me));
        let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let seen = program_of(me).map(|p| std::fs::canonicalize(&p).unwrap_or(p));
        assert_eq!(seen.as_deref(), Some(exe.as_path()));
        assert_eq!(args_of(me), Some(std::env::args().collect::<Vec<_>>()));
        let canonical = |p: u32| program_of(p).map(|p| std::fs::canonicalize(&p).unwrap_or(p));
        assert!(app_pids(&exe, [(me, canonical(me))], args_of).contains(&me));
        assert_eq!(program_of(u32::MAX), None);
        assert!(apps_running(Path::new("/nowhere/6529 Validator.app")).is_empty());
    }

    /// The software IDs the test list gives A and B.
    const SID_A: &str = "0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    const SID_B: &str = "0xb2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";

    /// A list naming A and B, as the updater verified it.
    fn feed() -> releases::Feed {
        let entry = |v: &str, sid: &str| {
            serde_json::json!({ "version": v, "channel": "test", "date": "2026-11-08", "commit": "0".repeat(40),
                                "software_id": sid, "notes": "x", "files": [] })
        };
        serde_json::from_value(serde_json::json!({
            "format": 1, "sequence": 1, "published": "2026-11-08T00:00:00Z",
            "releases": [entry(B, SID_B), entry(A, SID_A)],
        }))
        .unwrap()
    }

    /// An app of `version` at `app`, as the release lays it out.
    fn app_of(app: &Path, version: &str) -> PathBuf {
        let program = app.join("Contents").join("MacOS").join("validator-app");
        std::fs::create_dir_all(program.parent().unwrap()).unwrap();
        std::fs::write(&program, b"the app's program").unwrap();
        let res = app.join("Contents").join("Resources");
        std::fs::create_dir_all(&res).unwrap();
        std::fs::write(res.join("release.json"), format!(r#"{{"version":"{version}"}}"#)).unwrap();
        program
    }

    /// A stand-in program at `path` that runs `script`, written by a `cp` of
    /// its own and renamed into place. A file this process wrote can't run
    /// while a child that another test thread forked meanwhile still holds
    /// it open for writing (Linux's ETXTBSY, "Text file busy"), and that
    /// run would fail as a broken validator's does: the tests' release.json
    /// would answer instead (rc.14's pin CI on Ubuntu).
    #[cfg(unix)]
    fn stand_in(path: &Path, script: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        let (text, new) = (path.with_extension("text"), path.with_extension("new"));
        std::fs::write(&text, script).unwrap();
        let cp = std::process::Command::new("cp").arg(&text).arg(&new).status().unwrap();
        assert!(cp.success(), "cp: {cp}");
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&new, path).unwrap();
        std::fs::remove_file(&text).unwrap();
    }

    /// The app kept `version` for going back, in `folder` of its update
    /// folder (`previous`, as its swap keeps it).
    fn keep_in(m: &Mac, folder: &str, version: &str) -> PathBuf {
        app_of(&app_dir(&m.own).join("update").join(folder).join("6529 Validator.app"), version)
    }

    fn keep(m: &Mac, version: &str) -> PathBuf {
        keep_in(m, "previous", version)
    }

    /// rc.26: each run loads the validator's agent again only while the
    /// holder means it to run (neither file of service-sm's intent), the
    /// app set it up, nothing else is under way, and launchd doesn't have
    /// it; switched off in launchd alone, the Stop goes on file instead.
    /// launchd is asked only when it counts.
    #[test]
    fn each_run_loads_the_validators_agent_only_when_the_holder_means_it_to_run() {
        use node_api::sm::intent::Intent;
        let run =
            KeepFacts { intent: Some(Intent::Run), agent_file: true, daemon: false, swapping: false, quit_ago: None };
        let asked = std::cell::Cell::new(0);
        let ask = |answer: bool| {
            asked.set(asked.get() + 1);
            answer
        };
        assert_eq!(keep_step(run, || ask(false), || ask(false)), Keep::Load);
        assert_eq!(asked.replace(0), 2);
        assert_eq!(keep_step(run, || ask(true), || ask(false)), Keep::Leave, "loaded");
        assert_eq!(asked.replace(0), 1, "loaded: the flag isn't asked");
        assert_eq!(keep_step(run, || ask(false), || ask(true)), Keep::RecordStop, "switched off in launchd");
        assert_eq!(asked.replace(0), 2);
        for (why, f) in [
            ("stopped on file", KeepFacts { intent: Some(Intent::Stopped), ..run }),
            ("not set up yet", KeepFacts { intent: Some(Intent::New), ..run }),
            ("the files can't be read", KeepFacts { intent: None, ..run }),
            ("the app never set it up", KeepFacts { agent_file: false, ..run }),
            ("the system daemon", KeepFacts { daemon: true, ..run }),
            ("an update of the app", KeepFacts { swapping: true, ..run }),
            ("just quit for an update", KeepFacts { quit_ago: Some(0), ..run }),
            ("quit for an update", KeepFacts { quit_ago: Some(QUIT_HOLD - 1), ..run }),
        ] {
            assert_eq!(keep_step(f, || ask(false), || ask(true)), Keep::Leave, "{why}");
            assert_eq!(asked.replace(0), 0, "{why}: launchd isn't asked");
        }
        let later = KeepFacts { quit_ago: Some(QUIT_HOLD), ..run };
        assert_eq!(keep_step(later, || false, || false), Keep::Load, "12 hours after Quit for an update");
        assert_eq!(QUIT_HOLD, 12 * 3600, "until the app opens, 12 hours at most (the Update page says so)");
        // About 30 seconds of tries after a failed bootstrap, each wait no
        // shorter than the one before.
        let total: Duration = BOOTSTRAP_WAITS.iter().sum();
        assert!((Duration::from_secs(25)..=Duration::from_secs(35)).contains(&total), "{total:?}");
        assert!(BOOTSTRAP_WAITS.windows(2).all(|w| w[0] <= w[1]));
    }

    /// A load is tried again after each wait only while the holder still
    /// means the validator to run, asked before each try; an agent launchd
    /// has by then counts as loaded; the last failure's words come back.
    #[test]
    fn a_load_asks_before_each_try_whether_the_holder_still_wants_it() {
        use std::cell::{Cell, RefCell};
        let slept = RefCell::new(Vec::new());
        let sleep = |d: Duration| slept.borrow_mut().push(d);
        let tries = Cell::new(0);
        // Fails every time, wanted throughout: every wait, the last words.
        let mut once = || -> Result<(), String> {
            tries.set(tries.get() + 1);
            Err(format!("launchctl exit code {}", if tries.get() < 6 { 5 } else { 37 }))
        };
        let end = retry_load(&BOOTSTRAP_WAITS, &|| true, &mut once, &|| false, &sleep);
        assert_eq!(end, LoadEnd::Failed("launchctl exit code 37".into()));
        assert_eq!((tries.get(), slept.borrow().as_slice()), (6, &BOOTSTRAP_WAITS[..]));
        // The holder stops it during the second wait: no third try.
        let (asked, tries2) = (Cell::new(0), Cell::new(0));
        let still = || {
            asked.set(asked.get() + 1);
            asked.get() < 2
        };
        let mut twice = || -> Result<(), String> {
            tries2.set(tries2.get() + 1);
            Err("launchctl exit code 5".to_string())
        };
        assert_eq!(retry_load(&BOOTSTRAP_WAITS, &still, &mut twice, &|| false, &|_| {}), LoadEnd::NotWanted);
        assert_eq!((tries2.get(), asked.get()), (2, 2), "the first try needs no question: keep_step just asked");
        // Refused, but launchd has it by then (another load won): loaded.
        let mut refused = || -> Result<(), String> { Err("launchctl exit code 37".into()) };
        assert_eq!(retry_load(&BOOTSTRAP_WAITS, &|| true, &mut refused, &|| true, &|_| {}), LoadEnd::Loaded);
        // No waits: one try.
        let tries3 = Cell::new(0);
        let mut one = || -> Result<(), String> {
            tries3.set(tries3.get() + 1);
            Err("launchctl exit code 5".to_string())
        };
        assert!(matches!(retry_load(&[], &|| true, &mut one, &|| false, &|_| {}), LoadEnd::Failed(_)));
        assert_eq!(tries3.get(), 1);
        let mut ok = || -> Result<(), String> { Ok(()) };
        assert_eq!(retry_load(&BOOTSTRAP_WAITS, &|| false, &mut ok, &|| false, &|_| {}), LoadEnd::Loaded);
    }

    /// A load that keeps failing (6529 Collection LLC off under Allow in the
    /// Background) is said once for as long as it fails the same way, and
    /// the runs after it within the hour try once, without 30 seconds of
    /// waits; a load that works clears the record.
    #[test]
    fn a_load_that_keeps_failing_is_said_once_and_tried_once_a_run() {
        let t = Temp::new("load-failed");
        let record = t.0.join(LOAD_FAILED_FILE);
        let read = || std::fs::read(&record).ok().and_then(|b| LoadFailed::parse(&b));
        assert_eq!(load_waits(None, 1_000), &BOOTSTRAP_WAITS[..]);
        let failed = |w: &str| LoadEnd::Failed(w.into());
        let said = keep_said(&record, None, failed("launchctl exit code 5"), 1_000);
        assert!(said.as_deref().is_some_and(|s| s.contains("(launchctl exit code 5)")), "{said:?}");
        let last = read().unwrap();
        assert_eq!(last, LoadFailed { at: 1_000, why: "launchctl exit code 5".into() });
        assert_eq!(load_waits(Some(&last), 1_900), &[] as &[Duration], "15 minutes on: one try");
        assert_eq!(keep_said(&record, Some(&last), failed("launchctl exit code 5"), 1_900), None, "said once");
        assert_eq!(read().unwrap().at, 1_900, "the record follows the latest failure");
        let other = keep_said(&record, read().as_ref(), failed("launchctl exit code 125"), 2_800);
        assert!(other.is_some_and(|s| s.contains("125")), "new words: said");
        assert_eq!(load_waits(read().as_ref(), 2_800 + LOAD_FAILED_RECENT), &BOOTSTRAP_WAITS[..], "an hour on");
        let loaded = keep_said(&record, read().as_ref(), LoadEnd::Loaded, 3_700);
        assert!(loaded.is_some_and(|s| s.contains("loaded again")));
        assert!(!record.exists(), "a load that worked clears it");
        assert!(keep_said(&record, None, LoadEnd::NotWanted, 3_800).is_some_and(|s| s.contains("stays stopped")));
        // The record's own form, and anything else read as none.
        let r = LoadFailed { at: 42, why: "launchctl exit code 5".into() };
        assert_eq!(LoadFailed::parse(&r.bytes()), Some(r));
        for odd in [&b""[..], b"x\ny", b"42", &[0xff, b'\n']] {
            assert_eq!(LoadFailed::parse(odd), None, "{odd:?}");
        }
    }

    /// The updater holds the app's swap mark shared while it looks at the
    /// validator's agent, making the mark when it is missing, as the app's
    /// SwapMark::shared does, so a swap can't begin meanwhile; while a swap
    /// holds it, it says so and holds nothing.
    #[test]
    fn the_swap_mark_is_made_and_held_shared() {
        let t = Temp::new("no-swap");
        let own = node_api::install::updater_dir(Install::MacApp, None, Some(&t.0.join("home"))).unwrap();
        let mark = app_dir(&own).join("update").join(SWAP_MARK);
        assert!(!mark.exists());
        let (swapping, held) = hold_no_swap(&own);
        assert!(!swapping && held.is_some() && mark.exists());
        // While held shared, a swap can't take it.
        let swap = std::fs::OpenOptions::new().write(true).open(&mark).unwrap();
        assert!(matches!(swap.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
        drop(held);
        // Let go, the swap may take it. The lock belongs to the open file
        // description, not to this handle: a child that another test thread
        // forked while `held` was open keeps a copy of the descriptor until
        // it runs its own program (O_CLOEXEC closes it then), and holds the
        // lock until then (seen once in rc.26's Ubuntu CI). A few moments
        // at most, so tried for up to 5 seconds, as the kept program's test
        // does. hold_no_swap opens one handle and returns it: nothing of the
        // updater's own outlives it.
        let free = (0..100).any(|_| match swap.try_lock() {
            Ok(()) => true,
            Err(std::fs::TryLockError::WouldBlock) => {
                std::thread::sleep(Duration::from_millis(50));
                false
            }
            Err(std::fs::TryLockError::Error(e)) => panic!("the mark couldn't be locked: {e}"),
        });
        assert!(free, "the mark stayed held for 5 seconds after the hold was let go");
        // A swap under way: said, nothing held.
        let (swapping, held) = hold_no_swap(&own);
        assert!(swapping && held.is_none());
    }

    /// The intent the data folder keeps, as service-sm reads it; a mark of
    /// Quit for an update, dated by its file.
    #[test]
    fn the_intent_and_the_quit_mark_are_read_from_their_files() {
        use node_api::sm::intent::{Intent, NEW_FILE, STOPPED_FILE};
        let t = Temp::new("keep-files");
        let data = t.0.join("data");
        std::fs::create_dir_all(&data).unwrap();
        assert_eq!(intent_in(&data), Some(Intent::Run));
        std::fs::write(data.join(NEW_FILE), "").unwrap();
        assert_eq!(intent_in(&data), Some(Intent::New));
        std::fs::write(data.join(STOPPED_FILE), "").unwrap();
        assert_eq!(intent_in(&data), Some(Intent::Stopped), "the Stop wins");
        std::fs::remove_file(data.join(NEW_FILE)).unwrap();
        assert_eq!(intent_in(&data), Some(Intent::Stopped));
        let own = node_api::install::updater_dir(Install::MacApp, None, Some(&t.0.join("home"))).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        assert_eq!(quit_ago(&own, now), None);
        std::fs::create_dir_all(app_dir(&own).join("update")).unwrap();
        std::fs::write(app_dir(&own).join("update").join(QUIT_MARK), "").unwrap();
        assert!(quit_ago(&own, now + 5).is_some_and(|a| a <= 10), "{:?}", quit_ago(&own, now + 5));
        assert_eq!(quit_ago(&own, 0), None, "dated ahead of the clock: no hold");
        // The Mac's own look, at each run, is given the data folder.
        let (m, _) = mac(&t.0, vec![]);
        let d = node_api::DataDir::new(&data);
        assert_eq!(m.keep_validator(&d), Some(format!("kept {}", data.display())));
    }

    /// After a Go back by hand to a release before the updater, its
    /// agent's file goes, then the agent leaves launchd.
    #[test]
    fn the_updater_takes_its_agent_off() {
        let (plist, argv) = agent_removal(Path::new("/Users/someone"), 501);
        assert_eq!(plist, Path::new("/Users/someone/Library/LaunchAgents/io.6529.validator.updater.plist"));
        assert_eq!(argv.join(" "), "/bin/launchctl bootout gui/501/io.6529.validator.updater");
    }

    #[test]
    fn only_the_apps_own_validator_updates_by_itself() {
        let app = Path::new("/Applications/6529 Validator.app");
        assert_eq!(bundle_of(&app.join("Contents/Resources/validator")).as_deref(), Some(app));
        let home = Path::new("/Users/a/Applications/6529 Validator.app");
        assert_eq!(bundle_of(&home.join("Contents/Resources/validator")).as_deref(), Some(home));
        for other in [
            "/usr/local/bin/validator",
            "/Applications/6529 Validator.app/Contents/MacOS/validator-app",
            "/tmp/validator",
        ] {
            assert_eq!(bundle_of(Path::new(other)), None, "{other}");
        }
        let t = Temp::new("program");
        let (m, _) = mac(&t.0, vec![]);
        assert_eq!(m.installed_program(), t.0.join("Applications/6529 Validator.app/Contents/Resources/validator"));
        assert_eq!(m.install(), Install::MacApp);
        // The updater's folder is the app's, as the node reads it.
        let own = m.own_dir().unwrap();
        assert!(
            own.is_dir() && own.ends_with("Library/Application Support/6529 Validator/updater"),
            "{}",
            own.display()
        );
        assert_eq!(app_dir(&own), t.0.join("home/Library/Application Support/6529 Validator"));
    }

    /// The line the node shows a standard account, word for word: Install
    /// now opens the download in Finder, and replacing the app there asks
    /// for an administrator.
    #[test]
    fn an_account_that_cant_replace_the_app_is_told_what_to_do() {
        assert_eq!(
            blocked_line(Path::new("/Applications")),
            "This Mac account can't replace 6529 Validator in Applications, so updates don't install by \
             themselves. Install each one from the Update page, with an administrator's name and password."
        );
        assert!(blocked_line(Path::new("/Users/Shared/Apps")).contains(" in Apps, "));
        let t = Temp::new("blocked");
        let (mut m, _) = mac(&t.0, vec![]);
        assert_eq!(m.blocked(), None);
        // The folder, or the app itself (another account's, dragged in by
        // an administrator).
        m.writable = |p| !p.ends_with("Applications");
        assert_eq!(m.blocked(), Some(blocked_line(&t.0.join("Applications"))));
        m.writable = |p| !p.ends_with("6529 Validator.app");
        assert!(m.blocked().is_some());
        // The app on another disk than the home folder: renames can't
        // reach it, writable or not.
        m.writable = |_| true;
        m.volume = |p| Some(if p.ends_with("6529 Validator.app") { 2 } else { 1 });
        assert_eq!(m.blocked(), Some(other_disk_line()));
        assert_eq!(
            other_disk_line(),
            "6529 Validator is on a different disk from this Mac account's home folder, so updates don't install by \
             themselves. Install each one from the Update page."
        );
        // Not known: no line.
        m.volume = |_| None;
        assert_eq!(m.blocked(), None);
    }

    /// The real check, on this machine's own folders.
    #[cfg(target_os = "macos")]
    #[test]
    fn writable_asks_the_system() {
        assert!(may_write(&std::env::temp_dir()));
        assert!(!may_write(Path::new("/System")));
        assert!(!may_write(Path::new("/no/such/folder")));
    }

    #[test]
    fn the_apps_line_says_how_it_ended() {
        let r = |code, out: &str, err: &str| read_end(&Ran { code, stdout: out.into(), stderr: err.into() }).0;
        // The app's own lines (crates/app, update::ended): the reason for
        // the holder's line, the words for the log.
        assert_eq!(
            read_end(&Ran {
                code: Some(0),
                stdout: "{\"outcome\":\"swapped\",\"why\":\"\",\"words\":\"replaced\"}\n".into(),
                stderr: String::new()
            }),
            (End::Swapped, Some("replaced".into()))
        );
        assert_eq!(
            read_end(&Ran {
                code: Some(75),
                stdout: "{\"outcome\":\"again\",\"why\":\"the validator didn't stop\",\"words\":\"The validator didn't stop (x), so nothing changed.\"}".into(),
                stderr: String::new()
            }),
            (End::Again("the validator didn't stop".into()), Some("The validator didn't stop (x), so nothing changed.".into()))
        );
        // An app's line without a reason: its words.
        assert_eq!(
            r(Some(75), "{\"outcome\":\"again\",\"words\":\"The validator didn't stop.\"}\n", ""),
            End::Again("The validator didn't stop.".into())
        );
        assert_eq!(
            r(Some(1), "{\"outcome\":\"failed\",\"words\":\"Not signed.\"}", ""),
            End::Failed("Not signed.".into())
        );
        assert_eq!(r(Some(64), "{\"outcome\":\"failed\",\"words\":\"unknown\"}", ""), End::Failed("unknown".into()));
        // The last line counts, after anything else it wrote.
        assert_eq!(r(Some(0), "hello\n{\"outcome\":\"swapped\",\"words\":\"w\"}\n\n", ""), End::Swapped);
        // No line: an app that doesn't know the words ends 0 and says nothing.
        assert_eq!(r(Some(0), "", ""), End::Failed("the app's program didn't say how it ended".into()));
        assert_eq!(r(Some(75), "", ""), End::Again("the app's program ended with code 75".into()));
        // A crash or a kill is passing: three tries, then the release is left.
        assert_eq!(r(Some(101), "", "panicked\n"), End::Again("the app's program ended with code 101".into()));
        assert_eq!(r(None, "", ""), End::Again("the app's program was ended by a signal".into()));
        assert!(matches!(r(Some(0), "{\"outcome\":\"later\"}", ""), End::Failed(_)));
    }

    #[test]
    fn the_app_installs_the_updaters_copy() {
        let t = Temp::new("install");
        let data = node_api::DataDir::new(t.0.join("data"));
        let (m, calls) = mac(
            &t.0,
            vec![
                ran(0, "{\"outcome\":\"swapped\",\"words\":\"replaced\"}"),
                ran(75, "{\"outcome\":\"again\",\"words\":\"Another update of the app is under way.\"}"),
                ran(1, "{\"outcome\":\"failed\",\"words\":\"Not notarized.\"}"),
                Err(End::Failed("it couldn't run".into())),
                Err(End::Again("it didn't end within 15 minutes".into())),
            ],
        );
        let own = m.own_dir().unwrap();
        let log = Log::new(Some(&own));
        let feed = feed();
        let ctx = Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let copy = own.join("work").join("6529-Validator-0.1.0-rc.15.dmg");
        assert_eq!(m.check_release(&copy, "test"), Ok(()));
        assert_eq!(m.keep_way_back(&ctx, A), Ok(()));
        assert_eq!(m.install_file(&ctx, &copy, A, B), Installed::Done);
        assert_eq!(
            m.install_file(&ctx, &copy, A, B),
            Installed::Retry("Another update of the app is under way.".into())
        );
        assert_eq!(m.install_file(&ctx, &copy, A, B), Installed::Failed("Not notarized.".into()));
        assert_eq!(m.install_file(&ctx, &copy, A, B), Installed::Failed("it couldn't run".into()));
        // Each run looks at the validator's agent after it.
        assert_eq!(calls.borrow().iter().filter(|c| c.1 == ["the validator's agent, moved false"]).count(), 4);
        assert_eq!(m.install_file(&ctx, &copy, A, B), Installed::Retry("it didn't end within 15 minutes".into()));
        let (program, args) = calls.borrow()[0].clone();
        // The installed app's own program, release A's: never a copy.
        assert_eq!(program, t.0.join("Applications/6529 Validator.app/Contents/MacOS/validator-app"));
        assert_eq!(
            args,
            [
                "--install-dmg".to_string(),
                copy.display().to_string(),
                "--from".into(),
                A.into(),
                "--release".into(),
                B.into(),
                "--software-id".into(),
                SID_B.into(),
                "--known".into(),
                format!("{A}={SID_A}"),
                "--data-dir".into(),
                data.root().display().to_string()
            ]
        );
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("the app: replaced"), "{text}");
        // A release the list doesn't name: the app isn't run.
        let runs = calls.borrow().len();
        assert_eq!(
            m.install_file(&ctx, &copy, A, "0.1.0-rc.16"),
            Installed::Failed("6529's release list doesn't name 0.1.0-rc.16".into())
        );
        assert_eq!(calls.borrow().len(), runs);
    }

    #[test]
    fn a_refused_install_waits_without_running_the_app() {
        let t = Temp::new("install-refused");
        let data = node_api::DataDir::new(t.0.join("data"));
        let (m, calls) = mac(&t.0, vec![]);
        let own = m.own_dir().unwrap();
        let log = Log::new(Some(&own));
        let feed = feed();
        let check_launch = |version: &str| {
            assert_eq!(version, B);
            Err("the minimum changed".into())
        };
        let ctx = Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &check_launch };
        let copy = own.join("work").join("6529-Validator-0.1.0-rc.15.dmg");
        assert_eq!(m.install_file(&ctx, &copy, A, B), Installed::Later("the minimum changed".into()));
        let manual = Ctx { still: &|| false, ..ctx };
        assert_eq!(m.install_file(&manual, &copy, A, B), Installed::Later(node_api::sm::auto::BY_HAND.into()));
        assert!(calls.borrow().is_empty());
    }

    /// Going back runs the kept release's own program, never the one that
    /// failed, and names the app to replace; a passing cause is tried again.
    #[test]
    fn going_back_runs_the_kept_release() {
        let t = Temp::new("back");
        let data = node_api::DataDir::new(t.0.join("data"));
        let again = "{\"outcome\":\"again\",\"words\":\"The validator didn't stop.\"}";
        let (m, calls) = mac(
            &t.0,
            vec![
                ran(75, again),
                ran(0, "{\"outcome\":\"swapped\",\"words\":\"back\"}"),
                ran(75, again),
                ran(75, again),
                ran(75, again),
            ],
        );
        let own = m.own_dir().unwrap();
        let log = Log::new(Some(&own));
        let feed = feed();
        let ctx = Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        assert_eq!(m.roll_back(&ctx, A), Err(format!("no app of {A} is kept for going back")));
        let program = keep(&m, A);
        assert_eq!(m.roll_back(&ctx, "0.1.0-rc.13"), Err("no app of 0.1.0-rc.13 is kept for going back".into()));
        assert!(calls.borrow().is_empty(), "nothing ran");
        assert_eq!(m.roll_back(&ctx, A), Ok(()));
        {
            let c: Vec<_> =
                calls.borrow().iter().filter(|c| !c.1[0].starts_with("the validator's agent")).cloned().collect();
            assert_eq!(c.len(), 2, "tried again once");
            assert_eq!(c[1].0, program);
            assert_eq!(
                c[1].1,
                [
                    "--roll-back".to_string(),
                    "--bundle".into(),
                    m.bundle.display().to_string(),
                    "--to".into(),
                    A.into(),
                    "--data-dir".into(),
                    data.root().display().to_string()
                ]
            );
        }
        // B back in place; then three passing failures.
        app_of(&m.bundle, B);
        assert_eq!(m.roll_back(&ctx, A), Err("The validator didn't stop.".into()));
        let runs = calls.borrow().iter().filter(|c| !c.1[0].starts_with("the validator's agent")).count();
        assert_eq!(runs, 5, "three tries");
        // A kept app without its program.
        std::fs::remove_file(&program).unwrap();
        assert_eq!(m.roll_back(&ctx, A), Err(format!("no app of {A} is kept for going back")));
    }

    #[test]
    fn update_rule19_rechecks_the_kept_app_after_the_retry_wait() {
        let switch = releases::assess::RULE_19_FROM_DAY;
        for (name, old, current, day, minimum) in [
            ("back-midnight", "0.31.17", "0.31.18", switch - 1, None),
            ("back-minimum", "0.31.18", "0.31.19", switch, Some("0.31.19")),
        ] {
            let t = Temp::new(name);
            let data = node_api::DataDir::new(t.0.join("data"));
            let (m, calls) = mac(&t.0, vec![Err(End::Again("the app is busy".into()))]);
            let own = m.own_dir().unwrap();
            let log = Log::new(Some(&own));
            let mut feed = feed();
            feed.releases[0].version = current.into();
            feed.releases[1].version = old.into();
            let mut later = feed.clone();
            later.sequence += 1;
            later.min_supported = minimum.map(String::from);
            app_of(&m.bundle, current);
            let program = keep(&m, old);
            let check_launch = |version: &str| {
                assert_eq!(version, old);
                let (list, today) = if calls.borrow().is_empty() { (&feed, day) } else { (&later, switch) };
                if releases::may_go_back(list, version, current, today, true) {
                    Ok(())
                } else {
                    Err("the minimum changed".into())
                }
            };
            let ctx =
                Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &check_launch };
            assert_eq!(m.roll_back(&ctx, old), Err("the minimum changed".into()), "{name}");
            let calls = calls.borrow();
            assert_eq!(calls.len(), 2, "one try, then the agent check: {name}");
            assert_eq!(calls[0].0, program, "{name}");
            assert_eq!(calls[1].1, ["the validator's agent, moved false"], "{name}");
            assert!(log_of(&own).contains(&format!("going back to {old} waits")), "{name}");
            assert_eq!(release_of(&m.bundle).as_deref(), Some(current));
        }
    }

    #[test]
    fn update_rule19_rechecks_the_kept_app_after_taking_the_swap_mark() {
        let t = Temp::new("back-mark-midnight");
        let data = node_api::DataDir::new(t.0.join("data"));
        let (mut m, calls) = mac(&t.0, vec![]);
        let own = m.own_dir().unwrap();
        let log = Log::new(Some(&own));
        let feed = feed();
        let switch = releases::assess::RULE_19_FROM_DAY;
        let day = Rc::new(std::cell::Cell::new(switch - 1));
        let clock = day.clone();
        app_of(&m.bundle, "0.31.18");
        keep(&m, "0.31.17");
        keep_in(&m, "new", "0.31.18");
        // The previous app is found first. Only clearing the folder under
        // the swap mark looks at the app in new/.
        m.check = Box::new(move |app| {
            if app.parent().is_some_and(|p| p.ends_with("new")) {
                clock.set(switch);
            }
            Ok(())
        });
        let check_launch = |version: &str| {
            if releases::meets_chain_floor(version, day.get()) {
                Ok(())
            } else {
                Err("the minimum changed".into())
            }
        };
        let ctx = Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &check_launch };
        assert_eq!(m.roll_back(&ctx, "0.31.17"), Err("the minimum changed".into()));
        assert_eq!(day.get(), switch);
        assert!(calls.borrow().is_empty());
    }

    /// A try at going back cut short after it moved the kept app to new/:
    /// the next try runs it from there.
    #[test]
    fn the_next_try_finds_the_kept_app_where_the_last_left_it() {
        let t = Temp::new("back-moved");
        let data = node_api::DataDir::new(t.0.join("data"));
        let crash = Ran {
            code: Some(101),
            stdout: String::new(),
            stderr: "moved the kept app to new/
"
            .into(),
        };
        let (m, calls) = mac(&t.0, vec![Ok(crash), ran(0, "{\"outcome\":\"swapped\",\"words\":\"back\"}")]);
        let own = m.own_dir().unwrap();
        let log = Log::new(Some(&own));
        let feed = feed();
        let ctx = Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        keep(&m, A);
        app_of(&m.bundle, B);
        assert_eq!(m.roll_back(&ctx, A), Ok(()));
        let runs: Vec<PathBuf> = calls
            .borrow()
            .iter()
            .filter(|c| !c.1[0].starts_with("the validator's agent"))
            .map(|c| c.0.clone())
            .collect();
        assert_eq!(runs.len(), 2);
        assert!(runs[1].starts_with(app_dir(&own).join("update").join("new")), "{}", runs[1].display());
    }

    /// A going back cut short leaves the kept app in new/ or
    /// previous.old/: it is still found, and its own run puts it back.
    #[test]
    fn a_way_back_cut_short_still_finds_the_kept_app() {
        let t = Temp::new("back-cut");
        let (m, _) = mac(&t.0, vec![]);
        let own = m.own_dir().unwrap();
        let log = Log::new(Some(&own));
        for folder in ["new", "previous.old", "previous"] {
            let program = keep_in(&m, folder, A);
            assert_eq!(m.kept(&log, &own, A), Ok(program.clone()), "{folder}");
            // The release is the kept app's own word.
            assert!(m.kept(&log, &own, B).is_err());
            std::fs::remove_dir_all(app_dir(&own).join("update")).unwrap();
        }
    }

    /// An app of another Developer ID team in `folder` of the update folder
    /// (`Contents/team` stands in for what codesign would say), as release
    /// `version`. On Unix its validator says that release and leaves the
    /// file `ran` if anything runs it; elsewhere the tests' release.json
    /// says it.
    fn foreign_in(m: &Mac, folder: &str, version: &str, ran: &Path) {
        let app = app_dir(&m.own).join("update").join(folder).join("6529 Validator.app");
        app_of(&app, version);
        std::fs::write(app.join("Contents").join("team"), "OTHERTEAM").unwrap();
        #[cfg(unix)]
        stand_in(
            &app.join("Contents").join("Resources").join("validator"),
            &format!("#!/bin/sh\ntouch '{}'\necho 'validator {version}'\n", ran.display()),
        );
        #[cfg(not(unix))]
        let _ = ran;
    }

    /// The way back looks for the kept release only among apps that pass
    /// the checks a new app passes (codesign, the bundle ID, the team of
    /// this program's app), so nothing in the update folder runs before
    /// them. An app of another team left there, saying it is the release to
    /// go back to, is never run, wherever it lies.
    #[test]
    fn nothing_in_the_update_folder_runs_before_its_checks() {
        let t = Temp::new("back-foreign");
        let data = node_api::DataDir::new(t.0.join("data"));
        let (mut m, calls) = mac(&t.0, vec![]);
        m.check = Box::new(|app: &Path| {
            if app.join("Contents").join("team").exists() {
                Err("its Developer ID team is OTHERTEAM, not the app's ABCDE12345".into())
            } else {
                Ok(())
            }
        });
        let own = m.own_dir().unwrap();
        let log = Log::new(Some(&own));
        let feed = feed();
        let ctx = Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let ran = t.0.join("ran");
        app_of(&m.bundle, B);
        for folder in ["new", "previous", "previous.old"] {
            foreign_in(&m, folder, A, &ran);
            assert_eq!(m.kept(&log, &own, A), Err(format!("no app of {A} is kept for going back")), "{folder}");
            assert_eq!(m.roll_back(&ctx, A), Err(format!("no app of {A} is kept for going back")), "{folder}");
            assert!(calls.borrow().is_empty(), "{folder}: {:?}", calls.borrow());
            assert!(!ran.exists(), "{folder}: the validator of an app that failed its checks ran");
        }
        // The kept app that passes them, beside the others, is the one found.
        std::fs::remove_dir_all(app_dir(&own).join("update").join("previous.old")).unwrap();
        let program = keep_in(&m, "previous.old", A);
        assert_eq!(m.kept(&log, &own, A), Ok(program));
        assert!(!ran.exists());
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("isn't run: its Developer ID team is OTHERTEAM, not the app's ABCDE12345"), "{text}");
    }

    /// Before the kept release's program runs, an app in update/new or
    /// update/previous.old that fails the checks is moved aside and
    /// deleted: the kept program can be an older release's, whose own
    /// repair runs an app there unchecked (rc.14's mend_kept). One that
    /// passes stays.
    #[test]
    fn a_failing_app_is_removed_before_the_kept_release_runs() {
        let t = Temp::new("back-clear");
        let data = node_api::DataDir::new(t.0.join("data"));
        let (mut m, calls) = mac(&t.0, vec![ran(0, "{\"outcome\":\"swapped\",\"words\":\"back\"}")]);
        m.check = Box::new(|app: &Path| {
            if app.join("Contents").join("team").exists() {
                Err("its Developer ID team is OTHERTEAM, not the app's ABCDE12345".into())
            } else {
                Ok(())
            }
        });
        let own = m.own_dir().unwrap();
        let log = Log::new(Some(&own));
        let feed = feed();
        let ctx = Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let ran_file = t.0.join("ran");
        let program = keep(&m, A);
        app_of(&m.bundle, B);
        foreign_in(&m, "new", A, &ran_file);
        foreign_in(&m, "previous.old", A, &ran_file);
        let update = app_dir(&own).join("update");
        assert_eq!(m.roll_back(&ctx, A), Ok(()));
        let runs: Vec<PathBuf> = calls
            .borrow()
            .iter()
            .filter(|c| !c.1[0].starts_with("the validator's agent"))
            .map(|c| c.0.clone())
            .collect();
        assert_eq!(runs, [program], "the kept release ran");
        for folder in ["new", "previous.old"] {
            assert!(!update.join(folder).join("6529 Validator.app").exists(), "{folder} still holds the app");
        }
        assert!(update.join("previous").join("6529 Validator.app").is_dir(), "the kept release stays");
        assert!(!ran_file.exists());
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("is removed before the kept release runs"), "{text}");
    }

    /// The updater clears the app's update folder only under the app's swap
    /// mark: while Install now or a Go back holds it (copying an app into
    /// new/, moving the kept app), it waits for the mark. When the wait runs
    /// out, the kept program doesn't run: an older release's own repair
    /// (rc.14's mend_kept) would run the app left in new/ unchecked. That
    /// try ends as one to try again, after the wait between tries, and the
    /// way back fails only after its last. With the mark free, the failing
    /// app goes and the kept release runs.
    #[test]
    fn the_kept_release_runs_only_once_the_update_folder_is_cleared() {
        let t = Temp::new("clear-mark");
        let data = node_api::DataDir::new(t.0.join("data"));
        let (mut m, calls) = mac(&t.0, vec![ran(0, "{\"outcome\":\"swapped\",\"words\":\"back\"}")]);
        m.check = Box::new(|app: &Path| {
            if app.join("Contents").join("team").exists() {
                Err("its Developer ID team is OTHERTEAM, not the app's ABCDE12345".into())
            } else {
                Ok(())
            }
        });
        let own = m.own_dir().unwrap();
        let log = Log::new(Some(&own));
        let feed = feed();
        let ctx = Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let program = keep(&m, A);
        app_of(&m.bundle, B);
        foreign_in(&m, "new", A, &t.0.join("ran"));
        let update = app_dir(&own).join("update");
        let staged = update.join("new").join("6529 Validator.app");
        let runs = || -> Vec<PathBuf> {
            calls
                .borrow()
                .iter()
                .filter(|c| !c.1[0].starts_with("the validator's agent"))
                .map(|c| c.0.clone())
                .collect()
        };
        // Another swap holds the mark, as crates/app's SwapMark::take does.
        let held =
            std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(update.join("swapping")).unwrap();
        held.try_lock().unwrap();
        let began = Instant::now();
        let e = m.roll_back(&ctx, A).unwrap_err();
        assert!(e.contains("couldn't be cleared"), "{e}");
        assert!(began.elapsed() >= m.mark_wait * BACK_TRIES, "it waited for the mark at each try");
        assert_eq!(runs(), Vec::<PathBuf>::new(), "nothing of the kept release ran");
        assert!(staged.is_dir(), "an app another swap may be copying stays");
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert_eq!(text.matches("going back to 0.1.0-rc.14 waits").count(), (BACK_TRIES - 1) as usize, "{text}");
        // The mark free: the failing app goes, then the kept release runs.
        drop(held);
        assert_eq!(m.roll_back(&ctx, A), Ok(()));
        assert!(!staged.exists(), "the failing app goes under the mark");
        assert_eq!(runs(), [program], "the kept release ran");
    }

    /// The updater lets the app's swap mark go before the kept program
    /// runs, which takes it itself: the stand-in program finds it free.
    #[test]
    fn the_kept_program_finds_the_swap_mark_free() {
        let t = Temp::new("mark-free");
        let data = node_api::DataDir::new(t.0.join("data"));
        let (mut m, _calls) = mac(&t.0, vec![]);
        let own = m.own_dir().unwrap();
        let log = Log::new(Some(&own));
        let feed = feed();
        let ctx = Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        keep(&m, A);
        app_of(&m.bundle, B);
        let mark = app_dir(&own).join("update").join("swapping");
        let in_place = m.bundle.clone();
        let found = Rc::new(RefCell::new(Vec::new()));
        let seen = found.clone();
        m.run = Box::new(move |_: &Path, _: &[OsString], _| {
            // A child another test started can hold a copy of a descriptor
            // until it runs its program: a few moments at most.
            let free = (0..50).any(|_| {
                let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&mark).unwrap();
                let ok = f.try_lock().is_ok();
                if !ok {
                    std::thread::sleep(Duration::from_millis(100));
                }
                ok
            });
            seen.borrow_mut().push(free);
            app_of(&in_place, A);
            Ok(Ran {
                code: Some(0),
                stdout: "{\"outcome\":\"swapped\",\"words\":\"back\"}".into(),
                stderr: String::new(),
            })
        });
        assert_eq!(m.roll_back(&ctx, A), Ok(()));
        assert_eq!(*found.borrow(), [true], "the kept program ran once, with the mark free");
    }

    /// The team is the one TeamIdentifier line's whole value, a Developer ID
    /// team's ten capital letters and digits, compared exactly: a prefix or
    /// a suffix of the app's team, a space, no line, or two lines is no
    /// team, which refuses. The identifier is one line's whole value too.
    #[test]
    fn the_team_is_read_exactly() {
        let team = |lines: &str| codesign_fields(&format!("Identifier=io.6529.validator\n{lines}")).1;
        assert_eq!(team("TeamIdentifier=TEAM123456\n"), Some("TEAM123456".into()));
        for bad in [
            "TeamIdentifier=TEAM12345\n",
            "TeamIdentifier=TEAM1234567\n",
            "TeamIdentifier=XTEAM123456\n",
            "TeamIdentifier= TEAM123456\n",
            "TeamIdentifier=TEAM123456 \n",
            "TeamIdentifier=TEAM 123456\n",
            "  TeamIdentifier=TEAM123456\n",
            "TeamIdentifier=team123456\n",
            "",
            "TeamIdentifier=TEAM123456\nTeamIdentifier=TEAM123456\n",
            "TeamIdentifier=TEAM123456\nTeamIdentifier=OTHER12345\n",
        ] {
            let t = team(bad);
            assert_eq!(t, None, "{bad:?}");
            assert!(same_maker(&(Some(BUNDLE_ID.into()), t), Some("TEAM123456"), false).is_err(), "{bad:?}");
        }
        let two = "Identifier=io.6529.validator\nIdentifier=io.6529.validator.x\nTeamIdentifier=TEAM123456\n";
        assert_eq!(codesign_fields(two).0, None);
    }

    /// codesign's words read as the app reads them, and an app runs only
    /// with the bundle ID and the team of the app in place; a test-feed
    /// build asks the bundle ID alone.
    #[test]
    fn an_app_runs_only_with_the_team_of_the_app_in_place() {
        let text = "Executable=/Applications/6529 Validator.app/Contents/MacOS/validator-app\n\
                    Identifier=io.6529.validator\nFormat=app bundle with Mach-O universal\n\
                    TeamIdentifier=ABCDE12345\n";
        let ids = codesign_fields(text);
        assert_eq!(ids, (Some(BUNDLE_ID.into()), Some("ABCDE12345".into())));
        assert_eq!(codesign_fields("Identifier=validator\nTeamIdentifier=not set\n"), (Some("validator".into()), None));
        assert_eq!(same_maker(&ids, Some("ABCDE12345"), false), Ok(()));
        assert_eq!(
            same_maker(&ids, Some("ZZZZZ99999"), false),
            Err("its Developer ID team is ABCDE12345, not the app's ZZZZZ99999".into())
        );
        let ad_hoc = (Some(BUNDLE_ID.to_string()), None);
        assert_eq!(
            same_maker(&ad_hoc, Some("ABCDE12345"), false),
            Err("its Developer ID team is not set, not the app's ABCDE12345".into())
        );
        // An unsigned or ad hoc app in place checks nothing against itself.
        assert_eq!(
            same_maker(&ids, None, false),
            Err("the app in place has no Developer ID team to check it against".into())
        );
        let other = (Some("com.example.app".to_string()), Some("ABCDE12345".to_string()));
        assert_eq!(
            same_maker(&other, Some("ABCDE12345"), false),
            Err("it isn't 6529 Validator (com.example.app)".into())
        );
        assert_eq!(same_maker(&ad_hoc, None, true), Ok(()));
        assert!(same_maker(&other, None, true).is_err());
    }

    /// The app in place says what is installed: a swap cut short after its
    /// renames counts as done, and a way back run again does nothing.
    #[test]
    fn the_app_in_place_says_what_is_installed() {
        let t = Temp::new("in-place");
        let data = node_api::DataDir::new(t.0.join("data"));
        let (m, calls) = mac(
            &t.0,
            vec![
                Err(End::Again("the app's program didn't end within 15 minutes".into())),
                ran(1, "{\"outcome\":\"failed\",\"why\":\"no\",\"words\":\"No.\"}"),
            ],
        );
        let own = m.own_dir().unwrap();
        let log = Log::new(Some(&own));
        let feed = feed();
        let ctx = Ctx { data: &data, own: &own, feed: &feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let in_place = |v: &str| {
            let res = m.bundle.join("Contents").join("Resources");
            std::fs::create_dir_all(&res).unwrap();
            std::fs::write(res.join("release.json"), format!(r#"{{"version":"{v}"}}"#)).unwrap();
        };
        in_place(B);
        let copy = own.join("work").join("6529-Validator-0.1.0-rc.15.dmg");
        assert_eq!(m.install_file(&ctx, &copy, A, B), Installed::Done, "stopped after the swap");
        in_place(A);
        assert_eq!(m.install_file(&ctx, &copy, A, B), Installed::Failed("no".into()), "nothing moved");
        // Going back to A, with A in place already: nothing runs.
        assert_eq!(m.roll_back(&ctx, A), Ok(()));
        // Two runs, and the validator's agent loaded after each that
        // counts as done.
        let agent = |c: &(PathBuf, Vec<String>)| c.1 == ["the validator's agent, moved true"];
        assert_eq!(calls.borrow().len(), 5, "two runs, three looks at the agent");
        assert_eq!(calls.borrow().iter().filter(|c| agent(c)).count(), 2);
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains(&format!("but the app in place is {B}, so it counts as done")), "{text}");
        assert!(text.contains("the app: No."), "{text}");
    }

    #[test]
    fn output_and_exit_share_one_deadline() {
        use std::cell::Cell;
        use std::io::{self, Read as _};
        struct Pending;
        impl io::Read for Pending {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }

        for pending in 0..3 {
            let reader = |stream| {
                let final_read: Box<dyn io::Read> =
                    if pending == stream { Box::new(Pending) } else { Box::new(io::empty()) };
                b"partial".as_slice().chain(final_read)
            };
            let left = Cell::new(Duration::from_millis(35));
            let result = collect_program(
                reader(0),
                reader(1),
                || {
                    assert_eq!(pending, 2, "both streams must finish before reaping");
                    Ok(None)
                },
                || left.get(),
                |wait| left.set(left.get().checked_sub(wait).expect("sleep stayed within the deadline")),
            )
            .unwrap();
            assert!(result.is_none());
            assert!(left.get().is_zero());
        }
    }

    #[test]
    fn output_is_complete_or_rejected() {
        let capture = |bytes: &[u8]| {
            collect_program(
                bytes,
                b"notice".as_slice(),
                || Ok(Some(std::process::ExitStatus::default())),
                || Duration::from_secs(1),
                |_| panic!("no wait for buffered output"),
            )
        };
        let mut bytes = vec![b'x'; OUTPUT_LIMIT];
        let ran = capture(&bytes).unwrap().unwrap();
        assert_eq!(ran.stdout.as_bytes(), bytes);
        assert_eq!(ran.stderr, "notice");
        bytes.push(b'y');
        assert!(capture(&bytes).is_err());
    }

    #[test]
    fn continuous_output_still_checks_the_deadline() {
        let mut ticks = 2u64;
        let result = collect_program(
            std::io::repeat(b'x'),
            std::io::repeat(b'y'),
            || panic!("readers still active"),
            || {
                ticks = ticks.saturating_sub(1);
                Duration::from_millis(ticks)
            },
            |_| panic!("the readers are making progress"),
        )
        .unwrap();
        assert!(result.is_none());
    }

    /// A program that outlives its time is stopped, and what it said is
    /// read whole.
    #[cfg(unix)]
    #[test]
    fn a_program_is_waited_for_and_stopped_at_its_limit() {
        let sh = Path::new("/bin/sh");
        let r =
            run_program(sh, &["-c".into(), "echo out; echo err >&2; exit 75".into()], Duration::from_secs(30)).unwrap();
        assert_eq!(r, Ran { code: Some(75), stdout: "out\n".into(), stderr: "err\n".into() });
        let t0 = Instant::now();
        let e = run_program(sh, &["-c".into(), "sleep 30".into()], Duration::from_secs(1)).unwrap_err();
        assert!(matches!(&e, End::Again(w) if w.ends_with("didn't end within 1 second")), "{e:?}");
        assert_eq!(span(SWAP_LIMIT), "15 minutes");
        assert!(t0.elapsed() < Duration::from_secs(10));
        assert!(matches!(run_program(Path::new("/no/such/program"), &[], Duration::from_secs(1)), Err(End::Failed(_))));
    }

    /// The validator's own word comes first: release.json says "0.1.0" for
    /// every candidate.
    #[cfg(unix)]
    #[test]
    fn the_release_in_place_is_what_its_validator_says() {
        let t = Temp::new("says");
        let app = t.0.join("6529 Validator.app");
        app_of(&app, "0.1.0");
        let v = app.join("Contents").join("Resources").join("validator");
        stand_in(&v, "#!/bin/sh\necho 'validator 0.1.0-rc.95 (commit 0123abcd)'\n");
        assert_eq!(release_of(&app).as_deref(), Some("0.1.0-rc.95"));
        // A validator that fails or hangs names no release; the tests'
        // stand-in, release.json, answers instead, and only in tests.
        stand_in(&v, "#!/bin/sh\nexit 3\n");
        assert_eq!(release_of(&app).as_deref(), Some("0.1.0"));
        stand_in(&v, "#!/bin/sh\nsleep 30\n");
        let t0 = Instant::now();
        assert_eq!(release_of(&app).as_deref(), Some("0.1.0"));
        // It ran (a stand-in that didn't start would answer at once), and
        // was stopped at the limit.
        assert!(t0.elapsed() >= RELEASE_SAYS_WITHIN, "{:?}", t0.elapsed());
        assert!(t0.elapsed() < RELEASE_SAYS_WITHIN + Duration::from_secs(5), "{:?}", t0.elapsed());
    }

    /// At its time limit the program's whole group stops, a tool it started
    /// too, and only that group: this test, the caller, lives on to check.
    /// (procps' kill(1), given `-KILL -PID`, killed the caller's group.)
    #[cfg(unix)]
    #[test]
    fn the_time_limit_stops_the_programs_group_and_spares_the_caller() {
        let t = Temp::new("group");
        let pid_file = t.0.join("tool.pid");
        let script = format!("sleep 60 & echo $! > '{}'; wait", pid_file.display());
        // On a loaded computer the shell may not have started the tool by
        // the limit: then again, with a longer one.
        let pid = [2, 10, 30]
            .into_iter()
            .find_map(|secs| {
                let _ = std::fs::remove_file(&pid_file);
                let limit = Duration::from_secs(secs);
                let e = run_program(Path::new("/bin/sh"), &["-c".into(), script.clone().into()], limit).unwrap_err();
                let words = format!("didn't end within {secs} seconds");
                assert!(matches!(&e, End::Again(w) if w.ends_with(&words)), "{e:?}");
                std::fs::read_to_string(&pid_file).ok().map(|p| p.trim().to_string()).filter(|p| !p.is_empty())
            })
            .expect("the shell started the tool within 30 seconds");
        let alive = || {
            std::process::Command::new("/bin/kill")
                .args(["-0", &pid])
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        let until = Instant::now() + Duration::from_secs(10);
        while alive() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!alive(), "the tool the program started, pid {pid}, still runs");
        // Still here: the caller's own group was spared.
    }
}
