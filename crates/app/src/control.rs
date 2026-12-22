//! Starting and stopping the validator's service from the app: what runs,
//! and with what rights. Pure, so every platform's commands are tested on
//! any machine; `main.rs` carries them out.
//!
//! | Where the validator runs | Stop | Start | Restart | Rights |
//! | --- | --- | --- | --- | --- |
//! | Windows service `6529-validator` (the .msi) | `validator.exe service stop` | `validator.exe service start` | `validator.exe service restart` | Windows' UAC prompt (elevated) |
//! | macOS LaunchAgent `io.6529.validator.agent` (the app) | `launchctl disable`, `launchctl bootout` | `launchctl enable`, `launchctl bootstrap` | `launchctl enable`, `launchctl kickstart -k` | none: the user's own agent |
//! | macOS LaunchDaemon `io.6529.validator` (`sudo validator service install`) | `validator service stop` | `validator service start` | `validator service restart` | macOS's administrator prompt |
//!
//! Restart is one command, so Windows and macOS ask once (B116).
//!
//! Stop is durable: the validator stays stopped after a restart, until
//! Start (packaging/README.md, "The app"; `validator service stop`).

use std::path::{Path, PathBuf};

/// The Windows service's name (crates/validator, `service.rs`).
pub const WINDOWS_SERVICE: &str = "6529-validator";
/// The app install's LaunchAgent (packaging/macos).
pub const MAC_AGENT: &str = "io.6529.validator.agent";
/// The system daemon of `sudo validator service install`.
pub const MAC_DAEMON: &str = "io.6529.validator";

/// Start or stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Start, and start with the computer (or at login) again.
    Start,
    /// Stop, and stay stopped until Start.
    Stop,
    /// Stop, then start again (the screens of a validator that doesn't
    /// answer).
    Restart,
}

impl Action {
    /// `start` or `stop`, as `validator service` spells it.
    pub fn word(self) -> &'static str {
        match self {
            Action::Start => "start",
            Action::Stop => "stop",
            Action::Restart => "restart",
        }
    }
}

/// How the validator runs on this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Manager {
    /// The Windows service; `validator` is `validator.exe` beside the app.
    WindowsService {
        /// `C:\Program Files\6529 Validator\validator.exe`.
        validator: PathBuf,
    },
    /// The user's LaunchAgent (the app's own setup).
    MacAgent {
        /// The user's id, for `gui/<uid>`.
        uid: u32,
        /// `~/Library/LaunchAgents/io.6529.validator.agent.plist`.
        plist: PathBuf,
        /// The validator program inside the app: it keeps the holder's Stop
        /// on file (`validator service record-stop|clear-stop`).
        validator: PathBuf,
        /// The validator's data folder, where the Stop is kept.
        data_dir: PathBuf,
    },
    /// The system LaunchDaemon.
    MacDaemon {
        /// The validator program inside the app.
        validator: PathBuf,
    },
}

/// One program to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    /// The program.
    pub program: PathBuf,
    /// Its arguments.
    pub args: Vec<String>,
    /// Run with administrator rights (Windows: the UAC prompt).
    pub elevated: bool,
}

impl Command {
    fn new(program: impl Into<PathBuf>, args: &[&str], elevated: bool) -> Command {
        Command { program: program.into(), args: args.iter().map(|a| a.to_string()).collect(), elevated }
    }
}

/// The commands that start or stop the validator, in order; the first that
/// fails ends the action. Stopping a stopped validator or starting a
/// running one is not a failure (`validator service` says so itself; the
/// app ignores `launchctl`'s complaint about an agent already gone or
/// already there).
pub fn commands(manager: &Manager, action: Action) -> Vec<Command> {
    match manager {
        Manager::WindowsService { validator } => {
            vec![Command::new(validator, &["service", action.word()], true)]
        }
        Manager::MacAgent { uid, plist, validator, data_dir } => {
            let target = format!("gui/{uid}/{MAC_AGENT}");
            let domain = format!("gui/{uid}");
            let launchctl = "/bin/launchctl";
            let data = data_dir.display().to_string();
            // The holder's Stop on file first, as every other Stop
            // (service-sm's intent machine): a data folder copied to another
            // Mac, or an agent loaded again, stays stopped.
            let record = |word: &str| Command::new(validator, &["service", word, "--data-dir", &data], false);
            match action {
                Action::Stop => vec![
                    record("record-stop"),
                    Command::new(launchctl, &["disable", &target], false),
                    Command::new(launchctl, &["bootout", &target], false),
                ],
                // Set to start, the Stop off file, then started: half way,
                // either the Stop holds or the agent is set to start.
                Action::Start => vec![
                    Command::new(launchctl, &["enable", &target], false),
                    record("clear-stop"),
                    Command::new(launchctl, &["bootstrap", &domain, &plist.display().to_string()], false),
                ],
                Action::Restart => vec![
                    Command::new(launchctl, &["enable", &target], false),
                    record("clear-stop"),
                    Command::new(launchctl, &["kickstart", "-k", &target], false),
                ],
            }
        }
        Manager::MacDaemon { validator } => {
            let script = format!(
                "do shell script {} with administrator privileges",
                applescript_string(&format!("{} service {}", sh_word(&validator.display().to_string()), action.word()))
            );
            vec![Command::new("/usr/bin/osascript", &["-e", &script], false)]
        }
    }
}

/// Whether a failed command still did what was asked: `launchctl bootout`
/// of an agent that is not loaded (exit 3, "No such process"), or
/// `bootstrap` of one already loaded (exit 5 or 37, "already loaded").
pub fn harmless_failure(cmd: &Command, code: i32) -> bool {
    let sub = cmd.args.first().map(String::as_str);
    // The Mac agent's Stop goes on when its record can't be written (a full
    // disk): disabled and unloaded, launchd's flag keeps it on this Mac, and
    // each open tries to put it on file until it is (agent_at_open). Start's clear-stop is
    // no such step: a Stop left on file would hold the run it starts.
    goes_on_without(cmd)
        || cmd.program == Path::new("/bin/launchctl")
            && matches!((sub, code), (Some("bootout"), 3 | 36 | 113) | (Some("bootstrap"), 5 | 17 | 37))
}

/// A step whose failure, even to start, doesn't end its job: the Mac
/// agent's `record-stop` (see [`harmless_failure`]).
pub fn goes_on_without(cmd: &Command) -> bool {
    cmd.args.get(..2).is_some_and(|a| a == ["service", "record-stop"])
}

/// What the Mac app does with its agent when it opens, from the holder's
/// record in the data folder and launchd's disabled flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentAtOpen {
    /// Put the Stop on file: an older app's Stop (the flag, no record).
    pub record_stop: bool,
    /// Leave it stopped: the holder stopped it.
    pub stays_stopped: bool,
    /// Set it not to start (and unload it, if launchd loaded it): the
    /// record holds, as on a Mac a stopped data folder was copied to.
    pub disable: bool,
}

/// [`AgentAtOpen`] for `record` (the Stop on file) and `flag` (launchd's).
/// Since this app's Start sets the agent to start first, launchd's flag
/// with no record is a Stop: an older app's, or this app's whose record
/// couldn't be written. It goes on file at every open until it is.
pub fn agent_at_open(record: bool, flag: bool) -> AgentAtOpen {
    AgentAtOpen { record_stop: flag && !record, stays_stopped: record || flag, disable: record }
}

/// Whether an open may write the stamp that says the agent runs this
/// release's program: it started the agent itself, or no restart was
/// needed, or `kickstart -k` worked (A8: a restart that failed is tried
/// again at the next open).
pub fn stamp_after_open(started: bool, current: bool, kickstart_worked: bool) -> bool {
    started || current || kickstart_worked
}

/// What the Mac app found of its validator's agent when it opened, before
/// it changed anything, and how its load at that open went: for the log at
/// every open ([`agent_seen_line`]), and for Report a problem
/// (`report::agent_line`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentSeen {
    /// When the app opened (Unix seconds).
    pub at_unix: u64,
    /// launchd had it loaded.
    pub loaded: bool,
    /// launchd had it switched off (`launchctl print-disabled`).
    pub switched_off: bool,
    /// The holder's Stop was on file ([`stopped_on_file`]).
    pub stop_on_file: bool,
    /// The open loaded it, and that failed.
    pub load_failed: Option<LaunchctlFailed>,
    /// The first open since the holder's last Start, Stop or Restart that
    /// found it switched off with no Stop on file ([`first_off`]), kept in
    /// [`FIRST_OFF_FILE`]: the open after puts launchd's flag on file as a
    /// Stop, which then reads as the holder's.
    pub first_off_unix: Option<u64>,
}

/// The log's line for [`AgentSeen`].
pub fn agent_seen_line(s: &AgentSeen) -> String {
    let yes = |b: bool| if b { "yes" } else { "no" };
    let mut line = format!(
        "service: at open, the validator's LaunchAgent: loaded {}, switched off in launchd {}, Stop on file {}",
        yes(s.loaded),
        yes(s.switched_off),
        yes(s.stop_on_file)
    );
    if let Some(e) = &s.load_failed {
        line.push_str(&format!("; loading it failed ({e})"));
    }
    if let Some(t) = s.first_off_unix {
        line.push_str(&format!("; first found switched off with no Stop on file at {}", crate::applog::utc(t)));
    }
    line
}

/// The app's file of [`AgentSeen::first_off_unix`] in its folder: Unix
/// seconds, one line.
pub const FIRST_OFF_FILE: &str = "agent-switched-off";

/// The first sighting to keep after an open that found the agent so: the
/// one kept (`kept`) as it is; else this open's time (`now`) when it found
/// the agent switched off with no Stop on file; else none. The holder's
/// own Start, Stop or Restart forgets it.
pub fn first_off(kept: Option<u64>, switched_off: bool, stop_on_file: bool, now: u64) -> Option<u64> {
    kept.or((switched_off && !stop_on_file).then_some(now))
}

/// [`FIRST_OFF_FILE`]'s time, read back.
pub fn parse_first_off(text: &str) -> Option<u64> {
    text.trim().parse().ok()
}

/// The words for a start of the validator's agent that failed after an
/// update's swap, or a swap that failed after it was stopped: shown on the
/// page in the update's own words, so only launchctl's exit code, never
/// what it wrote (which can tell the reader to run it as root).
pub fn agent_not_started_words(e: &LaunchctlFailed) -> String {
    format!(
        "the validator's LaunchAgent didn't start ({}); the updater's next run, or the app when it opens, starts it",
        e.shown
    )
}

/// B136: lets this Windows user open the validator, elevated (Windows' UAC
/// prompt asks for an administrator's approval): `validator.exe service
/// add-user --sid SID`, which checks the SID is a user's and grants it what
/// the .msi grants the user who installed it.
pub fn add_user_command(validator: PathBuf, sid: &str) -> Command {
    Command::new(validator, &["service", "add-user", "--sid", sid], true)
}

/// The Windows command line of the elevated program's arguments: each
/// quoted when it needs it, as `CommandLineToArgvW` reads it back.
pub fn windows_args(args: &[String]) -> String {
    args.iter().map(|a| windows_arg(a)).collect::<Vec<_>>().join(" ")
}

fn windows_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '\n', '"']) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in a.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

/// A word for `/bin/sh`: single-quoted unless plainly safe.
pub fn sh_word(s: &str) -> String {
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-+:@%".contains(&b)) {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// An AppleScript string literal.
pub fn applescript_string(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// `launchctl print-disabled`'s line for `label`: `"label" => disabled`
/// (macOS 13 and later) or `"label" => true` (earlier).
pub fn launchd_disabled(listing: &str, label: &str) -> bool {
    let quoted = format!("\"{label}\"");
    listing.lines().any(|l| {
        let l = l.trim();
        l.starts_with(&quoted) && (l.ends_with("=> disabled") || l.ends_with("=> true"))
    })
}

/// `state = running` in `launchctl print`.
pub fn launchd_running(print: &str) -> bool {
    print.lines().any(|l| l.trim() == "state = running")
}

/// `pid = N` in `launchctl print`: the process the agent runs now.
pub fn launchd_pid(print: &str) -> Option<u32> {
    print.lines().find_map(|l| l.trim().strip_prefix("pid = ")?.trim().parse().ok())
}

/// A `launchctl` that failed: the words the app shows for it (`shown`:
/// "exit code 5", or why it couldn't run), and what it wrote on standard
/// error (`said`), which only the log carries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchctlFailed {
    /// For the holder's words.
    pub shown: String,
    /// launchctl's own words, on one line.
    pub said: String,
}

/// The most of launchctl's words a log line carries; more is cut, ending
/// in an ellipsis.
pub const LAUNCHCTL_SAID_MAX: usize = 300;

impl LaunchctlFailed {
    /// A launchctl that ended with `code` (`None`: by a signal, which the
    /// app has always shown as -1), having written `stderr`.
    pub fn exited(code: Option<i32>, stderr: &[u8]) -> LaunchctlFailed {
        let text = String::from_utf8_lossy(stderr);
        let said = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("; ");
        let said = if said.chars().count() > LAUNCHCTL_SAID_MAX {
            said.chars().take(LAUNCHCTL_SAID_MAX - 1).chain(['…']).collect()
        } else {
            said
        };
        LaunchctlFailed { shown: format!("exit code {}", code.unwrap_or(-1)), said }
    }
}

/// The log's words: "exit code 5: Bootstrap failed: 5: Input/output error".
impl std::fmt::Display for LaunchctlFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.said.is_empty() {
            f.write_str(&self.shown)
        } else {
            write!(f, "{}: {}", self.shown, self.said)
        }
    }
}

/// What the app does about its own validator running another release than
/// the app (macOS, B156).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outdated {
    /// `launchctl kickstart -k`: the agent's program again, which an update
    /// replaced in the app.
    Restart,
    /// Still the other release a minute on: the agent booted out and loaded
    /// again from its file, which names this app's validator.
    Reload,
    /// Still the other release after both: said in the log once, and left
    /// alone until the app starts again (a mixed install).
    GiveUp,
}

/// How long after the restart the reload comes.
pub const OUTDATED_RELOAD_SECS: u64 = 60;
/// How long after the restart the app gives up.
pub const OUTDATED_GIVE_UP_SECS: u64 = 180;

/// The app's watch over a validator that runs another release than the app
/// (B156). A tester replaced the app while its validator ran: the agent's
/// file did not change, so nothing restarted the validator, and the old one
/// went on answering, an rc.7 service under an rc.8 app (its page had no
/// identity answer: "Another program has the page's address"). Each look
/// says whether the page is of another release (`Some(true)`), of this one
/// (`Some(false)`), or could not say (`None`, as while it restarts).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OldService {
    restarted_at: Option<u64>,
    reloaded: bool,
    gave_up: bool,
}

impl OldService {
    /// One look at `now` (Unix seconds): what to do, if anything.
    pub fn look(&mut self, now: u64, other_release: Option<bool>) -> Option<Outdated> {
        match other_release {
            None => return None,
            Some(false) => {
                *self = OldService::default();
                return None;
            }
            Some(true) => {}
        }
        if self.gave_up {
            return None;
        }
        let Some(at) = self.restarted_at else {
            self.restarted_at = Some(now);
            return Some(Outdated::Restart);
        };
        let waited = now.saturating_sub(at);
        if !self.reloaded && waited >= OUTDATED_RELOAD_SECS {
            self.reloaded = true;
            return Some(Outdated::Reload);
        }
        if self.reloaded && waited >= OUTDATED_GIVE_UP_SECS {
            self.gave_up = true;
            return Some(Outdated::GiveUp);
        }
        None
    }
}

/// The log's line when the app's open restarts the validator's LaunchAgent
/// because the program it last started isn't this app's (macOS): `last` is
/// what that program said of itself (`None`: no record says, as from a
/// release before the record was kept), `now` what this app's validator
/// says, `result` how `launchctl kickstart -k` ended.
pub fn restarted_at_open_line(last: Option<&str>, now: &str, result: &Result<(), String>) -> String {
    let why = match last {
        Some(last) => format!("it last started {last} and this app has {now}"),
        None => format!("no record says which program it last started, and this app has {now}"),
    };
    match result {
        Ok(()) => format!("service: restarted the validator's LaunchAgent (launchctl kickstart -k), since {why}"),
        Err(e) => format!(
            "service: could not restart the validator's LaunchAgent (launchctl kickstart -k: {e}), so the next \
             open tries again; {why}"
        ),
    }
}

/// The log's line when the app's open found the validator's LaunchAgent
/// file different from this app's, wrote this app's, and loaded the agent
/// again from it, so the validator restarted on this app's program
/// (macOS).
pub const AGENT_FILE_LINE: &str =
    "service: the validator's LaunchAgent file differed from this app's, so the app wrote its own and loaded the \
     agent again";

/// The log's line for what [`OldService`] did. `running` is the release the
/// page named, if it named one.
pub fn outdated_line(what: Outdated, running: Option<&str>, app: &str, result: &Result<(), String>) -> String {
    let runs = match running {
        Some(r) => format!("the validator runs {r} and this app is {app}"),
        None => format!("the validator answers without an identity, as before rc.8, and this app is {app}"),
    };
    match (what, result) {
        (Outdated::Restart, Ok(())) => {
            format!("service: restarted the validator's LaunchAgent (launchctl kickstart -k): {runs}")
        }
        (Outdated::Reload, Ok(())) => {
            format!("service: loaded the validator's LaunchAgent again (launchctl bootout, bootstrap): {runs}")
        }
        (Outdated::Restart | Outdated::Reload, Err(e)) => {
            format!("service: could not restart the validator's LaunchAgent ({e}): {runs}")
        }
        (Outdated::GiveUp, _) => format!(
            "service: {runs}, after a restart and a reload: a mixed install? Install the app again from its download"
        ),
    }
}

/// The file in the validator's data folder that says the holder stopped it
/// (`validator service stop`, B143): nothing here starts it again.
pub const STOPPED_FILE: &str = "service-stopped";

/// What the holder's record in the data folder says (for the app lane's
/// screens): the holder stopped the validator, or the record can't be
/// looked at. The validator's own guards count a record they can't read as
/// a Stop; a screen should say it can't tell, since this app may lack the
/// rights to the folder the service keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoppedBy {
    /// [`STOPPED_FILE`] is there: Stop, until Start.
    Holder,
    /// It could not be looked at (why).
    Unreadable(String),
}

/// Whether the holder's Stop is on file in `data_dir`: `None` when it is
/// not (the validator runs, or may be started).
pub fn stopped_on_file(data_dir: &std::path::Path) -> Option<StoppedBy> {
    match std::fs::symlink_metadata(data_dir.join(STOPPED_FILE)) {
        Ok(_) => Some(StoppedBy::Holder),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => Some(StoppedBy::Unreadable(e.to_string())),
    }
}

/// How long the user's own LaunchAgent may stay loaded and not running
/// before the app starts it: past its ThrottleInterval (30 s), so launchd's
/// own restart comes first.
pub const REVIVE_IDLE_SECS: u64 = 60;
/// At most one such start this often, besides the one when the app opens.
pub const REVIVE_EVERY_SECS: u64 = 600;

/// How the app found the user's own LaunchAgent idle (macOS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Idle {
    /// Loaded and not running: `launchctl kickstart` starts it.
    NotRunning,
    /// Not loaded, and not switched off by the holder: `launchctl
    /// bootstrap` loads it, and it starts (RunAtLoad).
    NotLoaded,
}

/// The app's watch over the user's own LaunchAgent (macOS). A tester's
/// validator ended cleanly on a SIGTERM (exit 0), and rc.7's agent
/// restarted it only after a failure (KeepAlive SuccessfulExit false): the
/// agent stayed loaded and stopped, opening the app again started nothing,
/// and the Starting screen waited for good, until a `launchctl kickstart`
/// by hand (B150). The agent now starts it again after any exit, and the
/// app starts an agent it finds loaded and not running, or loads one that
/// is not loaded (B155: a rewrite of the agent's file left it so), unless
/// the holder stopped the validator: when the app opens, and after a minute
/// of it later, at most once in ten minutes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Revive {
    looked: bool,
    idle_since: Option<u64>,
    started_at: Option<u64>,
}

impl Revive {
    /// One look at the agent at `now` (Unix seconds): whether to start it,
    /// with the log's reason. `idle` is `None` while it runs or starts.
    pub fn look(&mut self, now: u64, idle: Option<Idle>, stopped_by_holder: bool) -> Option<&'static str> {
        let first = !std::mem::replace(&mut self.looked, true);
        let Some(idle) = idle.filter(|_| !stopped_by_holder) else {
            self.idle_since = None;
            return None;
        };
        let since = *self.idle_since.get_or_insert(now);
        let rested = self.started_at.is_none_or(|t| now.saturating_sub(t) >= REVIVE_EVERY_SECS);
        let why = match (idle, first) {
            (Idle::NotRunning, true) => Some("it was loaded and not running when the app opened"),
            (Idle::NotLoaded, true) => Some("it was not loaded when the app opened"),
            _ if now.saturating_sub(since) < REVIVE_IDLE_SECS || !rested => None,
            (Idle::NotRunning, false) => Some("it had been loaded and not running for a minute"),
            (Idle::NotLoaded, false) => Some("it had not been loaded for a minute"),
        };
        if why.is_some() {
            self.started_at = Some(now);
            self.idle_since = None;
        }
        why
    }
}

/// The log's line for a start of the agent (`idle` says how), and how it
/// went.
pub fn revive_line(idle: Idle, why: &str, result: &Result<(), String>) -> String {
    let (did, verb, how) = match idle {
        Idle::NotRunning => ("started", "start", "launchctl kickstart"),
        Idle::NotLoaded => ("loaded", "load", "launchctl bootstrap"),
    };
    match result {
        Ok(()) => format!("service: {did} the validator's LaunchAgent ({how}): {why}"),
        Err(e) => format!("service: could not {verb} the validator's LaunchAgent ({e}): {why}"),
    }
}

/// What the holder reads when an action failed.
pub fn failure_words(action: Action, why: &str) -> String {
    let what = match action {
        Action::Start => "The validator service did not start",
        Action::Stop => "The validator service did not stop",
        Action::Restart => "The validator service did not restart",
    };
    format!("{what}: {why}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tenth review: the Mac agent at the app's open, every case.
    #[test]
    fn the_mac_agent_at_open_keeps_the_holders_stop() {
        // Running, never stopped.
        assert_eq!(
            agent_at_open(false, false),
            AgentAtOpen { record_stop: false, stays_stopped: false, disable: false }
        );
        // launchd's flag alone (an older app's Stop, or a record that
        // couldn't be written): on file, at every open until it is.
        assert_eq!(agent_at_open(false, true), AgentAtOpen { record_stop: true, stays_stopped: true, disable: false });
        // The record: stays stopped, and set not to start, the flag or not
        // (a folder copied to another Mac has no flag there).
        for f in [false, true] {
            assert_eq!(agent_at_open(true, f), AgentAtOpen { record_stop: false, stays_stopped: true, disable: true });
        }
        // A8: the stamp only once the agent runs this program.
        assert!(stamp_after_open(true, false, false), "started by this open");
        assert!(stamp_after_open(false, true, false), "already this release");
        assert!(stamp_after_open(false, false, true), "kickstart -k worked");
        assert!(!stamp_after_open(false, false, false), "it failed: the next open tries again");
    }

    /// The record the app lane's screens read: there, or not.
    #[test]
    fn the_holders_stop_on_file_reads_as_there_or_not() {
        let d = std::env::temp_dir().join(format!("validator-app-stopped-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(stopped_on_file(&d), None);
        std::fs::write(d.join(STOPPED_FILE), "stopped").unwrap();
        assert_eq!(stopped_on_file(&d), Some(StoppedBy::Holder));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// At every open, one line of what launchd and the data folder had of
    /// the Mac agent before the app changed anything, and a load that failed.
    #[test]
    fn the_open_says_what_it_found_of_the_mac_agent() {
        assert_eq!(
            agent_seen_line(&AgentSeen { loaded: true, ..AgentSeen::default() }),
            "service: at open, the validator's LaunchAgent: loaded yes, switched off in launchd no, Stop on file no"
        );
        let off = AgentSeen {
            switched_off: true,
            stop_on_file: true,
            load_failed: Some(LaunchctlFailed::exited(Some(5), b"Bootstrap failed: 5: Input/output error\n")),
            first_off_unix: Some(1_796_336_411),
            ..AgentSeen::default()
        };
        assert_eq!(
            agent_seen_line(&off),
            "service: at open, the validator's LaunchAgent: loaded no, switched off in launchd yes, Stop on file yes; \
             loading it failed (exit code 5: Bootstrap failed: 5: Input/output error); first found switched off \
             with no Stop on file at 2026-12-03T22:20:11Z"
        );
    }

    /// The first open that finds the agent switched off with no Stop on
    /// file is kept, with its time, until the holder's own Start, Stop or
    /// Restart: the next open puts launchd's flag on file as a Stop, and a
    /// later report still tells it from the holder's.
    #[test]
    fn the_first_sighting_of_the_agent_switched_off_is_kept() {
        let now = 1_796_369_527;
        assert_eq!(first_off(None, true, false, now), Some(now), "switched off, no Stop on file: this open");
        assert_eq!(first_off(Some(7), true, false, now), Some(7), "the first one stays");
        assert_eq!(first_off(Some(7), true, true, now), Some(7), "the Stop the next open put on file");
        assert_eq!(first_off(Some(7), false, false, now), Some(7), "macOS let it run again");
        for (off, stop) in [(true, true), (false, true), (false, false)] {
            assert_eq!(first_off(None, off, stop, now), None, "off {off}, Stop {stop}");
        }
        assert_eq!(parse_first_off(&format!("{now}\n")), Some(now));
        assert_eq!(parse_first_off("not a time"), None);
    }

    /// A start of the agent that failed after a failed swap shows the
    /// update's words with launchctl's exit code only: never what it wrote,
    /// which can tell the reader to run it as root.
    #[test]
    fn a_failed_restart_after_a_failed_swap_shows_no_launchctl_text() {
        let failed = LaunchctlFailed::exited(
            Some(5),
            b"Bootstrap failed: 5: Input/output error\nTry re-running the command as root for richer errors.\n",
        );
        let again = agent_not_started_words(&failed);
        let words = crate::update::NotSwapped::again(format!(
            "The validator didn't stop within 80 seconds, so nothing changed. Then {again}."
        ))
        .words;
        assert!(words.contains("didn't start (exit code 5)"), "{words}");
        assert!(!words.contains("Bootstrap") && !words.contains("root"), "{words}");
    }

    /// A failed launchctl: its exit code for the holder's words, as before,
    /// and what it wrote, on one line, for the log.
    #[test]
    fn a_failed_launchctl_keeps_its_words_for_the_log() {
        let f = LaunchctlFailed::exited(
            Some(5),
            b"Bootstrap failed: 5: Input/output error\n\nTry re-running the command as root for richer errors.\n",
        );
        assert_eq!(f.shown, "exit code 5");
        assert_eq!(
            f.to_string(),
            "exit code 5: Bootstrap failed: 5: Input/output error; Try re-running the command as root for richer \
             errors."
        );
        let quiet = LaunchctlFailed::exited(None, b"  \n");
        assert_eq!((quiet.shown.as_str(), quiet.to_string()), ("exit code -1", "exit code -1".to_string()));
        let long = LaunchctlFailed::exited(Some(1), "x".repeat(1000).as_bytes());
        assert_eq!(long.said.chars().count(), LAUNCHCTL_SAID_MAX);
        assert!(long.said.ends_with("x…"), "cut, and says so");
        let full = LaunchctlFailed::exited(Some(1), "x".repeat(LAUNCHCTL_SAID_MAX).as_bytes());
        assert_eq!(full.said, "x".repeat(LAUNCHCTL_SAID_MAX), "as long as it may be: whole");
        let not_run = LaunchctlFailed { shown: "No such file or directory (os error 2)".into(), said: String::new() };
        assert_eq!(not_run.to_string(), not_run.shown);
    }

    fn args(c: &Command) -> Vec<&str> {
        c.args.iter().map(String::as_str).collect()
    }

    /// B136: the one elevated command, by this user's SID (read from the
    /// process's token: sys::windows::this_user_sid).
    #[test]
    fn this_windows_user_is_added_by_its_sid_elevated() {
        let c =
            add_user_command(PathBuf::from(r"C:\Program Files\6529 Validator\validator.exe"), "S-1-5-21-1-2-3-1001");
        assert!(c.elevated);
        assert_eq!(args(&c), ["service", "add-user", "--sid", "S-1-5-21-1-2-3-1001"]);
        assert_eq!(windows_args(&c.args), "service add-user --sid S-1-5-21-1-2-3-1001");
    }

    #[test]
    fn windows_runs_validator_service_elevated() {
        let m = Manager::WindowsService { validator: PathBuf::from(r"C:\Program Files\6529 Validator\validator.exe") };
        for action in [Action::Stop, Action::Start, Action::Restart] {
            let c = commands(&m, action);
            assert_eq!(c.len(), 1);
            assert_eq!(c[0].program, Path::new(r"C:\Program Files\6529 Validator\validator.exe"));
            assert_eq!(args(&c[0]), ["service", action.word()]);
            assert!(c[0].elevated, "Windows asks with its UAC prompt");
            assert_eq!(windows_args(&c[0].args), format!("service {}", action.word()));
        }
    }

    #[test]
    fn the_mac_agent_is_the_users_own() {
        let validator = PathBuf::from("/Applications/6529 Validator.app/Contents/Resources/validator");
        let m = Manager::MacAgent {
            uid: 501,
            plist: PathBuf::from("/Users/a b/Library/LaunchAgents/io.6529.validator.agent.plist"),
            validator: validator.clone(),
            data_dir: PathBuf::from("/Users/a b/Library/Application Support/6529-validator"),
        };
        let record = |word: &str| {
            vec![
                "service".to_string(),
                word.into(),
                "--data-dir".into(),
                "/Users/a b/Library/Application Support/6529-validator".into(),
            ]
        };
        // Stop: on file first, then disabled and unloaded.
        let stop = commands(&m, Action::Stop);
        assert_eq!((stop[0].program.clone(), stop[0].args.clone()), (validator.clone(), record("record-stop")));
        assert_eq!(args(&stop[1]), ["disable", "gui/501/io.6529.validator.agent"]);
        assert_eq!(args(&stop[2]), ["bootout", "gui/501/io.6529.validator.agent"]);
        // Start and Restart: set to start, off file, then started.
        let start = commands(&m, Action::Start);
        assert_eq!(args(&start[0]), ["enable", "gui/501/io.6529.validator.agent"]);
        assert_eq!((start[1].program.clone(), start[1].args.clone()), (validator.clone(), record("clear-stop")));
        assert_eq!(
            args(&start[2]),
            ["bootstrap", "gui/501", "/Users/a b/Library/LaunchAgents/io.6529.validator.agent.plist"]
        );
        assert!(stop.iter().chain(&start).all(|c| !c.elevated));
        let restart = commands(&m, Action::Restart);
        assert_eq!(args(&restart[0]), ["enable", "gui/501/io.6529.validator.agent"]);
        assert_eq!(restart[1].args, record("clear-stop"));
        assert_eq!(args(&restart[2]), ["kickstart", "-k", "gui/501/io.6529.validator.agent"]);
        assert!(harmless_failure(&stop[2], 3), "already stopped");
        assert!(harmless_failure(&start[2], 37), "already running");
        assert!(!harmless_failure(&start[0], 1));
        assert!(!harmless_failure(&stop[2], 1));
        assert!(harmless_failure(&stop[0], 1), "a Stop goes on when its record can't be written");
        assert!(goes_on_without(&stop[0]) && !goes_on_without(&start[1]), "even when it can't start");
        assert!(!harmless_failure(&start[1], 1), "a Start whose clear-stop failed stops there");
    }

    #[test]
    fn the_mac_daemon_asks_for_an_administrator() {
        let m = Manager::MacDaemon {
            validator: PathBuf::from("/Applications/6529 Validator.app/Contents/Resources/validator"),
        };
        let c = commands(&m, Action::Stop);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].program, Path::new("/usr/bin/osascript"));
        assert_eq!(
            args(&c[0]),
            [
                "-e",
                r#"do shell script "'/Applications/6529 Validator.app/Contents/Resources/validator' service stop" with administrator privileges"#
            ]
        );
    }

    #[test]
    fn launchctl_listings() {
        let new = "disabled services = {\n\t\"io.6529.validator.agent\" => disabled\n\t\"com.x\" => enabled\n}";
        assert!(launchd_disabled(new, MAC_AGENT));
        assert!(!launchd_disabled(new, "com.x"));
        assert!(launchd_disabled("\t\"io.6529.validator.agent\" => true", MAC_AGENT));
        assert!(!launchd_disabled("\t\"io.6529.validator.agent.x\" => true", MAC_AGENT));
        assert!(launchd_running("gui/501/io.6529.validator.agent = {\n\tstate = running\n\tpid = 7\n}"));
        assert!(!launchd_running("\tstate = not running\n"));
    }

    #[test]
    fn launchd_pid_reads_the_running_process() {
        assert_eq!(launchd_pid("gui/501/io.6529.validator.agent = {\n\tstate = running\n\tpid = 7123\n}"), Some(7123));
        assert_eq!(launchd_pid("\tstate = not running\n"), None);
        assert_eq!(launchd_pid("\tpid = x\n"), None);
    }

    /// B156: a validator of another release than the app is restarted once,
    /// loaded again a minute on if it still is, and left alone after that,
    /// with the reason in the log; a look that can't tell changes nothing,
    /// and the app's own release ends the watch.
    #[test]
    fn an_older_validator_is_restarted_then_reloaded_then_left() {
        let mut w = OldService::default();
        assert_eq!(w.look(0, None), None);
        assert_eq!(w.look(0, Some(false)), None);
        assert_eq!(w.look(10, Some(true)), Some(Outdated::Restart));
        // Restarting: the page can't tell, then still the old release.
        assert_eq!(w.look(20, None), None);
        assert_eq!(w.look(40, Some(true)), None);
        assert_eq!(w.look(69, Some(true)), None);
        assert_eq!(w.look(70, Some(true)), Some(Outdated::Reload));
        assert_eq!(w.look(100, Some(true)), None);
        assert_eq!(w.look(190, Some(true)), Some(Outdated::GiveUp));
        for t in [200, 1_000, 100_000] {
            assert_eq!(w.look(t, Some(true)), None, "{t}");
        }
        // This app's release: done, and a later update starts afresh.
        let mut w = OldService::default();
        assert_eq!(w.look(0, Some(true)), Some(Outdated::Restart));
        assert_eq!(w.look(30, Some(false)), None);
        assert_eq!(w.look(3_600, Some(true)), Some(Outdated::Restart));
    }

    #[test]
    fn what_was_done_about_an_older_validator_is_logged() {
        assert_eq!(
            outdated_line(Outdated::Restart, Some("0.1.0-rc.8"), "0.1.0-rc.9", &Ok(())),
            "service: restarted the validator's LaunchAgent (launchctl kickstart -k): the validator runs 0.1.0-rc.8 and this app is 0.1.0-rc.9"
        );
        assert_eq!(
            outdated_line(Outdated::Reload, None, "0.1.0-rc.9", &Ok(())),
            "service: loaded the validator's LaunchAgent again (launchctl bootout, bootstrap): the validator answers without an identity, as before rc.8, and this app is 0.1.0-rc.9"
        );
        assert!(outdated_line(Outdated::Restart, Some("x"), "y", &Err("exit code 113".into()))
            .starts_with("service: could not restart the validator's LaunchAgent (exit code 113)"));
        assert!(outdated_line(Outdated::GiveUp, Some("x"), "y", &Ok(()))
            .ends_with("Install the app again from its download"));
    }

    /// The app's open restarts the validator when the program it last
    /// started isn't this app's: the log says so, with both programs.
    #[test]
    fn a_restart_at_open_is_logged() {
        let older = "validator 0.1.0-rc.13 (757df41, TDH v1.4)";
        let mine = "validator 0.1.0-rc.14 (0f2d6f9, TDH v1.4)";
        assert_eq!(
            restarted_at_open_line(Some(older), mine, &Ok(())),
            "service: restarted the validator's LaunchAgent (launchctl kickstart -k), since it last started \
             validator 0.1.0-rc.13 (757df41, TDH v1.4) and this app has validator 0.1.0-rc.14 (0f2d6f9, TDH v1.4)"
        );
        assert_eq!(
            restarted_at_open_line(None, mine, &Ok(())),
            "service: restarted the validator's LaunchAgent (launchctl kickstart -k), since no record says which \
             program it last started, and this app has validator 0.1.0-rc.14 (0f2d6f9, TDH v1.4)"
        );
        assert_eq!(
            restarted_at_open_line(Some(older), mine, &Err("exit code 113".into())),
            "service: could not restart the validator's LaunchAgent (launchctl kickstart -k: exit code 113), so the \
             next open tries again; it last started validator 0.1.0-rc.13 (757df41, TDH v1.4) and this app has \
             validator 0.1.0-rc.14 (0f2d6f9, TDH v1.4)"
        );
        assert!(AGENT_FILE_LINE.starts_with("service: "));
    }

    #[test]
    fn quoting() {
        assert_eq!(sh_word("/usr/bin/validator"), "/usr/bin/validator");
        assert_eq!(sh_word("it's here"), r"'it'\''s here'");
        assert_eq!(applescript_string(r#"a "b" \c"#), r#""a \"b\" \\c""#);
        let a: Vec<String> =
            ["plain", "two words", r"C:\dir\", r#"say "hi""#, ""].iter().map(|s| s.to_string()).collect();
        assert_eq!(windows_args(&a), r#"plain "two words" C:\dir\ "say \"hi\"" """#);
        let spaced = vec![r"C:\Program Files\".to_string()];
        assert_eq!(windows_args(&spaced), r#""C:\Program Files\\""#);
    }

    /// The tester's agent: loaded and stopped after a clean exit. The app
    /// starts it when it opens, and later after a minute, at most once in
    /// ten minutes; never when the holder stopped it.
    #[test]
    fn a_loaded_agent_that_stopped_is_started() {
        let idle = Some(Idle::NotRunning);
        let mut r = Revive::default();
        assert_eq!(r.look(1_000, idle, false), Some("it was loaded and not running when the app opened"));
        // launchd's own restart gets its minute.
        assert_eq!(r.look(1_020, idle, false), None);
        assert_eq!(r.look(1_079, idle, false), None);
        // A minute on, but not ten since the last start.
        assert_eq!(r.look(1_090, idle, false), None);
        assert_eq!(r.look(1_599, idle, false), None);
        assert_eq!(r.look(1_600, idle, false), Some("it had been loaded and not running for a minute"));
        // Running again: the minute counts afresh.
        let mut r = Revive::default();
        assert_eq!(r.look(0, None, false), None);
        assert_eq!(r.look(10, idle, false), None, "not the first look");
        assert_eq!(r.look(69, idle, false), None);
        assert_eq!(r.look(70, idle, false), Some("it had been loaded and not running for a minute"));
        assert_eq!(r.look(80, None, false), None);
        assert_eq!(r.look(90, idle, false), None);
        // Stopped by the holder: never.
        let mut r = Revive::default();
        assert_eq!(r.look(0, idle, true), None);
        assert_eq!(r.look(10_000, idle, true), None);
        // A fortnight of it: one start in each ten minutes at most.
        let mut r = Revive::default();
        let starts = (0..14 * 86_400 / 20).filter(|i| r.look(i * 20, idle, false).is_some()).count();
        assert!(starts <= 1 + 14 * 86_400 / 600, "{starts}");
        assert_eq!(STOPPED_FILE, "service-stopped");
        const { assert!(REVIVE_IDLE_SECS > 30, "past the agent's ThrottleInterval") };
    }

    /// B155: an agent that is not loaded, and not switched off by the
    /// holder (the app's Stop disables it, and then the state is Stopped,
    /// never this), is loaded when the app opens and after a minute, as one
    /// that stopped is started; the two count as one idle stretch.
    #[test]
    fn an_agent_that_is_not_loaded_is_loaded() {
        let gone = Some(Idle::NotLoaded);
        let mut r = Revive::default();
        assert_eq!(r.look(0, gone, false), Some("it was not loaded when the app opened"));
        assert_eq!(r.look(30, gone, false), None);
        assert_eq!(r.look(599, gone, false), None, "ten minutes between starts");
        assert_eq!(r.look(600, gone, false), Some("it had not been loaded for a minute"));
        let mut r = Revive::default();
        assert_eq!(r.look(0, None, false), None);
        assert_eq!(r.look(10, Some(Idle::NotRunning), false), None);
        assert_eq!(r.look(40, gone, false), None);
        assert_eq!(r.look(70, gone, false), Some("it had not been loaded for a minute"));
        // Stopped by the holder (validator service stop's file): never.
        let mut r = Revive::default();
        assert_eq!(r.look(0, gone, true), None);
        assert_eq!(r.look(10_000, gone, true), None);
    }

    #[test]
    fn a_start_of_the_agent_is_logged_with_its_reason() {
        assert_eq!(
            revive_line(Idle::NotRunning, "it was loaded and not running when the app opened", &Ok(())),
            "service: started the validator's LaunchAgent (launchctl kickstart): it was loaded and not running when the app opened"
        );
        assert_eq!(
            revive_line(Idle::NotRunning, "x", &Err("exit code 113".into())),
            "service: could not start the validator's LaunchAgent (exit code 113): x"
        );
        assert_eq!(
            revive_line(Idle::NotLoaded, "it had not been loaded for a minute", &Ok(())),
            "service: loaded the validator's LaunchAgent (launchctl bootstrap): it had not been loaded for a minute"
        );
        assert_eq!(
            revive_line(Idle::NotLoaded, "x", &Err("exit code 5".into())),
            "service: could not load the validator's LaunchAgent (exit code 5): x"
        );
    }
}
