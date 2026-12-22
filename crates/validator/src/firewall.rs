//! Settings › Access on Windows (rc.27): a Windows Firewall rule that lets
//! the local network reach the page.
//!
//! With Access on, the page listens on every interface, but Windows
//! Firewall blocks what comes in, so a phone never reaches it. The
//! service's account (`NT SERVICE\6529-validator`, with no privilege but
//! SeChangeNotifyPrivilege) can't change the firewall, so the automatic
//! updater's task, which runs as SYSTEM at boot and every 15 minutes, runs
//! `validator service firewall --data-dir DIR` first
//! (`crate::service::updater_task_xml`). It reads what the node wrote in
//! its data folder and makes the rule match ([`sync`]):
//!
//! - Access on (`[ui] lan` in config.toml): one inbound rule, [`RULE`],
//!   allowing TCP to the page's port only, from the local subnet, on a
//!   network Windows has as Private, to the service's validator.exe only
//!   ([`add_args`]). The page's port is `ui.bind`'s, else this install's
//!   own (`ui/port.json`). The P2P port gets no rule.
//! - Access off: no rule.
//!
//! What it did is kept in the updater's own folder ([`MEMORY_FILE`]), which
//! only SYSTEM and the administrators may change, and decides whether a
//! rule in place is left alone; a change or a failure goes in the
//! updater's log there. The folder is checked first, as the updater checks
//! it ([`sync_in`]): any account may make folders in %ProgramData%, so one
//! that isn't SYSTEM's and the administrators' alone gets no memory read
//! and nothing written. A copy goes in the data folder ([`STATE_FILE`],
//! [`Outcome`]) for the page, which says whether Windows lets phones in
//! yet; that copy never steers the sync. Uninstalling removes the rule
//! (validator.wxs, RemoveFirewall).
//!
//! SYSTEM acts on files the service's account can write, so a validator
//! taken over could put any port in config.toml. The rule names the
//! program the validator's service runs, as the updater finds it (the
//! service's command line at the Service Control Manager, the .msi's
//! validator.exe), so Windows lets the local network reach that program
//! alone and a port written in the data folder can open no other service.
//! The files are read as the updater reads the node's files (one open, no
//! link or junction followed, the owner checked, the size capped), and a
//! port outside 1024-65535 opens nothing. The page's own check of each
//! connection's address (node-ui lan.rs) stays the real guard: the rule
//! only lets the local network reach it.
//!
//! netsh, not Windows Firewall's COM interface (INetFwPolicy2): it ships
//! with every Windows, sets the same fields, and says by its exit code
//! whether it worked; the .msi's removal runs it too. COM would take the
//! `windows` crate's COM bindings and unsafe calls; the workspace has
//! windows-sys only. netsh can't put a rule in a group, so the rule is
//! found by its name. Each call gets [`CALL_LIMIT`] and the whole sync
//! [`SYNC_LIMIT`]: a netsh that hangs (the firewall's service stuck at
//! boot) is ended, and the task goes on to install-ready.

// The rule is Windows'; elsewhere only the tests use these.
#![cfg_attr(not(windows), allow(dead_code))]

use node_api::config::{Config, UiListen};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{Duration, Instant};

/// The rule's name in Windows Firewall, ours alone: [`sync`] removes every
/// inbound rule by this name. Windows names a rule its Allow prompt makes
/// after the program's description, "6529 Validator", so this one is
/// longer. Plain ASCII: it goes on netsh's command line.
pub const RULE: &str = "6529 Validator page access";

/// The page's copy of what the last sync did, in the data folder.
pub const STATE_FILE: &str = node_ui::lan::FIREWALL_FILE;

/// The sync's own memory of what it last did, in the automatic updater's
/// folder, which only SYSTEM and the administrators may change.
pub const MEMORY_FILE: &str = "firewall.json";

/// The most of config.toml read as SYSTEM.
const MAX_CONFIG: u64 = 1 << 20;
/// The most of `ui/port.json` and [`MEMORY_FILE`] read.
const MAX_SMALL: u64 = 4096;

/// How long one netsh call may take before it is ended.
pub const CALL_LIMIT: Duration = Duration::from_secs(30);
/// How long the whole sync's netsh calls may take together.
pub const SYNC_LIMIT: Duration = Duration::from_secs(120);

/// What the rule should be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Want {
    /// No rule: Access is off, or the page's port isn't drawn yet.
    Closed,
    /// The rule, for the page's TCP port.
    Open(u16),
    /// No rule, since what the node wrote can't be read or opens nothing
    /// (a link, a file too large, a port below 1024), or there is no
    /// program to name, and why.
    Unknown(String),
}

/// What a sync left, as [`MEMORY_FILE`] and [`STATE_FILE`] have it (the
/// page reads the second, node-ui `lan::firewall_state`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    /// The page's port the rule is for; none with Access off, or when the
    /// node's files couldn't be read.
    pub port: Option<u16>,
    /// Windows Firewall does what Access asks: the rule is in place for
    /// `port`, or Access is off.
    pub ok: bool,
    /// What went wrong, when something did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

impl Outcome {
    fn new(port: Option<u16>, ok: bool, why: Option<String>) -> Outcome {
        // At most 300 characters: the page reads at most 4 KiB.
        Outcome { port, ok, why: why.map(|w| w.chars().take(300).collect()) }
    }
}

/// netsh's arguments for `verb` on the inbound rules named `name`, each one
/// token of netsh's command line as written: the name quoted, as netsh's
/// own help writes it.
fn rule_args(name: &str, verb: &str) -> Vec<String> {
    let name = format!("name=\"{name}\"");
    ["advfirewall", "firewall", verb, "rule", name.as_str(), "dir=in"].map(String::from).into()
}

/// netsh's arguments that find the rule: it exits 0 when there is one.
pub fn show_args() -> Vec<String> {
    rule_args(RULE, "show")
}

/// netsh's arguments that remove every inbound rule named [`RULE`].
pub fn delete_args() -> Vec<String> {
    rule_args(RULE, "delete")
}

/// netsh's arguments that add the rule for the page's TCP `port`: inbound,
/// from the local subnet, on a Private network, to `program` alone
/// ([`program_arg`]).
pub fn add_args(port: u16, program: &str) -> Vec<String> {
    let mut a = rule_args(RULE, "add");
    a.extend([
        "action=allow".to_string(),
        "protocol=TCP".into(),
        format!("localport={port}"),
        "profile=private".into(),
        "remoteip=localsubnet".into(),
        format!("program=\"{program}\""),
        "enable=yes".into(),
    ]);
    a
}

/// The program the rule names, as netsh's value: the validator.exe the
/// service runs (`crate::service`'s `service_program`), when there is one
/// and its path can go between quotes. Without one, no rule.
///
/// # Errors
///
/// Why no program can be named.
pub fn program_arg(program: Option<&Path>) -> Result<String, String> {
    let p = program.ok_or("no validator service runs the installed validator.exe")?;
    match p.to_str() {
        Some(s) if !s.is_empty() && !s.contains('"') => Ok(s.to_string()),
        _ => Err(format!("the service's program {} can't be named in a rule", p.display())),
    }
}

/// The rule wanted, from config.toml's bytes and `ui/port.json`'s (None:
/// no such file): open for the page's port with Access on, the page on,
/// and a port this install's own or the holder's `ui.bind` in 1024-65535;
/// closed with Access off, no config.toml, or no port drawn yet; unknown
/// when what is there can't be read or opens nothing.
pub fn wanted(config: Option<&[u8]>, kept: Option<&[u8]>) -> Want {
    let Some(bytes) = config else {
        return Want::Closed;
    };
    let Some(c) = std::str::from_utf8(bytes).ok().and_then(|t| Config::parse(t).ok()) else {
        return Want::Unknown("config.toml couldn't be read as settings".into());
    };
    if !c.ui.enabled || !c.ui.lan {
        return Want::Closed;
    }
    match c.ui.listen() {
        Ok(UiListen::Own(a)) if a.port() >= 1024 => Want::Open(a.port()),
        Ok(UiListen::Own(a)) => Want::Unknown(format!("ui.bind's port {} is below 1024", a.port())),
        Ok(UiListen::Install(_)) => match kept {
            None => Want::Closed,
            Some(k) => kept_port(k)
                .map_or_else(|| Want::Unknown("ui/port.json holds no port the page draws".into()), Want::Open),
        },
        Err(e) => Want::Unknown(e),
    }
}

/// This install's own port from `ui/port.json`'s bytes, when it is one the
/// page may draw (node-ui port.rs).
fn kept_port(kept: &[u8]) -> Option<u16> {
    #[derive(Deserialize)]
    struct Kept {
        port: u16,
    }
    let k: Kept = serde_json::from_slice(kept).ok()?;
    node_ui::port::allowed(k.port).then_some(k.port)
}

/// The rule wanted for the data folder `data`, its files read as the
/// updater reads the node's (`crate::updater::read_node_file`): a file that
/// isn't there is none; one that can't be read so (a link, another
/// owner's, too large) makes the rule unknown.
pub fn wanted_in(data: &Path) -> Want {
    let read = |name: &str, path: &Path, max: u64| match crate::updater::read_node_file(data, path, max) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Want::Unknown(format!("{name} couldn't be read ({e})"))),
    };
    let config = match read("config.toml", &data.join("config.toml"), MAX_CONFIG) {
        Ok(c) => c,
        Err(unknown) => return unknown,
    };
    let kept = match read("ui/port.json", &data.join("ui").join("port.json"), MAX_SMALL) {
        Ok(k) => k,
        Err(unknown) => return unknown,
    };
    wanted(config.as_deref(), kept.as_deref())
}

/// The sync's memory ([`MEMORY_FILE`]) in the updater's folder `dir`, if it
/// reads as an [`Outcome`].
pub fn memory_in(dir: &Path) -> Option<Outcome> {
    use std::io::Read as _;
    let mut b = Vec::new();
    std::fs::File::open(dir.join(MEMORY_FILE)).ok()?.take(MAX_SMALL + 1).read_to_end(&mut b).ok()?;
    if b.len() as u64 > MAX_SMALL {
        return None;
    }
    serde_json::from_slice(&b).ok()
}

/// Keeps `outcome` as the sync's memory in the updater's folder `dir`,
/// whole: a new file, renamed over the one before.
///
/// # Errors
///
/// It couldn't be written.
pub fn remember_in(dir: &Path, outcome: &Outcome) -> Result<(), String> {
    let tmp = dir.join(format!("{MEMORY_FILE}.{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec(outcome).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, dir.join(MEMORY_FILE))).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("the firewall's memory in {} couldn't be written ({e})", dir.display())
    })
}

/// How long netsh's next call may take: [`CALL_LIMIT`], or what is left of
/// [`SYNC_LIMIT`] since the sync's `start`; none once that has passed.
pub fn call_limit(start: Instant, now: Instant) -> Option<Duration> {
    let left = SYNC_LIMIT.saturating_sub(now.saturating_duration_since(start));
    (!left.is_zero()).then(|| left.min(CALL_LIMIT))
}

/// netsh's run as [`sync`] takes it: Ok when it exited 0; else its exit
/// and what it said, or why it didn't run or was ended.
fn netsh_result(run: Result<(i32, String, String), String>) -> Result<(), String> {
    match run {
        Ok((0, _, _)) => Ok(()),
        Ok((code, out, err)) => {
            let said: String = format!("{} {}", out.trim(), err.trim()).trim().chars().take(300).collect();
            Err(format!("netsh exited {code} ({said})"))
        }
        Err(e) => Err(e),
    }
}

/// Makes Windows Firewall match `want`, running netsh through `netsh` (its
/// arguments; Ok when it exits 0, else what went wrong). `last` is the
/// sync's memory ([`MEMORY_FILE`]): a rule that is there and was added for
/// the same port is left alone, so Windows' firewall log isn't written
/// every 15 minutes. Otherwise every rule by [`RULE`]'s name goes, then the
/// one wanted is added, so a port that moved moves the rule. An unknown
/// want removes the rule, as Access off does. Returns what it left, and a
/// line on what it did.
pub fn sync(
    want: Want,
    last: Option<&Outcome>,
    program: &str,
    netsh: &mut dyn FnMut(&[String]) -> Result<(), String>,
) -> (Outcome, String) {
    let there = netsh(&show_args()).is_ok();
    let Want::Open(port) = want else {
        // Access off, or unknown: no rule. With Access off the page listens
        // on loopback alone, so a rule left there serves nothing and is no
        // failure.
        let left = if there { netsh(&delete_args()).err() } else { None };
        let mut said = match &want {
            Want::Unknown(why) => why.clone(),
            _ => "Access is off".into(),
        };
        match (there, &left) {
            (true, None) => said.push_str("; removed the rule"),
            (true, Some(e)) => said.push_str(&format!("; the rule {RULE} stays ({e})")),
            _ => {}
        }
        let outcome = match want {
            Want::Unknown(why) => Outcome::new(None, false, Some(why)),
            _ => Outcome::new(None, true, left.map(|e| format!("the rule {RULE} stays ({e})"))),
        };
        return (outcome, said);
    };
    let in_place = last.is_some_and(|l| l.port == Some(port) && l.ok);
    if there && in_place {
        return (Outcome::new(Some(port), true, None), format!("the rule {RULE} is in place for port {port}"));
    }
    if there {
        if let Err(e) = netsh(&delete_args()) {
            let why = format!("the old rule {RULE} couldn't be removed: {e}");
            return (Outcome::new(Some(port), false, Some(why.clone())), why);
        }
    }
    match netsh(&add_args(port, program)) {
        Ok(()) => (Outcome::new(Some(port), true, None), format!("added the rule {RULE} for port {port}")),
        Err(e) => {
            let why = format!("the rule {RULE} couldn't be added: {e}");
            (Outcome::new(Some(port), false, Some(why.clone())), why)
        }
    }
}

/// What [`sync_in`] did: what it left, its line, and whether the line goes
/// in the updater's log.
#[derive(Debug)]
pub struct Done {
    /// What the sync left, for the page's copy.
    pub outcome: Outcome,
    /// What it did, in a line.
    pub line: String,
    /// The line goes in the updater's log: the outcome changed from the
    /// memory, or something failed. Never when the folder failed its check.
    pub log: bool,
}

/// [`sync`] for the data folder `data` and the service's `program`, with
/// its memory in the updater's folder `updater_dir` once that folder passed
/// the updater's own check (`checked`,
/// `crate::updater::windows::check_own_dir`). A folder that failed it gets
/// no memory read and nothing written, and the reason goes in the line and
/// in the page's copy: any account may make a folder in %ProgramData%, and
/// SYSTEM would write fixed names there every 15 minutes.
pub fn sync_in(
    data: &Path,
    updater_dir: &Path,
    checked: Result<(), String>,
    program: Option<&Path>,
    netsh: &mut dyn FnMut(&[String]) -> Result<(), String>,
) -> Done {
    let last = checked.as_ref().ok().and_then(|()| memory_in(updater_dir));
    let (outcome, mut line) = match program_arg(program) {
        Ok(p) => sync(wanted_in(data), last.as_ref(), &p, netsh),
        Err(why) => sync(Want::Unknown(why), last.as_ref(), "", netsh),
    };
    match checked {
        Ok(()) => {
            // Only what changed, or failed: no line every 15 minutes saying
            // Access is off.
            let mut log = last.as_ref() != Some(&outcome) || !outcome.ok;
            if let Err(e) = remember_in(updater_dir, &outcome) {
                line.push_str(&format!("; {e}"));
                log = true;
            }
            Done { outcome, line, log }
        }
        Err(why) => {
            let refused = format!("no memory or log kept, as the updater's folder failed its check: {why}");
            line.push_str(&format!("; {refused}"));
            let why = Some(outcome.why.map_or(refused.clone(), |w| format!("{w}; {refused}")));
            Done { outcome: Outcome::new(outcome.port, outcome.ok, why), line, log: false }
        }
    }
}

/// `validator service firewall`: the sync for the data folder `data`, as
/// SYSTEM, for the service's `program`, with its memory and log in the
/// updater's folder `updater_dir` once it passed the updater's own check
/// ([`sync_in`]), and [`STATE_FILE`] written for the page whole through no
/// link. Returns the line on what it did, and on anything it couldn't
/// write.
#[cfg(windows)]
pub fn run(data: &Path, program: Option<&Path>, updater_dir: &Path) -> String {
    use std::os::windows::process::CommandExt as _;
    /// No console window for it.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let start = Instant::now();
    let mut netsh = |args: &[String]| -> Result<(), String> {
        let Some(limit) = call_limit(start, Instant::now()) else {
            return Err(format!("the sync took more than {} s, so netsh wasn't run again", SYNC_LIMIT.as_secs()));
        };
        // netsh reads `name="6529 Validator page access"` as one value:
        // each argument goes as written.
        let mut c = std::process::Command::new(crate::service::system_program("netsh"));
        for a in args {
            c.raw_arg(a);
        }
        c.creation_flags(CREATE_NO_WINDOW);
        netsh_result(crate::service::run_command_bounded(c, "netsh", &format!("netsh {}", args.join(" ")), limit))
    };
    let checked = crate::updater::windows::check_own_dir(updater_dir);
    let usable = checked.is_ok();
    let Done { outcome, mut line, mut log } = sync_in(data, updater_dir, checked, program, &mut netsh);
    let page = serde_json::to_vec(&outcome)
        .map_err(|e| e.to_string())
        .and_then(|bytes| crate::updater::windows::put_in_data(data, STATE_FILE, &bytes));
    let unwritten = match page {
        Ok(()) => None,
        Err(e) if e == crate::updater::CANT_PUT_BACK => {
            Some(format!("this Windows can't write {STATE_FILE} safely (Windows 10 version 1803 and later can)"))
        }
        Err(e) => Some(format!("{STATE_FILE} couldn't be written ({e})")),
    };
    if let Some(u) = unwritten {
        line.push_str(&format!("; {u}"));
        // A failure, logged where the folder passed its check.
        log = usable;
    }
    if log {
        crate::updater::Log::new(Some(updater_dir)).line(&format!("validator service firewall: {line}"));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: &str = r"C:\Program Files\6529 Validator\validator.exe";

    /// The rule as netsh takes it: inbound TCP to the page's port only,
    /// from the local subnet, on a Private network, for the service's
    /// validator.exe alone, each value with spaces quoted in netsh's own
    /// form. Its name isn't the one Windows' Allow prompt gives.
    #[test]
    fn the_rule_lets_the_local_network_reach_the_page_alone() {
        assert_eq!(
            add_args(41234, PROGRAM),
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=\"6529 Validator page access\"",
                "dir=in",
                "action=allow",
                "protocol=TCP",
                "localport=41234",
                "profile=private",
                "remoteip=localsubnet",
                "program=\"C:\\Program Files\\6529 Validator\\validator.exe\"",
                "enable=yes",
            ]
        );
        assert_eq!(
            delete_args(),
            ["advfirewall", "firewall", "delete", "rule", "name=\"6529 Validator page access\"", "dir=in"]
        );
        assert_eq!(
            show_args(),
            ["advfirewall", "firewall", "show", "rule", "name=\"6529 Validator page access\"", "dir=in"]
        );
        // Not the name Windows' Allow prompt gives (the program's
        // description), and plain ASCII for netsh's command line.
        assert!(RULE.is_ascii() && RULE != "6529 Validator");
    }

    /// The program the rule names is the service's validator.exe, wherever
    /// it was installed; none, or a path that can't go between quotes,
    /// opens nothing.
    #[test]
    fn the_rule_names_the_services_program() {
        let custom = Path::new(r"D:\Apps\6529 Validator\validator.exe");
        assert_eq!(program_arg(Some(custom)).as_deref(), Ok(r"D:\Apps\6529 Validator\validator.exe"));
        assert!(
            add_args(41234, &program_arg(Some(custom)).unwrap()).contains(&format!("program=\"{}\"", custom.display()))
        );
        assert!(program_arg(None).is_err());
        assert!(program_arg(Some(Path::new(r#"C:\a" profile=any "\validator.exe"#))).is_err(), "a quote opens nothing");
        assert!(program_arg(Some(Path::new(""))).is_err());
    }

    const ON: &str = "[ui]\nlan = true\n";
    // A port the page may draw (node-ui port.rs RANGE, 20000-39999).
    const KEPT: &[u8] = br#"{"port":24680}"#;

    /// The rule wanted for config.toml's text and `ui/port.json`'s bytes.
    fn want(config: &str, kept: Option<&[u8]>) -> Want {
        wanted(Some(config.as_bytes()), kept)
    }

    /// Access on: the page's port, this install's own or the holder's
    /// `ui.bind`; off, no config.toml or no port drawn yet: no rule.
    #[test]
    fn the_rule_follows_access_and_the_pages_port() {
        assert_eq!(want(ON, Some(KEPT)), Want::Open(24680));
        assert_eq!(want("[ui]\nlan = false\n", Some(KEPT)), Want::Closed);
        assert_eq!(want("", Some(KEPT)), Want::Closed, "Access is off by default");
        assert_eq!(want("[ui]\nlan = true\nenabled = false\n", Some(KEPT)), Want::Closed, "no page");
        // The holder's own address: its port; on loopback with Access on,
        // every interface on that port (UiSection::listen).
        assert_eq!(want("[ui]\nlan = true\nbind = \"127.0.0.1:47000\"\n", None), Want::Open(47000));
        assert_eq!(want("[ui]\nlan = true\nbind = \"192.0.2.5:8080\"\n", None), Want::Open(8080));
        // This install's port, not drawn yet: nothing to open yet.
        assert_eq!(want(ON, None), Want::Closed);
        assert_eq!(wanted(None, Some(KEPT)), Want::Closed, "no config.toml");
    }

    /// What a validator taken over could write: another service's port, a
    /// port below 1024, garbage. A port in 1024-65535 is let through, for
    /// the service's validator.exe alone (the rule's program), so it opens
    /// no other program; anything else opens nothing, and says why.
    #[test]
    fn a_hostile_config_opens_nothing_but_the_validator() {
        let unknown = |w: Want| matches!(w, Want::Unknown(_));
        // Remote Desktop's port, as the holder's ui.bind: the rule is for
        // validator.exe, so Remote Desktop stays closed.
        assert_eq!(want("[ui]\nlan = true\nbind = \"0.0.0.0:3389\"\n", None), Want::Open(3389));
        assert!(add_args(3389, PROGRAM).contains(&format!("program=\"{PROGRAM}\"")));
        for bind in
            ["0.0.0.0:445", "0.0.0.0:80", "0.0.0.0:0", "0.0.0.0:1023", "0.0.0.0:65536", "0.0.0.0:-1", "nonsense"]
        {
            assert!(unknown(want(&format!("[ui]\nlan = true\nbind = \"{bind}\"\n"), None)), "{bind}");
        }
        assert_eq!(
            want("[ui]\nlan = true\nbind = \"0.0.0.0:445\"\n", None),
            Want::Unknown("ui.bind's port 445 is below 1024".into())
        );
        assert_eq!(want("[ui]\nlan = true\nbind = \"0.0.0.0:1024\"\n", None), Want::Open(1024));
        // ui/port.json: only a port the page may draw (20000-39999, not a
        // skipped one), and only a whole number.
        let kept: [&[u8]; 6] = [
            br#"{"port":3389}"#,
            br#"{"port":30303}"#,
            br#"{"port":"41234"}"#,
            br#"{"port":41234.5}"#,
            b"\xff\xfe",
            b"[]",
        ];
        for k in kept {
            assert!(unknown(want(ON, Some(k))), "{}", String::from_utf8_lossy(k));
        }
        // Not UTF-8, not TOML, a type it doesn't hold.
        let configs: [&[u8]; 3] = [b"\xff\xfe[ui]", b"[ui\nlan = true", b"[ui]\nlan = \"yes\"\n"];
        for c in configs {
            assert!(unknown(wanted(Some(c), Some(KEPT))), "{}", String::from_utf8_lossy(c));
        }
    }

    /// The files are read as the updater reads the node's: a link to
    /// another file is refused (here a link to a config with Access on),
    /// and so is a file over the size cap; each opens nothing, and says
    /// why.
    #[cfg(unix)]
    #[test]
    fn the_files_are_read_through_no_link() {
        let dir = std::env::temp_dir().join(format!("validator-firewall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("ui")).unwrap();
        assert_eq!(wanted_in(&dir), Want::Closed, "no config.toml yet");
        std::fs::write(dir.join("ui").join("port.json"), KEPT).unwrap();
        std::fs::write(dir.join("config.toml"), ON).unwrap();
        assert_eq!(wanted_in(&dir), Want::Open(24680));
        // config.toml a link to another file that turns Access on.
        let elsewhere = dir.join("elsewhere.toml");
        std::fs::write(&elsewhere, ON).unwrap();
        std::fs::remove_file(dir.join("config.toml")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join("config.toml")).unwrap();
        let Want::Unknown(why) = wanted_in(&dir) else { panic!("a link is never followed") };
        assert!(why.starts_with("config.toml couldn't be read ("), "{why}");
        // A config.toml over 1 MiB.
        std::fs::remove_file(dir.join("config.toml")).unwrap();
        let mut big = ON.to_string();
        big.push_str(&format!("# {}\n", "x".repeat(1 << 20)));
        std::fs::write(dir.join("config.toml"), big).unwrap();
        assert!(matches!(wanted_in(&dir), Want::Unknown(_)), "larger than the cap");
        // ui/port.json a link to a port of another's choosing.
        std::fs::write(dir.join("config.toml"), ON).unwrap();
        let port = dir.join("port-elsewhere.json");
        std::fs::write(&port, KEPT).unwrap();
        std::fs::remove_file(dir.join("ui").join("port.json")).unwrap();
        std::os::unix::fs::symlink(&port, dir.join("ui").join("port.json")).unwrap();
        assert!(matches!(wanted_in(&dir), Want::Unknown(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The sync's memory lives in the updater's folder, written whole; one
    /// that doesn't read as an outcome, or is too large, is no memory.
    #[test]
    fn the_memory_is_the_updaters_alone() {
        let dir = std::env::temp_dir().join(format!("validator-firewall-memory-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(memory_in(&dir), None);
        let o = Outcome::new(Some(24680), true, None);
        remember_in(&dir, &o).unwrap();
        assert_eq!(memory_in(&dir), Some(o));
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, [MEMORY_FILE], "no temporary file left");
        std::fs::write(dir.join(MEMORY_FILE), b"garbage").unwrap();
        assert_eq!(memory_in(&dir), None);
        let mut big = br#"{"port":24680,"ok":true}"#.to_vec();
        big.resize(4097, b' ');
        std::fs::write(dir.join(MEMORY_FILE), big).unwrap();
        assert_eq!(memory_in(&dir), None, "over 4 KiB");
        assert!(remember_in(&dir.join("missing"), &Outcome::new(None, true, None)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Each netsh call gets 30 s, at most what is left of the sync's 2
    /// minutes; none once they have passed.
    #[test]
    fn netsh_gets_30_s_a_call_and_2_minutes_in_all() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert_eq!(call_limit(t0, at(0)), Some(Duration::from_secs(30)));
        assert_eq!(call_limit(t0, at(100)), Some(Duration::from_secs(20)));
        assert_eq!(call_limit(t0, at(120)), None);
        assert_eq!(call_limit(t0, at(500)), None);
        assert_eq!(netsh_result(Ok((0, "Ok.".into(), String::new()))), Ok(()));
        assert_eq!(
            netsh_result(Ok((1, "No rules match the specified criteria.".into(), String::new()))),
            Err("netsh exited 1 (No rules match the specified criteria.)".into())
        );
        assert_eq!(netsh_result(Err("ended".into())), Err("ended".into()));
    }

    /// A netsh that never exits is ended at its limit, and the sync says
    /// so and goes no further than its calls' limits: the task then goes on
    /// to install-ready.
    #[cfg(unix)]
    #[test]
    fn a_netsh_that_never_exits_is_ended() {
        let started = Instant::now();
        let mut stuck = |_: &[String]| -> Result<(), String> {
            let mut c = std::process::Command::new("sleep");
            c.arg("60");
            netsh_result(crate::service::run_command_bounded(c, "netsh", "netsh (stuck)", Duration::from_secs(1)))
        };
        let (outcome, said) = sync(Want::Open(24680), Some(&Outcome::new(None, true, None)), PROGRAM, &mut stuck);
        assert_eq!((outcome.port, outcome.ok), (Some(24680), false));
        assert!(said.contains("`netsh (stuck)` did not finish within 1 s, so it was ended"), "{said}");
        assert_eq!(outcome.why.as_deref(), Some(said.as_str()));
        assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    }

    /// A made-up Windows Firewall as netsh sees it: the rules by name and
    /// port, the calls made, and whether adding or deleting fails.
    #[derive(Default)]
    struct Firewall {
        rules: Vec<(String, u16)>,
        calls: Vec<String>,
        add_fails: bool,
        delete_fails: bool,
    }

    impl Firewall {
        fn netsh(&mut self, args: &[String]) -> Result<(), String> {
            let named = |r: &(String, u16)| format!("name=\"{}\"", r.0) == args[4];
            self.calls.push(args[2].clone());
            match args[2].as_str() {
                "show" if self.rules.iter().any(named) => Ok(()),
                "show" => Err("No rules match the specified criteria.".into()),
                "delete" if self.delete_fails => Err("Access is denied.".into()),
                "delete" if self.rules.iter().any(named) => {
                    self.rules.retain(|r| !named(r));
                    Ok(())
                }
                "delete" => Err("No rules match the specified criteria.".into()),
                "add" if self.add_fails => Err("The requested operation requires elevation.".into()),
                "add" => {
                    let port = args.iter().find_map(|a| a.strip_prefix("localport=")).unwrap().parse().unwrap();
                    self.rules.push((RULE.into(), port));
                    Ok(())
                }
                other => panic!("{other}"),
            }
        }

        fn sync(&mut self, want: Want, last: Option<&Outcome>) -> Outcome {
            self.calls.clear();
            sync(want, last, PROGRAM, &mut |a| self.netsh(a)).0
        }

        fn ours(&self) -> Vec<u16> {
            self.rules.iter().filter(|r| r.0 == RULE).map(|r| r.1).collect()
        }
    }

    /// On, on again, a moved port, off, off again: one rule for the page's
    /// port while Access is on, none once it's off, whatever ran before.
    /// A rule already in place for the same port is left alone.
    #[test]
    fn the_sync_is_the_same_however_often_it_runs() {
        let mut fw = Firewall::default();
        fw.rules.push(("Remote Desktop".into(), 3389));
        let on = fw.sync(Want::Open(24680), None);
        assert_eq!((&on, fw.ours()), (&Outcome::new(Some(24680), true, None), vec![24680]));
        assert_eq!(fw.calls, ["show", "add"]);
        // Every 15 minutes after: nothing changed, nothing written.
        assert_eq!(fw.sync(Want::Open(24680), Some(&on)), on);
        assert_eq!((fw.calls.as_slice(), fw.ours()), (&["show".to_string()][..], vec![24680]));
        // A memory for another port, or a failure: the rule is made again.
        assert_eq!(fw.sync(Want::Open(24680), Some(&Outcome::new(Some(38000), true, None))), on);
        assert_eq!((fw.calls.as_slice(), fw.ours()), (&["show", "delete", "add"].map(String::from)[..], vec![24680]));
        // The holder removed the rule by hand: it comes back.
        fw.rules.retain(|r| r.0 != RULE);
        assert_eq!(fw.sync(Want::Open(24680), Some(&on)), on);
        assert_eq!(fw.ours(), [24680]);
        // The page moved to another port: the rule moves with it.
        let moved = fw.sync(Want::Open(38000), Some(&on));
        assert_eq!((&moved, fw.ours()), (&Outcome::new(Some(38000), true, None), vec![38000]));
        // Off, twice.
        for _ in 0..2 {
            assert_eq!(fw.sync(Want::Closed, Some(&moved)), Outcome::new(None, true, None));
            assert!(fw.ours().is_empty());
        }
        assert_eq!(fw.calls, ["show"], "nothing to remove the second time");
        assert_eq!(fw.rules, [("Remote Desktop".to_string(), 3389)], "no other rule is touched");
    }

    /// netsh refuses (not SYSTEM, a policy that allows no local rules): the
    /// page's port, a failure and why, for the page to say so.
    #[test]
    fn a_rule_that_cant_be_added_is_said() {
        let mut fw = Firewall { add_fails: true, ..Firewall::default() };
        let (outcome, said) = sync(Want::Open(24680), None, PROGRAM, &mut |a| fw.netsh(a));
        assert_eq!((outcome.port, outcome.ok), (Some(24680), false));
        assert_eq!(outcome.why.as_deref(), Some(said.as_str()));
        assert!(said.contains("couldn't be added") && said.contains("requires elevation"), "{said}");
        // A failure is never taken for a rule in place next time.
        fw.add_fails = false;
        let (again, _) = sync(Want::Open(24680), Some(&outcome), PROGRAM, &mut |a| fw.netsh(a));
        assert_eq!((again, fw.ours()), (Outcome::new(Some(24680), true, None), vec![24680]));
    }

    /// What the node wrote can't be read, opens nothing, or no program can
    /// be named: the rule goes, as with Access off, and the file says why,
    /// for the page to say Windows still blocks phones. A rule that can't
    /// be removed with Access off is said, and isn't a failure: the page
    /// then listens on loopback alone.
    #[test]
    fn an_unknown_want_closes_the_rule_and_says_why() {
        let mut fw = Firewall::default();
        let on = fw.sync(Want::Open(24680), None);
        let why = "ui/port.json holds no port the page draws".to_string();
        let (outcome, said) = sync(Want::Unknown(why.clone()), Some(&on), PROGRAM, &mut |a| fw.netsh(a));
        assert_eq!(outcome, Outcome::new(None, false, Some(why.clone())));
        assert_eq!(said, format!("{why}; removed the rule"));
        assert!(fw.ours().is_empty());
        // No program: nothing is added for any program.
        fw.calls.clear();
        let no_program = program_arg(None).unwrap_err();
        let (gone, _) = sync(Want::Unknown(no_program.clone()), None, "", &mut |a| fw.netsh(a));
        assert_eq!(gone, Outcome::new(None, false, Some(no_program)));
        assert_eq!(fw.calls, ["show"]);
        fw.rules.push((RULE.into(), 24680));
        fw.delete_fails = true;
        let (off, said) = sync(Want::Closed, Some(&on), PROGRAM, &mut |a| fw.netsh(a));
        assert_eq!((off.port, off.ok), (None, true));
        assert!(off.why.as_deref().is_some_and(|w| w.contains("stays (Access is denied.)")), "{off:?}");
        assert_eq!(said, "Access is off; the rule 6529 Validator page access stays (Access is denied.)");
        // Too long a reason is cut: the page reads at most 4 KiB.
        let long = Outcome::new(None, false, Some("x".repeat(5000)));
        assert_eq!(long.why.map(|w| w.len()), Some(300));
    }

    /// A data folder with Access on and this install's port, and an empty
    /// updater's folder, under a folder of the test's own.
    #[cfg(unix)]
    fn folders(name: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let base = std::env::temp_dir().join(format!("validator-firewall-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (data, updater) = (base.join("data"), base.join("updater"));
        std::fs::create_dir_all(data.join("ui")).unwrap();
        std::fs::create_dir_all(&updater).unwrap();
        std::fs::write(data.join("config.toml"), ON).unwrap();
        std::fs::write(data.join("ui").join("port.json"), KEPT).unwrap();
        (base, data, updater)
    }

    /// The updater's folder failed its check (one with %ProgramData%'s
    /// inherited list, which any account may write to, or one another
    /// account made first): its memory isn't read, even one that says the
    /// rule is in place, nothing is written there and nothing logged, and
    /// the reason goes in the line and the page's copy.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_fails_its_check_gets_nothing() {
        let (base, data, updater) = folders("refused");
        // Another account's memory says the rule is in place, while the
        // rule by our name is for another port.
        let planted = br#"{"port":24680,"ok":true}"#;
        std::fs::write(updater.join(MEMORY_FILE), planted).unwrap();
        let mut fw = Firewall::default();
        fw.rules.push((RULE.into(), 9999));
        let refused = "the folder lets accounts other than SYSTEM and the administrators open it";
        let done = sync_in(&data, &updater, Err(refused.into()), Some(Path::new(PROGRAM)), &mut |a| fw.netsh(a));
        assert_eq!(fw.ours(), [24680], "the planted memory isn't trusted: the rule is made again");
        assert_eq!(fw.calls, ["show", "delete", "add"]);
        assert!(!done.log, "no log in that folder");
        assert!(done.line.contains(refused), "{}", done.line);
        assert_eq!((done.outcome.port, done.outcome.ok), (Some(24680), true));
        assert!(done.outcome.why.as_deref().is_some_and(|w| w.contains("failed its check")), "{:?}", done.outcome);
        assert_eq!(std::fs::read(updater.join(MEMORY_FILE)).unwrap(), planted, "nothing written there");
        assert_eq!(std::fs::read_dir(&updater).unwrap().count(), 1, "nothing made there");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A folder that passed its check keeps the memory, and the log gets a
    /// line only when the outcome changed or something failed: not one
    /// every 15 minutes saying Access is off.
    #[cfg(unix)]
    #[test]
    fn a_checked_folder_keeps_the_memory_and_logs_changes_only() {
        let (base, data, updater) = folders("checked");
        let mut fw = Firewall::default();
        let once = |fw: &mut Firewall| sync_in(&data, &updater, Ok(()), Some(Path::new(PROGRAM)), &mut |a| fw.netsh(a));
        let first = once(&mut fw);
        assert!(first.log, "the rule added");
        assert_eq!(memory_in(&updater), Some(first.outcome.clone()));
        fw.calls.clear();
        assert!(!once(&mut fw).log, "nothing changed");
        assert_eq!(fw.calls, ["show"]);
        std::fs::write(data.join("config.toml"), "[ui]\nlan = false\n").unwrap();
        assert!(once(&mut fw).log, "Access turned off");
        assert!(!once(&mut fw).log, "Access still off");
        std::fs::write(data.join("config.toml"), ON).unwrap();
        fw.add_fails = true;
        assert!(once(&mut fw).log, "a failure");
        assert!(once(&mut fw).log, "a failure again");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The file the page reads: the port, whether it worked, and why not.
    #[test]
    fn the_outcome_file_is_small_json() {
        let o = Outcome::new(Some(41234), true, None);
        assert_eq!(serde_json::to_string(&o).unwrap(), r#"{"port":41234,"ok":true}"#);
        let off = Outcome::new(None, true, None);
        assert_eq!(serde_json::to_string(&off).unwrap(), r#"{"port":null,"ok":true}"#);
        let failed = Outcome::new(Some(41234), false, Some("netsh exited 1".into()));
        assert_eq!(serde_json::to_string(&failed).unwrap(), r#"{"port":41234,"ok":false,"why":"netsh exited 1"}"#);
        // node-ui reads each as the page says it (lan.rs firewall_state).
        let page = |o: &Outcome| node_ui::lan::firewall_state(Some(&serde_json::to_vec(o).unwrap()), 41234);
        assert_eq!((page(&o), page(&off), page(&failed)), ("open", "pending", "blocked"));
        assert_eq!(page(&Outcome::new(None, false, Some("config.toml couldn't be read".into()))), "blocked");
    }

    /// The .msi's removal deletes this same rule by name, as SYSTEM, with
    /// the system's netsh.
    #[test]
    fn the_uninstall_removes_the_same_rule() {
        let wxs = include_str!("../../../packaging/windows/validator.wxs");
        let delete = delete_args().join(" ").replace('"', "&quot;");
        assert!(wxs.contains(&format!("&quot;[System64Folder]netsh.exe&quot; {delete}")), "{delete}");
    }
}
