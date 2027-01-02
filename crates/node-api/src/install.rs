//! The holder's "Update now" (`docs/releases-feed.md`, section 8): which of
//! a release's files this install takes, where the node keeps it once it
//! has checked it, and the record the desktop app reads before it installs
//! it.
//!
//! The node downloads and checks; it installs nothing (P36). The app
//! installs, and only when the holder presses Install:
//!
//! | Install | The file | Who installs it |
//! | --- | --- | --- |
//! | [`Install::Windows`]: the .msi's `C:\Program Files\6529 Validator\validator.exe` | `6529-Validator-Setup-*-x64.exe` | the app opens it; Windows asks for an administrator |
//! | [`Install::MacApp`]: the app's `….app/Contents/Resources/validator` | `6529-Validator-*.dmg` | the app replaces its own bundle and opens again |
//! | [`Install::Deb`]: the .deb's `/usr/lib/6529-validator/validator` | `6529-validator_*_amd64.deb` or `_arm64.deb` | the holder, with the one command the page shows |
//! | [`Install::AppImage`] | `6529-Validator-*-x86_64.AppImage` | the new program runs the next time you open the file |
//!
//! Anything else (a Mac system service set up in Terminal, a shared AppImage,
//! an archive unpacked by hand, a development build) updates by hand, as
//! before. A release whose list names no file of the pattern, or two,
//! is updated by hand too: rc.10's patterns allow the full version in the
//! names (`6529-Validator-Setup-0.1.0-rc.11-x64.exe`) but nothing else.

use crate::status::UpdateFile;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Update now's switch: `false` builds a release whose validator offers no
/// Update now (no `install`, `install_file`, `download` or `go_back` in its
/// status), so its Update page is rc.9's: the download page and the
/// SHA-256 to check, and nothing else. One line to ship without it.
pub const UPDATE_NOW: bool = true;

/// Go back on Windows: `false` builds a release whose validator never
/// offers it (`go_back` stays empty), while a Mac app still may. One line
/// to ship without it, should an older Setup.exe fail over this release.
/// An older release of a lower version number (0.1.0-rc.26 under 0.27.0)
/// can't install over it by itself: the updater's way back uninstalls this
/// release first (packaging/README.md, "Windows upgrades").
pub const GO_BACK_WINDOWS: bool = true;

/// The oldest release that follows mainnet's chain, from each switch on,
/// and the floor of a day: the releases crate's, where the rules of Go back
/// that the desktop app applies too are kept.
pub use releases::{chain_floor, CHAIN_FLOORS};

/// [`Ready::format`].
pub const READY_FORMAT: u32 = 1;

/// The checked file's record in [`dir`]: what the app reads before it
/// installs.
pub const READY_FILE: &str = "ready.json";

/// The release before an update, in [`dir`]: written with the checked file
/// when the list names this install's file of the running release, and
/// kept after the update (the checked file and [`READY_FILE`] are not), so
/// the app checks the copy it keeps for Go back against what the validator
/// read from 6529's signed list. On Windows only the service may write it.
pub const PREVIOUS_FILE: &str = "previous.json";

/// 6529's signed release list as the node holds it (the gossip envelope,
/// `releases::envelope`), copied into [`dir`] whenever the node keeps a
/// newer one. The desktop app verifies it itself before Install and Go
/// back, and keeps its own floor, so neither rests on the node's word. On
/// Windows the app's user may read `run\` and not the node's own copy.
pub const LIST_FILE: &str = "releases.envelope";

/// `<data>/run/update/`: the checked file and [`READY_FILE`]. In `run/`
/// because on Windows the app's user may read `run\` (the .msi's GrantRun,
/// `validator service add-user`) and nothing else the service writes.
pub fn dir(data_root: &Path) -> PathBuf {
    data_root.join("run").join("update")
}

/// The holder's Go back on Windows across a version drop, in [`dir`]: the
/// app asks the node (its admin token), the node writes this
/// ([`BackAsked`]), and the automatic updater, as SYSTEM, goes back at its
/// next run. The updater takes only `to` from it and checks everything
/// again. It handles each request once, by its id, and writes a result
/// for each one it reads, refused or done ([`UpdaterResult::asked`]); the
/// file stays the node's, which removes a stale one when it starts.
pub const GO_BACK_FILE: &str = "go-back.json";

/// [`GO_BACK_FILE`]'s format.
pub const GO_BACK_FORMAT: u32 = 1;

/// The longest [`GO_BACK_FILE`] read.
pub const GO_BACK_MAX: u64 = 1024;

/// How long a [`GO_BACK_FILE`] stays a request: older, it is removed.
pub const GO_BACK_FRESH_SECS: u64 = 24 * 3600;

/// [`GO_BACK_FILE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackAsked {
    /// [`GO_BACK_FORMAT`].
    pub format: u32,
    /// A new random id for each request: 32 lower-case hex digits.
    pub id: String,
    /// The release to go back to.
    pub to: String,
    /// The release installed when it was asked.
    pub from: String,
    /// When it was asked (Unix seconds, the node's clock).
    pub asked_unix: u64,
}

impl BackAsked {
    /// A request from its file's bytes, strictly: at most [`GO_BACK_MAX`]
    /// bytes, [`GO_BACK_FORMAT`], no other field, an id of 32 lower-case hex
    /// digits, and releases named as 6529 names them (digits, letters, dots
    /// and dashes, at most 32 characters).
    ///
    /// # Errors
    ///
    /// What isn't so.
    pub fn parse(bytes: &[u8]) -> Result<BackAsked, String> {
        if bytes.len() as u64 > GO_BACK_MAX {
            return Err("it is too large".into());
        }
        let a: BackAsked = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let hex = |s: &str| s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let release = |s: &str| {
            !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        };
        if a.format != GO_BACK_FORMAT {
            return Err(format!("its format is {}", a.format));
        }
        if !hex(&a.id) {
            return Err("its id isn't 32 hex digits".into());
        }
        if !release(&a.to) || !release(&a.from) || version_number(&a.to).is_none() || version_number(&a.from).is_none()
        {
            return Err("a release in it isn't named as 6529 names them".into());
        }
        Ok(a)
    }
}

/// The longest file name a list may give a file this module downloads.
const MAX_NAME: usize = 128;

/// How this install takes a new release (the table above).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Install {
    /// The Windows installer: the app opens the next Setup.exe.
    Windows,
    /// The Mac app with the user's LaunchAgent: the app replaces itself.
    MacApp,
    /// The Linux package for this architecture: the page shows the command.
    Deb(DebArch),
    /// A personal Linux x86-64 AppImage. The outer file is checked separately.
    AppImage,
}

/// A Debian architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebArch {
    /// x86_64.
    Amd64,
    /// aarch64.
    Arm64,
}

impl Install {
    /// The status's word for it (`UpdateView::install`).
    pub fn word(self) -> &'static str {
        match self {
            Install::Windows => "windows",
            Install::MacApp => "mac",
            Install::Deb(_) => "deb",
            Install::AppImage => "appimage",
        }
    }

    /// This install, from the system (`std::env::consts::OS`), the
    /// architecture (`std::env::consts::ARCH`) and where the running
    /// validator program is; `None` when it updates by hand.
    pub fn of(os: &str, arch: &str, exe: &Path) -> Option<Install> {
        // Split by hand on both separators, so a test on any system reads
        // a Windows path as Windows does.
        let path = exe.to_string_lossy();
        let parts: Vec<&str> = path.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
        let last = |n: usize| parts.len().checked_sub(n + 1).and_then(|i| parts.get(i)).copied().unwrap_or("");
        match os {
            "windows" => (last(0).eq_ignore_ascii_case("validator.exe")
                && last(1).eq_ignore_ascii_case("6529 Validator"))
            .then_some(Install::Windows),
            "macos" => {
                (last(0) == "validator" && last(1) == "Resources" && last(2) == "Contents" && last(3).ends_with(".app"))
                    .then_some(Install::MacApp)
            }
            "linux" if path == "/usr/lib/6529-validator/validator" => match arch {
                "x86_64" => Some(Install::Deb(DebArch::Amd64)),
                "aarch64" => Some(Install::Deb(DebArch::Arm64)),
                _ => None,
            },
            _ => None,
        }
    }

    /// Whether the app may offer Go back on this install: the Mac app; on
    /// Windows while [`GO_BACK_WINDOWS`]; never a .deb (no app installs it).
    pub fn goes_back(self) -> bool {
        match self {
            Install::MacApp => true,
            Install::Windows => GO_BACK_WINDOWS,
            Install::Deb(_) | Install::AppImage => false,
        }
    }

    /// Why Go back from `current` to `to` waits on this install, when it
    /// does: on Windows, `current` has a higher version number
    /// ([`installs_over`]), so the older Setup.exe the app would open stops
    /// at once. The updater's own way back uninstalls `current` first
    /// (packaging/README.md, "Windows upgrades"), but only with both
    /// installers, which it keeps when it installs `current` itself. The
    /// page disables Go back with these words and the steps by hand
    /// (automatic updates off first, as the uninstall clears what they knew
    /// of `current`), and the app refuses with them.
    pub fn go_back_blocked(self, to: &str, current: &str) -> Option<String> {
        (self == Install::Windows && !installs_over(to, current)).then(|| {
            format!(
                "Windows can't install {to} over {current}, which has a higher version number. To go back by hand, \
                 turn off Settings › About › Install updates automatically first, or they install {current} again. \
                 Then uninstall {current} as administrator and run {to}'s Setup.exe from 6529.io/validator, or from \
                 the app's update\\previous folder if the app installed it."
            )
        })
    }

    /// Whether `name` is this install's kind of file.
    pub fn takes(self, name: &str) -> bool {
        if !safe_name(name) {
            return false;
        }
        match self {
            Install::Windows => name.starts_with("6529-Validator-Setup-") && name.ends_with("-x64.exe"),
            Install::MacApp => name.starts_with("6529-Validator-") && name.ends_with(".dmg"),
            Install::AppImage => name.starts_with("6529-Validator-") && name.ends_with("-x86_64.AppImage"),
            Install::Deb(DebArch::Amd64) => name.starts_with("6529-validator_") && name.ends_with("_amd64.deb"),
            Install::Deb(DebArch::Arm64) => name.starts_with("6529-validator_") && name.ends_with("_arm64.deb"),
        }
    }

    /// The one file of a release this install takes; `None` when the
    /// release lists none of its kind, or more than one (then the holder
    /// chooses, by hand).
    pub fn pick(self, files: &[UpdateFile]) -> Option<&UpdateFile> {
        let mut it = files.iter().filter(|f| self.takes(&f.name) && f.size > 0 && is_sha256(&f.sha256));
        let one = it.next()?;
        it.next().is_none().then_some(one)
    }
}

/// The numbers of a release before any `-` or `+` (`0.1.0` of
/// `0.1.0-rc.15`): what Windows Installer compares.
pub fn version_number(v: &str) -> Option<[u64; 3]> {
    let core = v.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    let n = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(n)
}

/// Whether Windows Installer installs release `earlier` over `now`: it
/// refuses a lower version number (0.1.0-rc.26 over 0.27.0), and releases
/// of one version number replace each other (0.1.0-rc.14 over 0.1.0-rc.15).
/// Versions it can't read are left to it.
pub fn installs_over(earlier: &str, now: &str) -> bool {
    match (version_number(earlier), version_number(now)) {
        (Some(e), Some(n)) => e >= n,
        _ => true,
    }
}

/// A file name this module writes and a URL may carry as it is: letters,
/// digits, `.`, `_`, `+` and `-`, not starting with a dot, at most 128
/// characters.
pub fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// 64 lowercase hex digits.
pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Where a release's file is downloaded from: the folder of the list's
/// own address (`[update] url`) and `download/<version>/<name>`, so
/// `https://6529.io/validator/download/0.1.0-rc.11/<name>` for the
/// default list. 6529.io answers with a redirect to the file. What is
/// trusted is the list's SHA-256 of the file, never the host. `None` for a
/// version or name a URL can't carry as it is.
pub fn file_url(list_url: &str, version: &str, name: &str) -> Option<String> {
    let (folder, _) = list_url.rsplit_once('/')?;
    let after_scheme = folder.split_once("://").map(|(_, r)| r)?;
    if after_scheme.is_empty() || !safe_name(version) || !safe_name(name) {
        return None;
    }
    Some(format!("{folder}/download/{version}/{name}"))
}

/// [`READY_FILE`]: the file the node downloaded and checked against the
/// signed release list it holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ready {
    /// [`READY_FORMAT`].
    pub format: u32,
    /// The release (`0.1.0-rc.11`).
    pub version: String,
    /// The file's name in [`dir`].
    pub name: String,
    /// Bytes, as the list gives them.
    pub size: u64,
    /// SHA-256 as the list gives it, 64 lowercase hex digits.
    pub sha256: String,
    /// The release that downloaded it (the one to go back to).
    pub from: String,
    /// This install's file of `from`, as the list gives it, when the list
    /// names it: the app checks the copy it keeps for going back against
    /// it (Windows: Setup.exe's cached copy).
    #[serde(default)]
    pub previous: Option<UpdateFile>,
    /// [`Install::word`].
    pub install: String,
    /// When the check passed, Unix seconds (wall clock).
    pub checked_unix: u64,
}

impl Ready {
    /// Reads and checks a record: the format, a safe name, a SHA-256.
    ///
    /// # Errors
    ///
    /// Why it can't be used.
    pub fn parse(bytes: &[u8]) -> Result<Ready, String> {
        let r: Ready = serde_json::from_slice(bytes).map_err(|e| format!("not a download record: {e}"))?;
        if r.format != READY_FORMAT {
            return Err(format!("a download record of format {}, which this release can't read", r.format));
        }
        if !safe_name(&r.name) || !safe_name(&r.version) || !is_sha256(&r.sha256) || r.size == 0 {
            return Err("the download record is not valid".into());
        }
        Ok(r)
    }
}

/// [`PREVIOUS_FILE`]: the running release's own file of this install's
/// kind, as the signed list gives it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Previous {
    /// [`READY_FORMAT`].
    pub format: u32,
    /// The release (`0.1.0-rc.10`).
    pub version: String,
    /// Its file.
    pub file: UpdateFile,
}

impl Previous {
    /// Reads and checks a record.
    ///
    /// # Errors
    ///
    /// Why it can't be used.
    pub fn parse(bytes: &[u8]) -> Result<Previous, String> {
        let p: Previous = serde_json::from_slice(bytes).map_err(|e| format!("not a release record: {e}"))?;
        if p.format != READY_FORMAT
            || !safe_name(&p.version)
            || !safe_name(&p.file.name)
            || !is_sha256(&p.file.sha256)
            || p.file.size == 0
        {
            return Err("the release record is not valid".into());
        }
        Ok(p)
    }
}

// ------------------------------------------------------- automatic updates --

/// The updater's folder (`docs/releases-feed.md` section 10), outside the
/// node's data folder so the node can't replace what the updater keeps:
///
/// - Windows: `%ProgramData%\6529-validator-updater`, which only SYSTEM and
///   administrators may change.
/// - Linux (.deb): `/var/lib/6529-validator-updater`, root's.
/// - Mac app: `~/Library/Application Support/6529 Validator/updater`, the
///   app's folder: the validator runs as the user there, so no folder could
///   keep anything from it.
///
/// `program_data` and `home` are `%ProgramData%` and `$HOME`, passed in so
/// a test on any system reads every install's.
pub fn updater_dir(install: Install, program_data: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    match install {
        Install::Windows => program_data.map(|p| p.join("6529-validator-updater")),
        Install::AppImage => None,
        Install::Deb(_) => Some(PathBuf::from("/var/lib/6529-validator-updater")),
        Install::MacApp => {
            home.map(|h| h.join("Library").join("Application Support").join("6529 Validator").join("updater"))
        }
    }
}

/// [`updater_dir`] of this computer.
pub fn updater_dir_here(install: Install) -> Option<PathBuf> {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    updater_dir(install, env("ProgramData").as_deref(), env("HOME").as_deref())
}

/// Windows' way back, in [`dir`]: the running release's own Setup.exe, which
/// the node downloads while that release is the newest (6529.io serves only
/// the newest release's files), as a [`Previous`] record. The updater
/// checks the file against the signed list and its signature before it
/// keeps it. It stays when the node clears the rest of the folder.
pub const WAY_BACK_FILE: &str = "way-back.json";

/// The folder in [`dir`] beside [`WAY_BACK_FILE`] that holds that file.
pub const WAY_BACK_DIR: &str = "way-back";

/// What a release ready to install says once no duty holds it: the updater
/// runs every 15 minutes.
pub const INSTALL_SOON: &str = "It installs within 15 minutes.";

/// What a release ready to install says while the updater hasn't run for an
/// hour: the one step that starts it.
pub const NO_UPDATER: &str =
    "Restart this computer to install it. Updates install from a separate program that hasn't run here for an hour.";

/// On a Mac, why automatic updates don't run when the updater's LaunchAgent
/// is missing, or names another program than the validator (the app moved,
/// or an older app wrote it): the app writes it each time it opens. The
/// validator says it as `BLOCKED` (crates/validator `autodl::mac_unset`).
pub const MAC_NOT_SET_UP: &str = "Open the 6529 Validator app once to set up automatic updates.";

/// On a Mac whose updater is set up, when it hasn't run for an hour of the
/// validator's own time, in any state: launchd runs it every 15 minutes, and
/// at once after a sleep, so its agent isn't loaded; the app loads it again
/// when it opens. Windows and Linux say [`NO_UPDATER`] instead, once a
/// release is ready: there a restart starts their updater.
pub const MAC_NO_UPDATER: &str =
    "The automatic updater hasn't run here for an hour. Open the 6529 Validator app to start it again.";

/// On a Mac that runs the validator as the system daemon (`sudo validator
/// service install`): the app takes the updater's agent off there, so
/// nothing installs by itself, and a restart wouldn't change that.
pub const MAC_DAEMON: &str =
    "This Mac runs the validator as a system service, which updates by hand. Install each update yourself.";

/// Whether a `BLOCKED` line is one of the Mac's two that send the holder to
/// the app ([`MAC_NOT_SET_UP`], [`MAC_NO_UPDATER`]): with a newer release
/// held, that is the holder's step, as [`NO_UPDATER`]'s restart is
/// elsewhere (`status::UpdateView::restart_step`).
pub fn mac_needs_app(blocked: &str) -> bool {
    blocked == MAC_NOT_SET_UP || blocked == MAC_NO_UPDATER
}

/// The updater's status, in [`updater_dir`]: written on each of its runs.
pub const UPDATER_STATUS_FILE: &str = "status.json";

/// The updater's last outcome, in [`updater_dir`].
pub const UPDATER_RESULT_FILE: &str = "result.json";

/// [`UpdaterStatus::format`] and [`UpdaterResult::format`].
pub const UPDATER_FORMAT: u32 = 1;

/// [`UPDATER_STATUS_FILE`]. The node reads it and shows it, and offers
/// the updater's Go back across a version drop only when it says so
/// ([`UpdaterStatus::back_ready`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdaterStatus {
    /// [`UPDATER_FORMAT`].
    pub format: u32,
    /// The updater's own release.
    pub updater: String,
    /// When it ran (Unix seconds, wall clock).
    pub ran_unix: u64,
    /// What it shows (`service_sm::auto::Shown`).
    pub shown: service_sm::auto::Shown,
    /// Why a ready release waits.
    #[serde(default)]
    pub waiting_for: Option<String>,
    /// Why it can't install here, as one line saying what to do.
    #[serde(default)]
    pub blocked: Option<String>,
    /// The release it won't install (it failed or went back here, or the
    /// holder went back from it), and its file: the node neither downloads
    /// it by itself nor says it waits to install.
    #[serde(default)]
    pub refused: Option<service_sm::auto::Refused>,
    /// Windows: the release just before the one installed that the updater
    /// can go back to across a version drop when the holder asks
    /// ([`GO_BACK_FILE`]): it holds that release's installer and the
    /// installed release's, both as 6529's list names them. `None`: it
    /// can't, or this isn't Windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub back_ready: Option<String>,
    /// Windows: the Go back the updater holds but doesn't take now, and the
    /// page's line: when it opens, or how to go back by hand. `None` with
    /// [`UpdaterStatus::back_ready`], or when it holds no such way back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub back_waits: Option<BackWaits>,
    /// On probation: the release it installed, checked through its first
    /// day's vote, and about when (`waiting_for` says it in UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checking: Option<service_sm::auto::Checking>,
    /// Why this run installs nothing that the node can't see for itself, as
    /// one line saying what to do: the release installed isn't on 6529's
    /// list, the newest release is one the updater may not install (below
    /// the chain's floor), or config.toml can't be read. While a newer
    /// release waits, the node shows it as BLOCKED. `None` from an updater
    /// before 0.1.0-rc.26, and when nothing was skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    /// The release [`UpdaterStatus::skipped`] is about, when it is about
    /// one (the newest release the list offered that run): the node says
    /// the line only while that release is the one on offer. `None`: about
    /// this computer (a release no list names, config.toml), which holds for
    /// any release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_for: Option<String>,
}

/// [`UpdaterStatus::back_waits`]: a Go back across a version drop that the
/// updater holds both installers for, and waits to take.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackWaits {
    /// The release just before the one installed. The node shows the line
    /// only when its own Go back is to this release.
    pub to: String,
    /// When Go back opens, or how to go back by hand.
    pub line: String,
}

/// [`UPDATER_RESULT_FILE`]: what the updater's last install came to, and
/// the line the node shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdaterResult {
    /// [`UPDATER_FORMAT`].
    pub format: u32,
    /// What it came to.
    pub outcome: service_sm::auto::Outcome,
    /// The release before.
    pub from: String,
    /// The release installed.
    pub to: String,
    /// When (Unix seconds, wall clock).
    pub at_unix: u64,
    /// The one plain line.
    pub line: String,
    /// The result of a Go back the holder asked through the app
    /// ([`GO_BACK_FILE`]): `from` is the release asked for, `to` the one
    /// installed when it was asked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asked: bool,
}

/// The longest line the node takes from the updater's files.
const MAX_LINE: usize = 400;

fn plain_line(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_LINE && !s.chars().any(char::is_control)
}

impl UpdaterStatus {
    /// Reads and checks the file: its format, versions, and plain lines.
    ///
    /// # Errors
    ///
    /// Why it can't be used.
    pub fn parse(bytes: &[u8]) -> Result<UpdaterStatus, String> {
        let mut s: UpdaterStatus = serde_json::from_slice(bytes).map_err(|e| format!("not an updater status: {e}"))?;
        // What it skipped is a word of its own: one that isn't a plain line,
        // or names no release, goes alone, and the rest of the status still
        // counts.
        let skip_ok = s.skipped.as_deref().is_none_or(plain_line) && s.skipped_for.as_deref().is_none_or(safe_name);
        if !skip_ok {
            s.skipped = None;
            s.skipped_for = None;
        }
        let waits = s.back_waits.as_ref();
        let lines_ok = [&s.waiting_for, &s.blocked].iter().all(|l| l.as_deref().is_none_or(plain_line))
            && waits.is_none_or(|w| plain_line(&w.line));
        let names_ok = s.checking.as_ref().is_none_or(|c| safe_name(&c.version))
            && s.back_ready.as_deref().is_none_or(safe_name)
            && waits.is_none_or(|w| safe_name(&w.to));
        if s.format != UPDATER_FORMAT || !safe_name(&s.updater) || !lines_ok || !names_ok {
            return Err("the updater's status is not valid".into());
        }
        Ok(s)
    }
}

impl UpdaterResult {
    /// Reads and checks the file: its format, versions, a plain line.
    ///
    /// # Errors
    ///
    /// Why it can't be used.
    pub fn parse(bytes: &[u8]) -> Result<UpdaterResult, String> {
        let r: UpdaterResult = serde_json::from_slice(bytes).map_err(|e| format!("not an updater result: {e}"))?;
        if r.format != UPDATER_FORMAT || !safe_name(&r.from) || !safe_name(&r.to) || !plain_line(&r.line) {
            return Err("the updater's result is not valid".into());
        }
        Ok(r)
    }
}

/// "Install after today's vote" is offered, and an automatic install
/// waits, from this long before the next day's vote starts (midnight UTC).
pub const VOTE_SOON_SECS: u64 = 15 * 60;

/// An automatic install, its watch and a way back take up to this long, so
/// none starts this close to the next day's vote (midnight UTC).
pub const RESTART_SOON_SECS: u64 = 45 * 60;

/// ... and until this long into the day, while this computer's vote has not
/// gone out.
pub const VOTE_DAY_SECS: u64 = 2 * 60 * 60;

/// What an automatic install waiting for the day's vote says.
pub const VOTE_WAIT: &str = "It installs once the day's vote is sent.";

/// "Is now a safe gap?": whether restarting this validator now costs it a
/// duty, from its own status. The updater asks before it installs (D: one
/// hook, so a release with more duties answers here without a change to the
/// updater).
///
/// In this release the only duty is the day's vote: wait while the next
/// day's vote starts within [`VOTE_SOON_SECS`], or while the day is less
/// than [`VOTE_DAY_SECS`] old and this computer's vote is not out. A
/// computer that isn't a signer, or whose signing is paused, has no duty.
pub fn restart_gap(s: &crate::status::StatusSnapshot) -> service_sm::auto::Gap {
    restart_gap_with(s, false)
}

/// [`restart_gap`], knowing whether the chain stopped here as this release
/// is too old to follow it (`release_too_old`, `chain_engine`'s stop). Safe
/// at once, whatever the hour, once the update comes first: past the list's
/// deadline for a version below its `min_supported` ([`deadline_passed`]),
/// past this release's fork horizon (it makes no daily signatures), or
/// while the chain stopped as it is too old. Then an update installs at
/// once instead of after the vote (0.31.1). The list's deadline stops
/// nothing; the release keeps signing until the update is in.
pub fn restart_gap_with(s: &crate::status::StatusSnapshot, release_too_old: bool) -> service_sm::auto::Gap {
    use service_sm::auto::Gap;
    if s.signing_paused || s.role != crate::status::ROLE_SIGNER {
        return Gap::Safe;
    }
    let too_old = release_too_old || s.update.as_ref().is_some_and(|u| u.release_too_old);
    if too_old || deadline_passed(s) || s.update_by_unix.is_some_and(|h| s.now_unix >= h) {
        return Gap::Safe;
    }
    let today = u64::from(s.today);
    let next = (today + 1) * 86_400;
    if next.saturating_sub(s.now_unix) <= RESTART_SOON_SECS {
        return Gap::Wait(VOTE_WAIT.into());
    }
    if s.now_unix < today * 86_400 + VOTE_DAY_SECS && !vote_out(s, s.today) {
        return Gap::Wait(VOTE_WAIT.into());
    }
    Gap::Safe
}

/// Whether the held list's deadline for this build has passed: a version
/// below its `min_supported` (`UpdateView::deadline_unix`, set on mainnet
/// only), past which the update comes first.
pub fn deadline_passed(s: &crate::status::StatusSnapshot) -> bool {
    s.update.as_ref().and_then(|u| u.deadline_unix).is_some_and(|d| s.now_unix >= d)
}

/// Whether the vote of `day` is out for this computer: every one of its
/// keys in the day's record sent its vote or was passed over, or the day
/// went on without one (past SIGNED and none of its keys in it). No record
/// of the day yet: not out. The app's `update::vote_out`, on the typed
/// status.
pub fn vote_out(s: &crate::status::StatusSnapshot, day: u32) -> bool {
    use crate::status::Outcome;
    use crate::types::CycleState;
    let Some(rec) = s.cycles.iter().find(|c| c.day == day) else { return false };
    let mine: Vec<&str> = s.keys.iter().map(|k| k.key.key_id.as_str()).collect();
    let outcomes: Vec<_> = rec.keys.iter().filter(|k| mine.contains(&k.key_id.as_str())).collect();
    if outcomes.is_empty() {
        return !matches!(
            rec.state,
            CycleState::Open | CycleState::Closed | CycleState::Computing | CycleState::Signed
        );
    }
    outcomes.iter().all(|k| k.published_unix.is_some() || k.outcome == Outcome::NotSigned)
}

/// How the updater's probation tells apart why a key didn't sign
/// (`service_sm::auto::Miss`), for every code the node records
/// ([`crate::types::Reason`]). The release's own are the two TDH programs'
/// different results (`DUAL_RUN_MISMATCH`), a result that didn't match its
/// input (`INPUT_INVALID`, once a result was computed) and the signing
/// record's refusal (`SIGNER_STATE`). A code this release doesn't know is
/// never the release's.
pub fn miss_of(code: &str) -> service_sm::auto::Miss {
    use crate::types::Reason;
    use protocol::messages::NotSignedReason as N;
    use service_sm::auto::Miss;
    match Reason::of_code(code) {
        Some(Reason::P53(r)) => match r {
            N::DualRunMismatch => Miss::Mismatch,
            N::InputInvalid => Miss::Invalid,
            N::SignerState => Miss::Signer,
            N::NotGranted | N::Excluded => Miss::NotGranted,
            // Ethereum, its servers and the clock.
            N::WaitingFinality | N::WaitingSource | N::UnknownFormat | N::ReadsMissing | N::Clock => Miss::Other,
        },
        Some(Reason::Paused) => Miss::Paused,
        Some(Reason::BeforeGrant) => Miss::NotGranted,
        Some(Reason::WindowClosed | Reason::Behind) => Miss::Missed,
        // Days it never could have signed, a developer setting, missing
        // weights, a key that signs on another computer.
        Some(
            Reason::BeforeStart
            | Reason::BeforeHistory
            | Reason::Unchecked
            | Reason::WaitingWeights
            | Reason::KeyElsewhere,
        )
        | None => Miss::Other,
    }
}

/// One cycle's record (`StatusSnapshot::cycles`) as the updater's probation
/// judges it: `paused`, the holder paused signing; `mine`, this computer's
/// keys when the status lists them, the only ones that count;
/// `signer_refused`, the node raised its signing record's refusal of the
/// day for good ([`signer_refused`]). A certificate counts as agreed when
/// this node checked it and more than two thirds of the weight signed it,
/// as P53 §9.2 counts Strong.
pub fn vote_of(
    r: &crate::status::CycleRecord,
    paused: bool,
    mine: Option<&[String]>,
    signer_refused: bool,
) -> service_sm::auto::Vote {
    use crate::status::Outcome;
    use service_sm::auto::{KeyVote, Miss, Vote};
    let keys = r
        .keys
        .iter()
        .filter(|k| mine.is_none_or(|m| m.contains(&k.key_id)))
        .map(|k| match k.outcome {
            Outcome::Signed => {
                KeyVote::Signed { published: k.published_unix.is_some(), in_certificate: k.in_certificate }
            }
            Outcome::NotSigned => KeyVote::NotSigned(k.reason.as_deref().map_or(Miss::Other, miss_of)),
            Outcome::Pending | Outcome::Unknown => KeyVote::Pending,
        })
        .collect();
    let strong = |c: &crate::status::CertificateView| 3 * u128::from(c.signed_weight) > 2 * u128::from(c.w);
    let agreed = r
        .certificate
        .iter()
        .chain(&r.other_roots)
        .filter(|c| c.cycle_day == r.day && c.reported_by == 0 && strong(c))
        .map(|c| c.cycle_root.clone())
        .collect();
    Vote {
        day: r.day,
        closes: r.window.closes,
        final_at: r.window.final_at,
        input: r.finalized_unix.is_some(),
        computed_at: r.computed_unix,
        root: r.cycle_root.clone(),
        not_signed: r.not_signed.as_deref().map(miss_of),
        keys,
        paused,
        agreed,
        signer_refused,
        compute_failed: r.compute_failed_unix.is_some(),
    }
}

/// Whether an alert is the node's signing record refusing a day for good:
/// `SIGNER_STATE` at the first level, raised for a second result for the
/// day or a key the record doesn't know. A record that was busy, missing,
/// unreadable or couldn't be written (a full disk) is tried again, and its
/// alert is at the second level.
pub fn signer_refused(code: &str, level: crate::types::AlertLevel) -> bool {
    code == crate::types::reason_code(protocol::messages::NotSignedReason::SignerState)
        && level == crate::types::AlertLevel::AL1
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every code the node records, sorted for the probation: the
    /// release's own, the holder's, and the rest.
    #[test]
    fn each_reason_code_is_the_releases_or_not() {
        use crate::types::{reason_code, Reason};
        use protocol::messages::NotSignedReason;
        use service_sm::auto::Miss;
        let all: Vec<&str> = (1..=10u8)
            .filter_map(NotSignedReason::from_code)
            .map(reason_code)
            .chain(Reason::LOCAL.iter().map(|r| r.code()))
            .collect();
        assert_eq!(all.len(), 19, "{all:?}");
        let sorted: Vec<(&str, Miss)> = all.iter().map(|c| (*c, miss_of(c))).collect();
        let own: Vec<&str> = sorted
            .iter()
            .filter(|(_, m)| matches!(m, Miss::Mismatch | Miss::Invalid | Miss::Signer))
            .map(|x| x.0)
            .collect();
        assert_eq!(own, ["INPUT_INVALID", "DUAL_RUN_MISMATCH", "SIGNER_STATE"]);
        for (code, m) in [
            ("PAUSED", Miss::Paused),
            ("NOT_GRANTED", Miss::NotGranted),
            ("BEFORE_GRANT", Miss::NotGranted),
            ("EXCLUDED", Miss::NotGranted),
            ("WINDOW_CLOSED", Miss::Missed),
            ("BEHIND", Miss::Missed),
            ("CLOCK", Miss::Other),
            ("BEFORE_HISTORY", Miss::Other),
            ("KEY_ELSEWHERE", Miss::Other),
            ("WAITING_FINALITY", Miss::Other),
            ("A_CODE_FROM_LATER", Miss::Other),
        ] {
            assert_eq!(miss_of(code), m, "{code}");
        }
    }

    /// A cycle's record as the probation reads it: only this computer's
    /// keys, each as it did; the roots this node checked at more than two
    /// thirds.
    #[test]
    fn a_cycle_record_reads_as_the_probations_vote() {
        use crate::status::{CycleRecord, KeyOutcome, Outcome, WindowView};
        use service_sm::auto::{KeyVote, Miss};
        let window = WindowView { opens: 0, closes: 68_400, final_at: 70_200, frozen_at: 604_800, late: false };
        let mut r = CycleRecord::new(0, crate::types::CycleState::Signed, window, 1);
        let key = |id: &str, outcome: Outcome, reason: Option<&str>, out: bool| KeyOutcome {
            key_id: id.into(),
            outcome,
            reason: reason.map(Into::into),
            signed_unix: None,
            published_unix: out.then_some(1),
            grant_hash: None,
            in_certificate: out,
        };
        r.keys = vec![
            key("a", Outcome::Signed, None, true),
            key("b", Outcome::NotSigned, Some("SIGNER_STATE"), false),
            key("c", Outcome::Unknown, None, false),
            key("gone", Outcome::Signed, None, false),
        ];
        r.not_signed = Some("DUAL_RUN_MISMATCH".into());
        let cert = |root: &str, signed: u64, reported_by: u32| {
            serde_json::from_value::<crate::status::CertificateView>(serde_json::json!({
                "cycle_day": 0, "cycle_root": root, "level": "x", "signed_weight": signed, "w": 300,
                "weight_own_node": 0, "weight_verified": 0, "raw_signed_tdh": 0, "raw_registered_tdh": 0,
                "network_tdh": 0, "signing_accounts": 1, "roster_count": 1, "roster_root": "0x", "weight_basis": "0x",
                "flags": [], "excluded_accounts": 0, "verified_here": true, "ours": false, "reported_by": reported_by
            }))
            .unwrap()
        };
        // 200 of 300 is two thirds, not more; a certificate peers report
        // and this node couldn't check never counts.
        r.certificate = Some(cert("0xr", 201, 0));
        r.other_roots = vec![cert("0xs", 200, 0), cert("0xt", 300, 2)];
        let mine = ["a".to_string(), "b".into(), "c".into()];
        let v = vote_of(&r, false, Some(&mine), false);
        assert_eq!(
            v.keys,
            vec![
                KeyVote::Signed { published: true, in_certificate: true },
                KeyVote::NotSigned(Miss::Signer),
                KeyVote::Pending
            ]
        );
        assert_eq!(v.agreed, vec!["0xr".to_string()]);
        assert_eq!(
            (v.not_signed, v.input, v.computed_at, v.closes, v.final_at),
            (Some(Miss::Mismatch), false, None, 68_400, 70_200)
        );
        r.finalized_unix = Some(900);
        assert!(vote_of(&r, true, None, false).input && vote_of(&r, true, None, false).paused);
        assert_eq!(vote_of(&r, false, None, false).keys.len(), 4, "no key list: every key the record names");
        assert!(vote_of(&r, false, None, true).signer_refused);
        assert!(!vote_of(&r, false, None, false).compute_failed);
        r.compute_failed_unix = Some(1_000);
        assert!(vote_of(&r, false, None, false).compute_failed, "the computation's own no-result");
        use crate::types::AlertLevel;
        assert!(signer_refused("SIGNER_STATE", AlertLevel::AL1));
        assert!(!signer_refused("SIGNER_STATE", AlertLevel::AL2), "tried again: a full disk");
        assert!(!signer_refused("KEY_ELSEWHERE", AlertLevel::AL1));
    }

    fn f(name: &str) -> UpdateFile {
        UpdateFile { name: name.into(), size: 10, sha256: "a".repeat(64) }
    }

    /// rc.9's files, as its SHA256SUMS lists them.
    fn rc9() -> Vec<UpdateFile> {
        [
            "6529-Validator-0.1.0-x64.msi",
            "6529-Validator-0.1.0-x86_64.AppImage",
            "6529-Validator-0.1.0.dmg",
            "6529-Validator-Setup-0.1.0-x64.exe",
            "6529-validator_0.1.0_amd64.deb",
            "6529-validator_0.1.0_arm64.deb",
            "lyrebird-0.9.0-source.tar.gz",
            "release.json",
            "validator-0.1.0-aarch64-apple-darwin.tar.gz",
            "validator-0.1.0-aarch64-unknown-linux-gnu.tar.gz",
            "validator-0.1.0-x86_64-apple-darwin.tar.gz",
            "validator-0.1.0-x86_64-pc-windows-msvc.zip",
            "validator-0.1.0-x86_64-unknown-linux-gnu.tar.gz",
        ]
        .iter()
        .map(|n| f(n))
        .collect()
    }

    #[test]
    fn each_install_takes_its_one_file_of_rc9() {
        let files = rc9();
        let pick = |i: Install| i.pick(&files).map(|f| f.name.as_str());
        assert_eq!(pick(Install::Windows), Some("6529-Validator-Setup-0.1.0-x64.exe"));
        assert_eq!(pick(Install::MacApp), Some("6529-Validator-0.1.0.dmg"));
        assert_eq!(pick(Install::AppImage), Some("6529-Validator-0.1.0-x86_64.AppImage"));
        assert_eq!(pick(Install::Deb(DebArch::Amd64)), Some("6529-validator_0.1.0_amd64.deb"));
        assert_eq!(pick(Install::Deb(DebArch::Arm64)), Some("6529-validator_0.1.0_arm64.deb"));
    }

    #[test]
    fn the_full_version_in_the_names_still_matches() {
        let files = vec![
            f("6529-Validator-Setup-0.1.0-rc.11-x64.exe"),
            f("6529-Validator-0.1.0-rc.11.dmg"),
            f("6529-validator_0.1.0~rc.11_amd64.deb"),
            f("6529-validator_0.1.0-rc.11_amd64.deb"),
        ];
        assert_eq!(Install::Windows.pick(&files).unwrap().name, "6529-Validator-Setup-0.1.0-rc.11-x64.exe");
        assert_eq!(Install::MacApp.pick(&files).unwrap().name, "6529-Validator-0.1.0-rc.11.dmg");
        // "~" is not a name this module writes: only the other one matches.
        assert_eq!(Install::Deb(DebArch::Amd64).pick(&files).unwrap().name, "6529-validator_0.1.0-rc.11_amd64.deb");
    }

    #[test]
    fn none_or_two_of_a_kind_is_by_hand() {
        assert_eq!(Install::Windows.pick(&[f("6529-Validator-0.1.0-x64.msi")]), None);
        let two = [f("6529-Validator-Setup-0.1.0-x64.exe"), f("6529-Validator-Setup-0.1.1-x64.exe")];
        assert_eq!(Install::Windows.pick(&two), None);
        // A file the list gives no size or a bad SHA-256 is not taken.
        let empty = UpdateFile { size: 0, ..f("6529-Validator-0.1.0.dmg") };
        assert_eq!(Install::MacApp.pick(&[empty]), None);
        let upper = UpdateFile { sha256: "A".repeat(64), ..f("6529-Validator-0.1.0.dmg") };
        assert_eq!(Install::MacApp.pick(&[upper]), None);
        // Folders, dots first, spaces: never.
        for bad in [
            "../6529-Validator-0.1.0.dmg",
            "a/6529-Validator-0.1.0.dmg",
            ".6529-Validator-.dmg",
            "6529-Validator- x.dmg",
        ] {
            assert!(!Install::MacApp.takes(bad), "{bad}");
        }
    }

    #[test]
    fn where_the_program_is_says_how_it_updates() {
        let of = |os: &str, arch: &str, p: &str| Install::of(os, arch, Path::new(p));
        assert_eq!(of("windows", "x86_64", r"C:\Program Files\6529 Validator\validator.exe"), Some(Install::Windows));
        assert_eq!(of("windows", "x86_64", r"D:\Apps\6529 VALIDATOR\Validator.EXE"), Some(Install::Windows));
        assert_eq!(of("windows", "x86_64", r"C:\Users\a\Downloads\validator-0.1.0\validator.exe"), None);
        assert_eq!(
            of("macos", "aarch64", "/Applications/6529 Validator.app/Contents/Resources/validator"),
            Some(Install::MacApp)
        );
        assert_eq!(
            of("macos", "x86_64", "/Users/a/Applications/6529 Validator.app/Contents/Resources/validator"),
            Some(Install::MacApp)
        );
        // The system service set up in Terminal (B81) updates by hand.
        assert_eq!(of("macos", "aarch64", "/usr/local/6529-validator/validator"), None);
        assert_eq!(of("linux", "x86_64", "/usr/lib/6529-validator/validator"), Some(Install::Deb(DebArch::Amd64)));
        assert_eq!(of("linux", "aarch64", "/usr/lib/6529-validator/validator"), Some(Install::Deb(DebArch::Arm64)));
        assert_eq!(of("linux", "riscv64", "/usr/lib/6529-validator/validator"), None);
        // The AppImage's mount, an unpacked archive.
        assert_eq!(of("linux", "x86_64", "/tmp/.mount_6529-V/usr/bin/validator"), None);
        assert_eq!(of("linux", "x86_64", "/home/a/validator"), None);
        assert_eq!(of("freebsd", "x86_64", "/usr/lib/6529-validator/validator"), None);
        assert!(Install::MacApp.goes_back());
        assert_eq!(Install::Windows.goes_back(), GO_BACK_WINDOWS);
        // rc.27's numbers: Windows Installer puts no 0.1.0 candidate over
        // 0.27.0, so the page's Go back waits there, with the reason.
        assert_eq!(
            Install::Windows.go_back_blocked("0.1.0-rc.26", "0.27.0").as_deref(),
            Some(
                "Windows can't install 0.1.0-rc.26 over 0.27.0, which has a higher version number. To go back by \
                 hand, turn off Settings › About › Install updates automatically first, or they install 0.27.0 \
                 again. Then uninstall 0.27.0 as administrator and run 0.1.0-rc.26's Setup.exe from 6529.io/validator, \
                 or from the app's update\\previous folder if the app installed it."
            )
        );
        // Candidates of one version number replace each other; from 0.27.0
        // every release has its own number, so each Go back waits.
        assert_eq!(Install::Windows.go_back_blocked("0.1.0-rc.25", "0.1.0-rc.26"), None);
        assert!(Install::Windows.go_back_blocked("0.27.0", "0.28.0").is_some());
        assert!(Install::Windows.go_back_blocked("0.27.0", "0.27.1").is_some());
        assert_eq!(Install::MacApp.go_back_blocked("0.1.0-rc.26", "0.27.0"), None);
        assert_eq!(Install::Deb(DebArch::Amd64).go_back_blocked("0.1.0-rc.26", "0.27.0"), None);
        assert!(!Install::Deb(DebArch::Amd64).goes_back());
        assert_eq!(Install::Windows.word(), "windows");
        assert_eq!(Install::MacApp.word(), "mac");
        assert_eq!(Install::Deb(DebArch::Arm64).word(), "deb");
    }

    #[test]
    fn windows_installer_never_goes_back_to_a_lower_version_number() {
        assert!(installs_over("0.1.0-rc.14", "0.1.0-rc.15"), "0.1.0 candidates replace each other");
        assert!(installs_over("0.1.0-rc.15", "0.1.0-rc.14"));
        assert!(!installs_over("0.1.0-rc.26", "0.27.0"));
        assert!(!installs_over("0.1.0", "0.1.1"));
        assert!(!installs_over("0.1.9-rc.2", "0.2.0"));
        assert!(installs_over("1.0.0", "0.9.9"));
        assert!(installs_over("x", "0.1.0"), "left to Windows Installer");
        assert_eq!(version_number("0.1.0-rc.15+build.7"), Some([0, 1, 0]));
        assert_eq!(version_number("0.1"), None);
        assert_eq!(version_number("0.1.0.4"), None);
    }

    #[test]
    fn a_file_comes_from_beside_the_list() {
        assert_eq!(
            file_url("https://6529.io/validator/releases.json", "0.1.0-rc.11", "6529-Validator-0.1.0.dmg").as_deref(),
            Some("https://6529.io/validator/download/0.1.0-rc.11/6529-Validator-0.1.0.dmg")
        );
        assert_eq!(
            file_url("https://mirror.example/v/releases.json", "0.1.1", "a.exe").as_deref(),
            Some("https://mirror.example/v/download/0.1.1/a.exe")
        );
        assert_eq!(file_url("https://6529.io/validator/releases.json", "0.1.0/../x", "a.dmg"), None);
        assert_eq!(file_url("https://6529.io/validator/releases.json", "0.1.0", "a b.dmg"), None);
        assert_eq!(file_url("releases.json", "0.1.0", "a.dmg"), None);
    }

    #[test]
    fn go_back_never_goes_below_the_chain_of_the_day() {
        assert_eq!(chain_floor(keys::provisional::FIRST_SIGNED_DAY_2 - 1), None);
        assert_eq!(chain_floor(keys::provisional::FIRST_SIGNED_DAY_2), Some("0.1.0-rc.9"));
        assert_eq!(chain_floor(releases::TDH_DAYS_FROM_DAY - 1), Some("0.1.0-rc.9"));
        assert_eq!(chain_floor(releases::TDH_AGREE_FROM_DAY - 1), Some("0.1.0-rc.21"), "from the switch to TDH days");
        assert_eq!(chain_floor(releases::TDH_AGREE_FROM_DAY), Some("0.1.0-rc.25"), "from rule version 5");
        assert_eq!(chain_floor(releases::RULE_19_FROM_DAY - 1), Some("0.1.0-rc.25"));
        assert_eq!(chain_floor(releases::RULE_19_FROM_DAY), Some("0.31.18"));
        assert_eq!(chain_floor(releases::RULE_20_FROM_DAY - 1), Some("0.31.18"));
        assert_eq!(chain_floor(releases::RULE_20_FROM_DAY), Some("0.31.21"));
        assert_eq!(chain_floor(releases::RULE_21_FROM_DAY - 1), Some("0.31.21"));
        assert_eq!(chain_floor(releases::RULE_21_FROM_DAY), Some("0.31.22"));
        assert_eq!(chain_floor(30_000), Some("0.31.22"));
    }

    #[test]
    fn a_ready_record_is_checked_when_read() {
        let r = Ready {
            format: READY_FORMAT,
            version: "0.1.0-rc.11".into(),
            name: "6529-Validator-0.1.0.dmg".into(),
            size: 88_958_448,
            sha256: "a".repeat(64),
            from: "0.1.0-rc.10".into(),
            previous: None,
            install: "mac".into(),
            checked_unix: 1_794_000_000,
        };
        let bytes = serde_json::to_vec(&r).unwrap();
        assert_eq!(Ready::parse(&bytes).unwrap(), r);
        let bad = |r: Ready| Ready::parse(&serde_json::to_vec(&r).unwrap()).is_err();
        assert!(bad(Ready { format: 2, ..r.clone() }));
        assert!(bad(Ready { name: "../x.dmg".into(), ..r.clone() }));
        assert!(bad(Ready { sha256: "z".repeat(64), ..r.clone() }));
        assert!(bad(Ready { size: 0, ..r.clone() }));
        assert!(Ready::parse(b"{}").is_err());
        let p = Previous {
            format: READY_FORMAT,
            version: "0.1.0-rc.10".into(),
            file: f("6529-Validator-Setup-0.1.0-x64.exe"),
        };
        assert_eq!(Previous::parse(&serde_json::to_vec(&p).unwrap()).unwrap(), p);
        let bad = Previous { file: UpdateFile { name: "..\\x.exe".into(), ..p.file.clone() }, ..p.clone() };
        assert!(Previous::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
        assert_eq!(dir(Path::new("/d")), Path::new("/d").join("run").join("update"));
    }

    #[test]
    fn the_updaters_folder_is_outside_the_nodes() {
        let (pd, home) = (Path::new(r"C:\ProgramData"), Path::new("/Users/a"));
        let at = |i| updater_dir(i, Some(pd), Some(home));
        assert_eq!(at(Install::Windows), Some(pd.join("6529-validator-updater")));
        assert_eq!(at(Install::Deb(DebArch::Arm64)), Some(PathBuf::from("/var/lib/6529-validator-updater")));
        assert_eq!(
            at(Install::MacApp),
            Some(home.join("Library").join("Application Support").join("6529 Validator").join("updater"))
        );
        assert_eq!(updater_dir(Install::Windows, None, None), None);
    }

    #[test]
    fn the_updaters_files_are_checked_when_read() {
        use service_sm::auto::{Outcome, Shown};
        let s = UpdaterStatus {
            format: UPDATER_FORMAT,
            updater: "0.1.0-rc.14".into(),
            ran_unix: 1_794_000_000,
            shown: Shown::Ready,
            waiting_for: Some(VOTE_WAIT.into()),
            blocked: None,
            refused: None,
            back_ready: None,
            back_waits: None,
            checking: None,
            skipped: None,
            skipped_for: None,
        };
        let json = serde_json::to_vec(&s).unwrap();
        assert!(String::from_utf8_lossy(&json).contains("\"shown\":\"READY\""));
        // rc.26's skipped line: absent when none, so an older node reads
        // the file as before; a status without it reads as none.
        assert!(!String::from_utf8_lossy(&json).contains("skipped"));
        assert_eq!(UpdaterStatus::parse(&json).unwrap(), s);
        let skipped = UpdaterStatus {
            skipped: Some("0.1.0-rc.15 is listed as unsafe.".into()),
            skipped_for: Some("0.1.0-rc.15".into()),
            ..s.clone()
        };
        assert_eq!(UpdaterStatus::parse(&serde_json::to_vec(&skipped).unwrap()).unwrap(), skipped);
        // A skip that isn't a plain line, or names no release, goes alone.
        for odd in [
            UpdaterStatus { skipped: Some("a\nb".into()), ..skipped.clone() },
            UpdaterStatus { skipped: Some("x".repeat(401)), ..skipped.clone() },
            UpdaterStatus { skipped_for: Some("../x".into()), ..skipped.clone() },
        ] {
            assert_eq!(UpdaterStatus::parse(&serde_json::to_vec(&odd).unwrap()).unwrap(), s, "{odd:?}");
        }
        let bad = |s: UpdaterStatus| UpdaterStatus::parse(&serde_json::to_vec(&s).unwrap()).is_err();
        assert!(bad(UpdaterStatus { format: 2, ..s.clone() }));
        assert!(bad(UpdaterStatus { waiting_for: Some("a\u{1b}[2Jb".into()), ..s.clone() }));
        assert!(bad(UpdaterStatus { blocked: Some("x".repeat(401)), ..s.clone() }));
        let checking = |v: &str| Some(service_sm::auto::Checking { version: v.into(), at_unix: 1 });
        assert!(bad(UpdaterStatus { checking: checking("../x"), ..s.clone() }));
        let on = UpdaterStatus { checking: checking("0.1.0-rc.15"), ..s.clone() };
        assert_eq!(UpdaterStatus::parse(&serde_json::to_vec(&on).unwrap()).unwrap(), on);
        // The Go back the updater holds: a release name, and a plain line.
        let waits = |to: &str, line: &str| Some(BackWaits { to: to.into(), line: line.into() });
        let held = UpdaterStatus {
            back_ready: Some("0.1.0-rc.26".into()),
            back_waits: waits("0.1.0-rc.26", "Go back opens once 6529 publishes a newer release list."),
            ..s.clone()
        };
        assert_eq!(UpdaterStatus::parse(&serde_json::to_vec(&held).unwrap()).unwrap(), held);
        assert!(bad(UpdaterStatus { back_ready: Some("..\\x".into()), ..s.clone() }));
        assert!(bad(UpdaterStatus { back_waits: waits("0.1.0 rc", "Go back opens."), ..s.clone() }));
        assert!(bad(UpdaterStatus { back_waits: waits("0.1.0-rc.26", "a\u{1b}[2Jb"), ..s.clone() }));
        assert!(bad(UpdaterStatus { back_waits: waits("0.1.0-rc.26", ""), ..s.clone() }));
        let r = UpdaterResult {
            format: UPDATER_FORMAT,
            outcome: Outcome::RolledBack,
            from: "0.1.0-rc.14".into(),
            to: "0.1.0-rc.15".into(),
            at_unix: 1,
            line: service_sm::auto::rolled_back_line("0.1.0-rc.14", "0.1.0-rc.15"),
            asked: false,
        };
        let json = serde_json::to_vec(&r).unwrap();
        assert!(String::from_utf8_lossy(&json).contains("\"outcome\":\"ROLLED_BACK\""));
        assert_eq!(UpdaterResult::parse(&json).unwrap(), r);
        assert!(UpdaterResult::parse(&serde_json::to_vec(&UpdaterResult { to: "../x".into(), ..r.clone() }).unwrap())
            .is_err());
        assert!(
            UpdaterResult::parse(&serde_json::to_vec(&UpdaterResult { line: String::new(), ..r }).unwrap()).is_err()
        );
    }

    /// A signer with key 0x01 at `now`, with a record of `today` in `state`
    /// in which its key `published` or not.
    fn signer(now: u64, state: crate::types::CycleState, published: Option<bool>) -> crate::status::StatusSnapshot {
        let mut s: crate::status::StatusSnapshot =
            serde_json::from_str(include_str!("../tests/diagnose_status.json")).unwrap();
        s.now_unix = now;
        s.today = u32::try_from(now / 86_400).unwrap();
        s.role = crate::status::ROLE_SIGNER.into();
        s.signing_paused = false;
        s.keys = vec![serde_json::from_value(serde_json::json!({
            "key": { "key_id": "0x01", "pubkey": "0x", "created_unix": 0 }, "streak_days": 0
        }))
        .unwrap()];
        let w =
            crate::status::WindowView { opens: 0, closes: 68_400, final_at: 70_200, frozen_at: 604_800, late: false };
        let mut rec = crate::status::CycleRecord::new(s.today, state, w, now);
        if let Some(p) = published {
            rec.keys = vec![serde_json::from_value(serde_json::json!({
                "key_id": "0x01", "outcome": if p { "SIGNED" } else { "PENDING" },
                "published_unix": if p { Some(now) } else { None }, "in_certificate": false
            }))
            .unwrap()];
        }
        s.cycles = vec![rec];
        s
    }

    #[test]
    fn the_only_duty_of_this_release_is_the_days_vote() {
        use crate::types::CycleState as C;
        use service_sm::auto::Gap;
        let day = 20_770 * 86_400;
        let wait = Gap::Wait(VOTE_WAIT.into());
        // An hour into the day, the vote not out yet: wait.
        assert_eq!(restart_gap(&signer(day + 3_600, C::Computing, Some(false))), wait);
        // ... sent: safe.
        assert_eq!(restart_gap(&signer(day + 3_600, C::Signed, Some(true))), Gap::Safe);
        // No record of the day yet: not out.
        let mut s = signer(day + 600, C::Open, None);
        s.cycles.clear();
        assert_eq!(restart_gap(&s), wait);
        // Past the first two hours: safe whatever happened.
        assert_eq!(restart_gap(&signer(day + VOTE_DAY_SECS, C::Computing, Some(false))), Gap::Safe);
        // The last 45 minutes before midnight: the next vote is near (an
        // install, its watch and a way back fit before it).
        assert_eq!(restart_gap(&signer(day + 86_400 - RESTART_SOON_SECS, C::Certified, Some(true))), wait);
        assert_eq!(restart_gap(&signer(day + 86_400 - RESTART_SOON_SECS - 1, C::Certified, Some(true))), Gap::Safe);
        // The day went on without this computer's key: out.
        assert_eq!(restart_gap(&signer(day + 3_600, C::Certified, None)), Gap::Safe);
        // Paused, or not a signer: no duty.
        let mut paused = signer(day + 3_600, C::Computing, Some(false));
        paused.signing_paused = true;
        assert_eq!(restart_gap(&paused), Gap::Safe);
        let mut watcher = signer(day + 3_600, C::Computing, Some(false));
        watcher.role = crate::status::ROLE_WATCHER.into();
        assert_eq!(restart_gap(&watcher), Gap::Safe);
    }

    /// 0.31.1: once the update comes first, it installs at once, whatever
    /// the hour: past the list's deadline for a
    /// version below its `min_supported`, past its fork horizon, or while
    /// the chain stopped as it is too old to follow. Before the deadline,
    /// the vote's wait as before.
    #[test]
    fn an_overdue_release_has_no_vote_to_wait_for() {
        use crate::types::CycleState as C;
        use service_sm::auto::Gap;
        let day = 20_788 * 86_400;
        let wait = Gap::Wait(VOTE_WAIT.into());
        let with_deadline = |now: u64, deadline: u64| {
            let mut s = signer(now, C::Computing, Some(false));
            s.update = Some(crate::status::UpdateView { deadline_unix: Some(deadline), ..Default::default() });
            s
        };
        // The vote under way, the deadline at midnight: passed, safe.
        let s = with_deadline(day + 600, day);
        assert!(deadline_passed(&s));
        assert_eq!((restart_gap(&s), restart_gap_with(&s, false)), (Gap::Safe, Gap::Safe));
        // And 15 minutes before the next day's vote, past it too.
        assert_eq!(restart_gap(&with_deadline(day + 86_400 - VOTE_SOON_SECS, day)), Gap::Safe);
        // The deadline still to come: the wait as before.
        let s = with_deadline(day + 600, day + 86_400);
        assert!(!deadline_passed(&s));
        assert_eq!(restart_gap(&s), wait);
        // The chain stopped as this release is too old: safe at once,
        // whether the node says so or the release check's view does.
        let s = signer(day + 600, C::Computing, Some(false));
        assert_eq!((restart_gap_with(&s, false), restart_gap_with(&s, true)), (wait.clone(), Gap::Safe));
        let mut s = signer(day + 600, C::Computing, Some(false));
        s.update = Some(crate::status::UpdateView { release_too_old: true, ..Default::default() });
        assert_eq!((restart_gap(&s), restart_gap_with(&s, false)), (Gap::Safe, Gap::Safe));
        // Past the fork horizon it makes no daily signatures: safe.
        let mut s = signer(day + 600, C::Computing, Some(false));
        s.update_by_unix = Some(day);
        assert_eq!(restart_gap(&s), Gap::Safe);
        s.update_by_unix = Some(day + 86_400);
        assert_eq!(restart_gap(&s), wait);
    }
}
