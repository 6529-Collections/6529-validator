//! "Update now"'s install (`docs/releases-feed.md`, section 8; node-api's
//! `install`): the validator downloaded the newest release's file for this
//! computer and checked it against 6529's signed release list; the app
//! installs it when the holder presses Install, and only then.
//!
//! Before anything runs, the app checks for itself ([`Checks`]):
//!
//! - 6529's signed list, which it verifies with the keys built into this
//!   release, never older than the list it checked before ([`crate::list`]):
//!   the validator's record (`run/update/ready.json`) must name the file
//!   the list gives for the newest release on this computer. The
//!   validator's record and status alone are its word, and every release
//!   6529 signed passes the system's signature check, an old one too;
//! - its own copy's size and SHA-256, against the list's;
//! - the operating system's signature: on Windows, Authenticode valid and
//!   signed by [`SIGNER`] (`sys::authenticode_signer`); on macOS, the disk
//!   image notarized (its stapled ticket), and the app in it signed with
//!   the same Developer ID team as this app and named [`MAC_BUNDLE_ID`];
//! - on macOS, the app in it is the release the list names: the keccak-256
//!   of its sealed release.json is that release's software ID
//!   ([`check_staged`], `sys::install_dmg`).
//!
//! Then: Windows opens the signed Setup.exe (Windows asks for an
//! administrator, the installer stops the service and this app, installs,
//! starts the service, and its Launch opens the new app). macOS stops the
//! validator's LaunchAgent, moves this app aside, moves the new one into
//! its place and opens it; the new app starts the validator on the new
//! program (B155, B156). The release before is kept for one press back
//! ([`Word::Rollback`]), which goes only where the verified list still
//! allows ([`Checks::way_back`]).
//!
//! The modules here are plain logic, tested on every platform; `sys` does
//! the system's part.

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The name on 6529's Authenticode and Developer ID signatures
/// (packaging/scripts/installers.py `MAKER`).
pub const SIGNER: &str = "6529 Collection LLC";

/// The Mac app's bundle identifier (packaging/macos/Info.plist).
pub const MAC_BUNDLE_ID: &str = "io.6529.validator";

/// The app bundle's name in the disk image.
pub const MAC_BUNDLE: &str = "6529 Validator.app";

/// The app's program in its bundle's `Contents/MacOS`.
pub const MAC_PROGRAM: &str = "validator-app";

/// macOS: set while the app replaces itself, so its watch of the
/// validator's LaunchAgent (B155, B156) doesn't start it again from the
/// bundle being moved.
pub static SWAPPING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// How long "Install after today's vote" waits for the vote before it
/// stops waiting and asks again.
pub const AFTER_VOTE_LIMIT: Duration = Duration::from_secs(60 * 60);

/// "Install after today's vote" is offered from this long before the next
/// day's vote starts (midnight UTC).
pub const VOTE_SOON_SECS: u64 = 15 * 60;

/// ... and until this long into the day, while this computer's vote has
/// not gone out.
pub const VOTE_DAY_SECS: u64 = 2 * 60 * 60;

/// The validator's record of the file it checked (node-api's
/// `install::Ready`; a test reads node-api's own).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Ready {
    /// 1.
    pub format: u32,
    /// The release (`0.1.0-rc.11`).
    pub version: String,
    /// The file's name, in the record's folder.
    pub name: String,
    /// Bytes.
    pub size: u64,
    /// SHA-256, lowercase hex.
    pub sha256: String,
    /// The release that downloaded it.
    pub from: String,
    /// The same kind of file of `from`, as the list gives it.
    #[serde(default)]
    pub previous: Option<File>,
    /// `windows`, `mac` or `deb`.
    pub install: String,
}

/// A file as the release list gives it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct File {
    /// Its name.
    pub name: String,
    /// Bytes.
    pub size: u64,
    /// SHA-256, lowercase hex.
    pub sha256: String,
}

/// What Install says when the validator isn't answering: nothing is
/// installed without its word, and the download page still is a way to
/// update (the coordinator, for rc.13: a broken validator can still be fixed by
/// installing over it).
pub const NO_ANSWER: &str = "The validator isn't answering, so the app can't check this is the newest release. Nothing was installed. Download it from 6529.io/validator and install it over this one.";

/// The checked download must be the newest release the validator offers
/// now (`update.latest` while `update.newer`), and the validator must still
/// offer this very file (`update.download`, READY, the same SHA-256): it
/// stops offering a release its list marks unsafe or below its minimum.
/// With no status from the validator, nothing installs.
///
/// # Errors
///
/// In the page's words.
pub fn is_newest(ready: &Ready, status: Option<&Value>) -> Result<(), String> {
    let Some(u) = status.map(|s| &s["update"]) else { return Err(NO_ANSWER.into()) };
    let d = &u["download"];
    let offered = d["state"].as_str() == Some("READY")
        && d["version"].as_str() == Some(ready.version.as_str())
        && d["sha256"].as_str() == Some(ready.sha256.as_str());
    match (u["newer"].as_bool(), u["latest"].as_str()) {
        (Some(true), Some(latest)) if latest == ready.version && offered => Ok(()),
        (Some(true), Some(latest)) if latest == ready.version => Err(format!(
            "The validator no longer offers {latest} to install from here, so nothing was installed. The download page at 6529.io/validator has the release to install."
        )),
        (Some(true), Some(latest)) => Err(format!(
            "The download is {}, not {latest}, the newest release. Press Update now to download it again.",
            ready.version
        )),
        _ => Err(format!("{} isn't newer than this release any more, so nothing was installed.", ready.version)),
    }
}

/// Go back to `version` only while the validator says it may
/// (`update.go_back`: the signed list still names it, not unsafe, not below
/// its minimum, and it follows the chain of the day), when the app has its
/// status.
///
/// # Errors
///
/// In the page's words.
pub fn may_go_back(version: &str, status: Option<&Value>) -> Result<(), String> {
    // The node's reason Go back waits (UpdateView::go_back_blocked): a
    // release older than automatic updates refuses `[update] auto = false`
    // in config.toml and wouldn't start. The page shows the same words.
    if let Some(why) = status.and_then(|s| s["update"]["go_back_blocked"].as_str()) {
        return Err(why.to_string());
    }
    match status.map(|s| s["update"]["go_back"].as_str()) {
        None => {
            Err("The validator isn't answering, so it can't say whether going back is safe. Nothing changed.".into())
        }
        Some(Some(v)) if v == version => Ok(()),
        Some(_) => Err(format!(
            "6529's release list no longer allows going back to {version}, so nothing changed. Install the newest \
             release instead."
        )),
    }
}

/// Windows, across a version drop: the release the automatic updater goes
/// back to when the app asks (`update.go_back_by_updater`, its installers
/// held), if the validator says so and nothing stops it.
pub fn by_updater(status: Option<&Value>) -> Option<String> {
    let u = &status?["update"];
    let ready = u["go_back_by_updater"].as_bool() == Some(true) && u["go_back_blocked"].is_null();
    ready.then(|| u["go_back"].as_str().map(str::to_string)).flatten()
}

/// The page's words once the updater was asked to go back to `to`.
pub fn asked_back_words(to: &str) -> String {
    format!("The updater goes back to {to} at its next run, within 15 minutes.")
}

/// How Setup.exe ended when it didn't fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupEnd {
    /// 0: installed; the service runs the new release.
    Installed,
    /// 3010: Windows finishes it at the next restart. A program that held
    /// the old validator.exe open can leave it beside the new release.json
    /// until then, so the release before keeps running.
    Restart,
}

/// What the app does once an install (or Go back) has run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    /// Stays (Windows: the .msi closes it when it installs).
    Stay,
    /// Quits for the new app, which opens by itself (macOS).
    Quit,
    /// Stays, and the page says Windows must restart to finish ([`RESTART_WORDS`]).
    Restart,
    /// Stays: the automatic updater was asked to go back ([`by_updater`]),
    /// and does it at its next run ([`asked_back_words`]).
    Asked,
}

impl After {
    /// After Setup.exe ended as `end`.
    pub fn of(end: SetupEnd) -> After {
        match end {
            SetupEnd::Installed => After::Stay,
            SetupEnd::Restart => After::Restart,
        }
    }
}

/// The page's words after 3010.
pub const RESTART_WORDS: &str = "Restart Windows to finish the update. Until then the release before keeps running.";

/// Which press ran the installer, Install now or Go back: Setup.exe's
/// words ([`setup_result`]) name the button that tries again, and the page
/// draws them beside that button (`Told::error`, `Told::back_error`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Press {
    /// Install now, or the install after today's vote.
    Install,
    /// Go back.
    GoBack,
}

/// Setup.exe closed before it finished (1602) on Install now. node-ui's
/// updatenow.test.mjs reads this line here.
pub const CLOSED_ON_INSTALL: &str =
    "The installer was closed before it finished. Nothing changed. Press Install now to try again.";

/// Setup.exe closed before it finished (1602) on Go back. node-ui's
/// updatenow.test.mjs reads this line here.
pub const CLOSED_ON_GO_BACK: &str =
    "The installer was closed before it finished. Nothing changed. Press Go back to try again.";

/// What Setup.exe's exit code means after `press`, in the page's words:
/// `Ok` when it installed (0), or will once Windows restarts (3010).
///
/// # Errors
///
/// - 1602: closed before it finished; nothing changed, so the same button
///   is pressed again.
/// - 1618: another installation was running; nothing changed.
/// - 1603: it failed and rolled back to the release that was in place,
///   whose service can take a few minutes to start again (rc.10's .msi
///   starts it once nothing holds it); the app's own look at the service
///   picks it up. That is the release before after Install now, and this
///   release after Go back.
/// - Anything else: the installer's window said what happened.
pub fn setup_result(code: u32, press: Press) -> Result<SetupEnd, String> {
    match code {
        0 => Ok(SetupEnd::Installed),
        3010 | 0x8007_0BC2 => Ok(SetupEnd::Restart),
        // Windows' permission prompt answered No (Burn returns the error as
        // an HRESULT).
        1223 | 0x8007_04C7 => Err("Windows' permission prompt was closed, so nothing changed.".into()),
        1602 | 0x8007_0642 => Err(match press {
            Press::Install => CLOSED_ON_INSTALL.into(),
            Press::GoBack => CLOSED_ON_GO_BACK.into(),
        }),
        1618 | 0x8007_0652 => Err("Another installation was running, so this one didn't start. Nothing changed. Try again once it has finished."
            .into()),
        1603 | 0x8007_0643 => Err(match press {
            Press::Install => "The update didn't finish, and the release before is back. The validator starts again on \
                               it by itself, within a few minutes."
                .into(),
            Press::GoBack => "Going back didn't finish, and this release stays in place. The validator starts again on \
                              it by itself, within a few minutes."
                .into(),
        }),
        c => Err(format!("The installer stopped with code {c}. Its window said what happened.")),
    }
}

/// A file name the app opens as it is: letters, digits, `.`, `_`, `+`, `-`,
/// not starting with a dot (node-api's `install::safe_name`).
pub fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// 64 lowercase hex digits.
pub(crate) fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `run/update/` of the validator's data folder.
pub fn ready_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("run").join("update")
}

/// The validator's record, checked: the format, a safe name, a SHA-256,
/// the install this app does.
///
/// # Errors
///
/// What the page says when there is none or it can't be used.
pub fn read_ready(data_dir: &Path, install: &str) -> Result<Ready, String> {
    let path = ready_dir(data_dir).join("ready.json");
    let bytes = std::fs::read(&path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => "The validator has no checked download. Press Update now first.".to_string(),
        _ => format!("The validator's download record couldn't be read ({e})."),
    })?;
    let r: Ready =
        serde_json::from_slice(&bytes).map_err(|e| format!("The validator's download record isn't valid ({e})."))?;
    if r.format != 1 || !safe_name(&r.name) || !safe_name(&r.version) || !is_sha256(&r.sha256) || r.size == 0 {
        return Err("The validator's download record isn't valid.".into());
    }
    if r.install != install {
        return Err(format!("The validator downloaded a file for another kind of install ({}).", r.install));
    }
    Ok(r)
}

/// The validator's record of the release before the last update
/// (node-api's `install::Previous`, `run/update/previous.json`): its
/// version and its file as the signed list gives it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Previous {
    /// 1.
    pub format: u32,
    /// The release.
    pub version: String,
    /// Its file.
    pub file: File,
}

/// The validator's record of the release before, checked.
///
/// # Errors
///
/// In the page's words.
pub fn read_previous(data_dir: &Path) -> Result<Previous, String> {
    let bytes = std::fs::read(ready_dir(data_dir).join("previous.json")).map_err(|_| {
        "The validator has no record of the release before, so this computer can't go back.".to_string()
    })?;
    let p: Previous = serde_json::from_slice(&bytes)
        .map_err(|e| format!("The validator's record of the release before isn't valid ({e})."))?;
    if p.format != 1
        || !safe_name(&p.version)
        || !safe_name(&p.file.name)
        || !is_sha256(&p.file.sha256)
        || p.file.size == 0
    {
        return Err("The validator's record of the release before isn't valid.".into());
    }
    Ok(p)
}

/// What Install's and Go back's checks read: where the records are, and
/// what this app trusts.
pub struct Checks<'a> {
    /// The validator's data folder.
    pub data_dir: &'a Path,
    /// The app's own folder (`sys::app_dir`).
    pub app_dir: &'a Path,
    /// This install: `windows` or `mac`.
    pub install: &'a str,
    /// The keys a release list must be signed and co-signed with:
    /// `releases::TRUSTED`.
    pub trust: releases::Trust<'a>,
    /// The release this app is ([`crate::RELEASE`]).
    pub current: &'a str,
    /// The app's log.
    pub log: &'a dyn Fn(&str),
}

impl Checks<'_> {
    /// Only the computer's clock can tell us how old the list is.
    fn recent(feed: &releases::Feed) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "Check this computer's clock before installing or going back.".to_string())?;
        if !releases::assess::fresh_for_install(feed, now.as_secs()) {
            return Err(
                "6529's release list is more than 30 days old. Check for updates before installing or going back."
                    .into(),
            );
        }
        Ok(())
    }

    /// Install's checks, before anything is copied: the validator's record
    /// of its download and its word that this is the newest release it
    /// offers; then 6529's signed list, verified here ([`crate::list`]),
    /// must name that file as the newest release's for this computer. The
    /// file to copy and check, as the list gives it, and the release the
    /// installed app must be, with the list's others ([`Wanted`]).
    ///
    /// # Errors
    ///
    /// In the page's words: nothing installs.
    pub fn download(&self, status: Option<&Value>, day: u32) -> Result<(Ready, File, Wanted), String> {
        let ready = read_ready(self.data_dir, self.install)?;
        is_newest(&ready, status)?;
        let feed = crate::list::from_validator(self.data_dir, self.app_dir, self.trust, self.log)
            .map_err(|why| why.words("nothing was installed"))?;
        Self::recent(&feed)?;
        if !self.trust.allows_release(&ready.version) {
            return Err("This installer predates required post-quantum signatures. Check for a newer release.".into());
        }
        if !releases::meets_chain_floor(&ready.version, day) {
            return Err(format!("{} no longer follows the chain. Check for a newer release.", ready.version));
        }
        let file = crate::list::file_to_install(&feed, &ready, self.current)?;
        let wanted = Wanted::of(&feed, &ready.version)?;
        Ok((ready, file, wanted))
    }

    /// Go back's checks of the kept release `k` on `day` (Unix days),
    /// before anything is copied: 6529's signed list, verified here
    /// ([`crate::list`]), must still name and allow it; on Windows the
    /// validator's record of the release before must name it too. On
    /// Windows, the kept installer's file to check, as the list gives it.
    ///
    /// # Errors
    ///
    /// In the page's words: nothing changes.
    pub fn way_back(&self, k: &Kept, day: u32) -> Result<Option<File>, String> {
        let feed = crate::list::for_going_back(self.data_dir, self.app_dir, self.trust, self.log)
            .map_err(|why| why.words("nothing changed"))?;
        Self::recent(&feed)?;
        if !self.trust.allows_release(&k.version) {
            return Err(format!("This app doesn't allow going back to {}. Install a newer release.", k.version));
        }
        let file = crate::list::way_back(&feed, &k.version, self.current, day, self.install)?;
        if let Some(f) = &file {
            if f.name != k.name {
                return Err(format!(
                    "The kept installer ({}) isn't the one 6529's release list names for {}, so it wasn't opened.",
                    k.name, k.version
                ));
            }
            let p = read_previous(self.data_dir)?;
            if p.version != k.version || p.file.name != k.name {
                return Err(format!(
                    "The kept installer ({}) isn't the release the validator ran before ({}), so it wasn't opened.",
                    k.version, p.version
                ));
            }
        }
        Ok(file)
    }
}

/// The SHA-256 of a file, lowercase hex, read in pieces.
///
/// # Errors
///
/// Reading it.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Copies `src` into `dir` as `name` and checks the copy: exactly `size`
/// bytes with SHA-256 `sha256`. A copy that doesn't match is removed. The
/// copy is what gets opened, so nothing can change the bytes between the
/// check and the install.
///
/// # Errors
///
/// In the page's words.
pub fn copy_checked(src: &Path, dir: &Path, name: &str, size: u64, sha256: &str) -> Result<PathBuf, String> {
    if !safe_name(name) {
        return Err("The download's name isn't valid.".into());
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("The app couldn't make its folder {} ({e}).", dir.display()))?;
    let dst = dir.join(name);
    let tmp = dir.join(format!(".{name}.part"));
    let copied = (|| -> std::io::Result<()> {
        let mut from = std::fs::File::open(src)?;
        let mut to = std::fs::File::create(&tmp)?;
        std::io::copy(&mut from, &mut to)?;
        to.flush()?;
        to.sync_all()?;
        drop(to);
        let _ = std::fs::remove_file(&dst);
        std::fs::rename(&tmp, &dst)
    })();
    if let Err(e) = copied {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("The app couldn't copy the download ({e})."));
    }
    let len = std::fs::metadata(&dst).map(|m| m.len()).unwrap_or(0);
    let hash = sha256_file(&dst).unwrap_or_default();
    if len != size || hash != sha256 {
        let _ = std::fs::remove_file(&dst);
        return Err("The download doesn't match 6529's release list, so nothing was installed. Press Update now \
                    to download it again."
            .into());
    }
    Ok(dst)
}

/// `Identifier=` and `TeamIdentifier=` from `codesign -dv`'s output, each
/// only when one line gives it and its whole value is the field: no
/// spaces, never "not set", and for the team a Developer ID team's ten
/// capital letters and digits. Anything else is none, which refuses
/// ([`same_maker`] compares the team exactly).
pub fn codesign_fields(text: &str) -> (Option<String>, Option<String>) {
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

/// Whether a new app's signature may replace this one's: the bundle
/// identifier is [`MAC_BUNDLE_ID`], and its Developer ID team is this
/// app's own (never an ad-hoc or unsigned build's "not set").
///
/// # Errors
///
/// In the page's words.
pub fn same_maker(
    new: &(Option<String>, Option<String>),
    mine: &(Option<String>, Option<String>),
) -> Result<(), String> {
    ours(new)?;
    match (&new.1, &mine.1) {
        (Some(a), Some(b)) if a == b => Ok(()),
        (_, None) => {
            Err("This copy of the app has no Developer ID signature, so it can't check who signed the new one. \
                          Install it from 6529.io/validator."
                .into())
        }
        _ => Err(format!("The downloaded app isn't signed by {SIGNER}, so nothing was installed.")),
    }
}

/// The bundle identifier is [`MAC_BUNDLE_ID`].
fn ours(new: &(Option<String>, Option<String>)) -> Result<(), String> {
    if new.0.as_deref() == Some(MAC_BUNDLE_ID) {
        return Ok(());
    }
    Err(format!(
        "The downloaded app isn't 6529 Validator ({}), so nothing was installed.",
        new.0.as_deref().unwrap_or("no name")
    ))
}

/// [`same_maker`], or in a test-feed build ([`crate::TEST_FEED`]) the
/// bundle identifier alone: its test releases are signed ad hoc, with no
/// team. codesign's own check of the signature still runs.
///
/// # Errors
///
/// In the page's words.
pub fn may_replace(
    new: &(Option<String>, Option<String>),
    mine: &(Option<String>, Option<String>),
    test_feed: bool,
) -> Result<(), String> {
    if test_feed {
        ours(new)
    } else {
        same_maker(new, mine)
    }
}

/// The log's words in a test-feed build, whose test releases carry no
/// notarization and no Developer ID.
pub const TEST_FEED_CHECKS: &str =
    "in a test-feed build, the app doesn't check the disk image's notarization or the Developer ID team";

/// The page's words to the app (node-ui's `tellApp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Word {
    /// Install the checked download now.
    Install,
    /// Install it once today's vote has gone out.
    AfterVote,
    /// Don't wait for the vote after all.
    CancelAfterVote,
    /// Go back to the release kept from before the update.
    Rollback,
}

impl Word {
    /// The page's word.
    pub fn parse(word: &str) -> Option<Word> {
        Some(match word {
            "update-install" => Word::Install,
            "update-after-vote" => Word::AfterVote,
            "update-cancel-wait" => Word::CancelAfterVote,
            "update-rollback" => Word::Rollback,
            _ => return None,
        })
    }
}

/// What the app tells the page about an install (`window.appUpdate`), so
/// the Update page shows what the app is doing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Told {
    /// Installing now (the page says what happens next).
    pub installing: bool,
    /// Windows: Setup.exe is open; its own window finishes the update.
    pub opened: bool,
    /// Windows: Setup.exe asked for a restart (3010): [`RESTART_WORDS`].
    pub restart: bool,
    /// Waiting for today's vote ("Install after today's vote").
    pub waiting_vote: bool,
    /// The release kept for going back, when there is one.
    pub previous: Option<String>,
    /// Why the last Install now (or install after today's vote) didn't
    /// install, in the page's words: drawn under Install now.
    pub error: Option<String>,
    /// Why the last Go back didn't go back, in the page's words: drawn
    /// under Go back.
    pub back_error: Option<String>,
    /// macOS: why the app couldn't set up the automatic updater's
    /// LaunchAgent at its last look ([`UpdaterLook`]), in the page's words:
    /// drawn as the automatic updates line on Update and in Settings, while
    /// the app tries again.
    pub updater: Option<String>,
    /// The updater was asked to go back ([`After::Asked`]): its words.
    pub asked_back: Option<String>,
    /// When it was asked (Unix seconds): the page shows the words until
    /// the updater has run since.
    pub asked_at: Option<u64>,
}

impl Told {
    /// The script that tells the page.
    pub fn script(&self) -> String {
        let v = serde_json::json!({
            "installing": self.installing,
            "opened": self.opened,
            "restart": self.restart,
            "waiting_vote": self.waiting_vote,
            "previous": self.previous,
            "error": self.error,
            "back_error": self.back_error,
            "updater": self.updater,
            "asked_back": self.asked_back,
            "asked_at": self.asked_at,
        });
        format!("window.appUpdate && window.appUpdate({v})")
    }
}

/// What a look after the updater's LaunchAgent came to (macOS
/// `sys::prepare_updater`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdaterSet {
    /// Set up and loaded; the log's line when the look changed something.
    Done(Option<String>),
    /// Left as it is while the updater runs or an update of the app is under
    /// way: unloading it then would end what it does. The log's line.
    Busy(String),
    /// Not set up: the page's words, and the log's line.
    Failed {
        /// For the page ([`Told::updater`]).
        words: String,
        /// For the log.
        log: String,
    },
    /// Loaded, while the validator says it hasn't run for an hour: started
    /// now, or watched, and looked at again in [`UPDATER_KICK_WAIT`]
    /// ([`loaded_updater`]). The log's line.
    Kicked(String),
}

/// The validator's line for a Mac whose updater is set up and hasn't run
/// for an hour (node-api `install::MAC_NO_UPDATER`).
pub const MAC_NO_UPDATER: &str =
    "The automatic updater hasn't run here for an hour. Open the 6529 Validator app to start it again.";

/// The validator's line for a Mac whose updater isn't set up (node-api
/// `install::MAC_NOT_SET_UP`).
pub const MAC_NOT_SET_UP: &str = "Open the 6529 Validator app once to set up automatic updates.";

/// Whether the validator's status says the updater hasn't run here for an
/// hour ([`MAC_NO_UPDATER`], as BLOCKED).
pub fn node_says_updater_silent(status: &Value) -> bool {
    let a = &status["update"]["auto"];
    a["state"] == "BLOCKED" && a["blocked"] == MAC_NO_UPDATER
}

/// What a look does with an updater agent launchd has loaded (rc.26).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadedUpdater {
    /// It runs as it should: the validator doesn't say it's silent.
    Leave,
    /// Silent for an hour, and not running: started now
    /// (`launchctl kickstart`), once.
    Kick,
    /// Silent for an hour, and running now: looked at again soon.
    Watch,
    /// Still silent after the look before started or watched it: the
    /// holder can't fix that by opening the app ([`UPDATER_STUCK_WORDS`]).
    Stuck,
}

/// [`LoadedUpdater`] from whether the validator says the updater has been
/// silent for an hour (`silent`), whether the look before already started
/// or watched it (`kicked`), and whether it runs now (`running`).
pub fn loaded_updater(silent: bool, kicked: bool, running: bool) -> LoadedUpdater {
    match (silent, kicked, running) {
        (false, _, _) => LoadedUpdater::Leave,
        (true, true, _) => LoadedUpdater::Stuck,
        (true, false, true) => LoadedUpdater::Watch,
        (true, false, false) => LoadedUpdater::Kick,
    }
}

/// The page's words when the updater is loaded but hasn't finished a run
/// for an hour, even after the app started it: opening the app won't help,
/// and a report will.
pub const UPDATER_STUCK_WORDS: &str = "Automatic updates are stuck: the updater hasn't finished a run for an hour, \
                                       even after the app started it again. Choose Report a problem in the app's \
                                       menu, and add the end of the updater's log, ~/Library/Application \
                                       Support/6529 Validator/updater/updater.log (in Finder, choose Go › Go to \
                                       Folder and paste the path).";

/// How often the app looks after the updater's LaunchAgent while it runs: it
/// loads it again if something took it out of launchd, so the node's "Open
/// the 6529 Validator app" holds while the app is open.
pub const UPDATER_LOOK_EVERY: u64 = 15 * 60;

/// How soon the app looks again after a look that failed, or found the
/// updater busy.
pub const UPDATER_LOOK_AGAIN: u64 = 60;

/// How soon the app looks again after it started a silent updater, or
/// found it running: time for a run to write its status.
pub const UPDATER_KICK_WAIT: u64 = 5 * 60;

/// The app's looks after the updater's LaunchAgent (macOS): the first at its
/// first look at the validator, then every [`UPDATER_LOOK_EVERY`],
/// [`UPDATER_LOOK_AGAIN`] after one that failed or found it busy, and
/// [`UPDATER_KICK_WAIT`] after one that started it. A failure reaches the
/// page at its second look in a row, so one that passes (launchd refusing
/// the label for a moment) never shows. Times are seconds on the app's own
/// clock.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdaterLook {
    /// Why the looks can't set it up, in the page's words, from the second
    /// failed look in a row.
    pub failed: Option<String>,
    /// When the next look is due.
    next: u64,
    /// The log's last line from a look, so a failure that repeats each
    /// minute is logged once.
    said: Option<String>,
    /// Failed looks in a row.
    fails: u32,
    /// A look started the updater, or watched it run, while the validator
    /// said it was silent ([`loaded_updater`]); cleared once it isn't.
    kicked: bool,
}

impl UpdaterLook {
    /// Whether a look is due at `now`.
    pub fn due(&self, now: u64) -> bool {
        now >= self.next
    }

    /// Whether a look before started or watched the silent updater.
    pub fn kicked(&self) -> bool {
        self.kicked
    }

    /// Whether the last look failed.
    pub fn failing(&self) -> bool {
        self.fails > 0
    }

    /// A look at `now` came to `set`: the log's line, when it isn't the one
    /// logged last.
    pub fn looked(&mut self, now: u64, set: UpdaterSet) -> Option<String> {
        let (line, wait) = match set {
            UpdaterSet::Done(line) => {
                (self.fails, self.failed, self.kicked) = (0, None, false);
                (line, UPDATER_LOOK_EVERY)
            }
            UpdaterSet::Busy(line) => {
                (self.fails, self.failed) = (0, None);
                (Some(line), UPDATER_LOOK_AGAIN)
            }
            UpdaterSet::Kicked(line) => {
                (self.fails, self.failed, self.kicked) = (0, None, true);
                (Some(line), UPDATER_KICK_WAIT)
            }
            UpdaterSet::Failed { words, log } => {
                self.fails += 1;
                self.failed = (self.fails >= 2).then_some(words);
                (Some(log), UPDATER_LOOK_AGAIN)
            }
        };
        self.next = now + wait;
        let new = line.filter(|l| self.said.as_ref() != Some(l));
        if new.is_some() || wait == UPDATER_LOOK_EVERY {
            self.said.clone_from(&new);
        }
        new
    }
}

/// The page's words when the updater's LaunchAgent file couldn't be
/// written: `words` and `log` as the agent's file gives them
/// (`agentfile::NotWritten`). A refusal its owner or mode explains comes
/// with its own steps, and keeps them last; any other error says the app
/// tries again.
pub fn updater_unwritten_words(words: &str, log: &str) -> String {
    if words != log {
        return format!("Automatic updates aren't set up. {words}");
    }
    format!("Automatic updates aren't set up: {}. The app tries again in a minute.", words.trim_end_matches('.'))
}

/// Where a Mac's holder lets 6529 Validator run in the background. macOS
/// lists a background item under the developer its program's Developer ID
/// names ([`SIGNER`]) when its property list names no app it belongs to
/// (no AssociatedBundleIdentifiers), as none of the app's three does: the
/// validator's agent (packaging/macos), the updater's ([`updater_plist`])
/// and Start at login's (`autostart::mac_plist`). One that gained the key
/// would be listed under the app's own name, and these words would change
/// with it (a test pins that none has it). The maker is named beside the
/// switch, since a company's name alone doesn't say it is the app's.
pub fn allow_in_background() -> String {
    format!(
        "In System Settings, open General, then Login Items (Login Items & Extensions on newer macOS). Under Allow \
         in the Background, turn on {SIGNER} (the maker of 6529 Validator)."
    )
}

/// The window's words when launchd didn't load the validator's agent at the
/// app's open (macOS refuses an app's background items the holder switched
/// off).
pub fn agent_not_loaded_words() -> String {
    format!(
        "6529 Validator needs your permission to run in the background. {} Then open the app again.",
        allow_in_background()
    )
}

/// The page's words when launchd didn't load the updater's LaunchAgent
/// (`why`: launchctl's exit code). macOS refuses an app's background items
/// the holder switched off, as at the app's first start.
pub fn updater_unloaded_words(why: &str) -> String {
    format!(
        "Automatic updates aren't set up: macOS didn't start the updater ({why}). {} The app tries again in a \
         minute.",
        allow_in_background()
    )
}

/// The day whose vote "Install after today's vote" waits for, from the
/// validator's status: the next day's from [`VOTE_SOON_SECS`] before
/// midnight UTC, else today's.
pub fn vote_day(status: &Value) -> Option<u64> {
    let now = status["now_unix"].as_u64()?;
    let today = status["today"].as_u64()?;
    Some(if (today + 1) * 86_400 - now.min((today + 1) * 86_400) <= VOTE_SOON_SECS { today + 1 } else { today })
}

/// This computer's keys (`keys[].key.key_id`).
fn my_keys(status: &Value) -> Vec<&str> {
    status["keys"].as_array().into_iter().flatten().filter_map(|k| k["key"]["key_id"].as_str()).collect()
}

/// Whether the vote of `day` is out for this computer: every one of its
/// keys in the day's record has sent its vote or was passed over, or the
/// day went on without one (a state past SIGNED and none of its keys in
/// it). Signing paused, or not a signer: nothing to wait for. No record of
/// the day yet: not out.
pub fn vote_out(status: &Value, day: u64) -> bool {
    if status["signing_paused"] == true || status["role"].as_str() != Some("SIGNER") {
        return true;
    }
    let Some(rec) = status["cycles"].as_array().into_iter().flatten().find(|c| c["day"].as_u64() == Some(day)) else {
        return false;
    };
    let mine = my_keys(status);
    let outcomes: Vec<&Value> = rec["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|k| mine.contains(&k["key_id"].as_str().unwrap_or("")))
        .collect();
    if outcomes.is_empty() {
        return !matches!(rec["state"].as_str(), Some("OPEN" | "CLOSED" | "COMPUTING" | "SIGNED"));
    }
    outcomes.iter().all(|k| !k["published_unix"].is_null() || k["outcome"].as_str() == Some("NOT_SIGNED"))
}

/// Whether to offer "Install after today's vote", from the validator's
/// status, as the page's `voteDueSoon` reads it: a signer, not paused, and
/// either the next day's vote starts within [`VOTE_SOON_SECS`] (midnight
/// UTC), or the day is less than [`VOTE_DAY_SECS`] old and its vote is not
/// out ([`vote_out`]; no record of the day yet counts as not out).
pub fn vote_due(status: &Value) -> bool {
    if status["signing_paused"] == true || status["role"].as_str() != Some("SIGNER") {
        return false;
    }
    let (Some(now), Some(today), Some(day)) = (status["now_unix"].as_u64(), status["today"].as_u64(), vote_day(status))
    else {
        return false;
    };
    if day > today {
        return true;
    }
    now < today * 86_400 + VOTE_DAY_SECS && !vote_out(status, today)
}

/// The app's own folder for updates: `previous/` (the release kept for
/// going back) and `new/` (the copy it checks and installs).
pub fn own_dir(app_dir: &Path) -> PathBuf {
    app_dir.join("update")
}

/// Whether the app or program at `path` lies in the app's update folder
/// ([`own_dir`] of `app_dir`): in `previous/`, the release an update keeps
/// for going back, in `new/`, or anywhere else there. The Dock can still
/// open the kept app after an update, but nothing there is where the holder
/// keeps the app: the next update moves or deletes it.
///
/// Both paths count as written (a relative one from the current folder,
/// `.` and `..` worked out) and as the file system resolves them (links
/// followed), and either way counts. They are compared folder by folder, so
/// a name like `update.old` or `updates` beside the folder is not in it;
/// on a Mac, whose disks ignore case by default, without regard to case.
pub fn in_update_folder(path: &Path, app_dir: &Path) -> bool {
    let own = own_dir(app_dir);
    let folders = [lexical(&own), resolved(&own)];
    [lexical(path), resolved(path)].iter().any(|p| folders.iter().any(|f| within(p, f, cfg!(target_os = "macos"))))
}

/// `path` from the root, with `.` and `..` worked out as written; a
/// relative path is taken from the current folder.
fn lexical(path: &Path) -> PathBuf {
    let whole = match std::env::current_dir() {
        Ok(here) if !path.is_absolute() => here.join(path),
        _ => path.to_path_buf(),
    };
    let mut out = PathBuf::new();
    for c in whole.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

/// `path` as the file system resolves it, links followed; for a path not
/// there (yet), its nearest folder that is, resolved, with the rest as
/// written.
fn resolved(path: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(path) {
        return real;
    }
    let whole = lexical(path);
    let mut head = whole.clone();
    let mut rest = Vec::new();
    while let Some(name) = head.file_name().map(std::ffi::OsStr::to_os_string) {
        if !head.pop() {
            break;
        }
        rest.push(name);
        if let Ok(real) = std::fs::canonicalize(&head) {
            return rest.iter().rev().fold(real, |p, n| p.join(n));
        }
    }
    whole
}

/// Whether `path` is `folder` or inside it, folder by folder (`fold_case`:
/// without regard to case). A folder with no name in it (the root alone)
/// holds nothing here.
fn within(path: &Path, folder: &Path, fold_case: bool) -> bool {
    if !folder.components().any(|c| matches!(c, std::path::Component::Normal(_))) {
        return false;
    }
    let mut p = path.components();
    for f in folder.components() {
        let Some(c) = p.next() else { return false };
        let same = c == f
            || (fold_case && c.as_os_str().to_string_lossy().eq_ignore_ascii_case(&f.as_os_str().to_string_lossy()));
        if !same {
            return false;
        }
    }
    true
}

/// Install and Go back never replace an app in the app's update folder
/// ([`in_update_folder`]): the release kept for going back, opened from the
/// Dock after an update, would be replacing itself. The swap moves
/// `previous/` aside and deletes what was kept before, so it would move or
/// delete the very app that runs it, then find no app at its path to trade
/// ("No such file or directory" at every try). Asked before anything stops
/// or moves. `nothing`: what the words say was left as it was ("nothing was
/// installed").
///
/// # Errors
///
/// The page's words.
pub fn may_swap_out(bundle: &Path, app_dir: &Path, nothing: &str) -> Result<(), String> {
    if in_update_folder(bundle, app_dir) {
        return Err(format!(
            "This copy of 6529 Validator is the one an update keeps in the app's own folder, not the app in \
             Applications, so {nothing}. Quit it, then open 6529 Validator from Applications."
        ));
    }
    Ok(())
}

/// The app to open instead of the copy whose program is `program`, when
/// that copy runs from the app's update folder ([`in_update_folder`]): the
/// first of `candidates` (apps, Applications' first) whose program is
/// there and outside that folder. None for a copy anywhere else, and when
/// no candidate has the app: that copy then runs on, and its window says
/// what to do (crate::instance::Place::Kept).
pub fn app_instead(program: &Path, app_dir: &Path, candidates: &[PathBuf]) -> Option<PathBuf> {
    if !in_update_folder(program, app_dir) {
        return None;
    }
    candidates
        .iter()
        .find(|app| {
            let p = app.join("Contents").join("MacOS").join(MAC_PROGRAM);
            p.is_file() && !in_update_folder(&p, app_dir)
        })
        .cloned()
}

/// "Install after today's vote" waits only while the app is open (the
/// coordinator's decision 4): resumed after a restart, it would install
/// while the holder is away. This file in the app's own folder says a wait
/// was on, so the next start can say it ended. Older apps ignore it.
pub const WAITING_FILE: &str = "waiting.json";

/// What the page says when the app finds a wait it left when it closed.
pub const WAIT_ENDED_WORDS: &str = "The wait for today's vote ended when the app closed. Nothing was installed.";

/// A wait for `day`'s vote begins.
pub fn note_waiting(app_dir: &Path, day: u64) {
    let dir = own_dir(app_dir);
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join(WAITING_FILE), format!("{{\"day\": {day}}}\n"));
}

/// The wait ends: installed, cancelled, or given up.
pub fn end_waiting(app_dir: &Path) {
    let _ = std::fs::remove_file(own_dir(app_dir).join(WAITING_FILE));
}

/// Whether a wait was on when the app last closed; the note goes.
pub fn wait_ended_with_the_app(app_dir: &Path) -> bool {
    let path = own_dir(app_dir).join(WAITING_FILE);
    let was = path.exists();
    if was {
        let _ = std::fs::remove_file(&path);
    }
    was
}

/// `previous.json` in `previous/`: which release is kept there.
#[derive(Clone, Debug, serde::Serialize, Deserialize, PartialEq, Eq)]
pub struct Kept {
    /// The release (`0.1.0-rc.10`).
    pub version: String,
    /// The kept file (Windows: its Setup.exe) or bundle (macOS).
    pub name: String,
    /// Its SHA-256, when a file (Windows).
    #[serde(default)]
    pub sha256: Option<String>,
}

/// The release kept for going back, if any.
pub fn kept(app_dir: &Path) -> Option<Kept> {
    let dir = own_dir(app_dir).join("previous");
    let k: Kept = serde_json::from_slice(&std::fs::read(dir.join("previous.json")).ok()?).ok()?;
    (safe_name(&k.version) && (safe_name(&k.name) || k.name == MAC_BUNDLE) && dir.join(&k.name).exists()).then_some(k)
}

/// Records what `previous/` holds.
///
/// # Errors
///
/// Writing it.
pub fn keep(app_dir: &Path, k: &Kept) -> std::io::Result<()> {
    let dir = own_dir(app_dir).join("previous");
    std::fs::create_dir_all(&dir)?;
    let json = serde_json::to_vec_pretty(k).map_err(std::io::Error::other)?;
    #[cfg(unix)]
    if k.name == MAC_BUNDLE {
        // A cut during repair must leave either the old record or the
        // complete new one. Only the final name is read on restart.
        static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = dir.join(format!(".previous.{}.{n}.tmp", std::process::id()));
        let mut file = std::fs::File::create_new(&tmp)?;
        let written = (|| {
            file.write_all(&json)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, dir.join("previous.json"))?;
            sync_folder(&dir)?;
            sync_folder(&own_dir(app_dir))
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(tmp);
        }
        return written;
    }
    std::fs::write(dir.join("previous.json"), json)
}

/// Windows: the installer of the release this computer runs, as the app
/// installed it (`installed/`): the way back at the next update. Staged in
/// `installed.new/` before Setup.exe runs (its .msi closes this app), and
/// moved to `installed/` once the validator reports that release.
pub fn stage_installed(app_dir: &Path, version: &str, name: &str, sha256: &str, copy: &Path) -> std::io::Result<()> {
    let own = own_dir(app_dir);
    let staged = own.join("installed.new");
    let _ = std::fs::remove_dir_all(&staged);
    std::fs::create_dir_all(&staged)?;
    std::fs::copy(copy, staged.join(name))?;
    let k = Kept { version: version.into(), name: name.into(), sha256: Some(sha256.into()) };
    std::fs::write(staged.join("previous.json"), serde_json::to_vec_pretty(&k).map_err(std::io::Error::other)?)
}

/// Moves the staged installer to `installed/` once `running` (the release
/// the validator reports) is its release; the release it names, when moved.
pub fn promote_installed(app_dir: &Path, running: &str) -> Option<String> {
    let own = own_dir(app_dir);
    let staged = own.join("installed.new");
    let k: Kept = serde_json::from_slice(&std::fs::read(staged.join("previous.json")).ok()?).ok()?;
    if k.version != running || !safe_name(&k.name) || !staged.join(&k.name).is_file() {
        return None;
    }
    let installed = own.join("installed");
    let _ = std::fs::remove_dir_all(&installed);
    std::fs::rename(&staged, &installed).ok()?;
    // One copy of each: the installer it ran from is not needed any more.
    let _ = std::fs::remove_dir_all(own.join("new"));
    Some(k.version)
}

/// Windows, before an update: the way back is the installer of the
/// release running now (`ready.from`), from `installed/`, when it is byte
/// for byte the file the validator's record names (`ready.previous`, from
/// the signed list). Made beside the way back kept before, which it
/// replaces only once whole; the release it keeps.
///
/// # Errors
///
/// Why no way back is kept, for the log.
pub fn keep_way_back(app_dir: &Path, ready: &Ready) -> Result<String, String> {
    let p = ready.previous.as_ref().ok_or(format!("the release list names no installer of {}", ready.from))?;
    let own = own_dir(app_dir);
    let installed = own.join("installed");
    let k: Kept =
        serde_json::from_slice(&std::fs::read(installed.join("previous.json")).map_err(|_| {
            format!("the app didn't install {} itself, so it has no copy of its installer", ready.from)
        })?)
        .map_err(|e| format!("the installed release's record isn't valid ({e})"))?;
    if k.version != ready.from || k.name != p.name {
        return Err(format!("the app's copy is of {}, not {}", k.version, ready.from));
    }
    let staging = own.join("previous.new");
    let _ = std::fs::remove_dir_all(&staging);
    copy_checked(&installed.join(&p.name), &staging, &p.name, p.size, &p.sha256)?;
    let prev_dir = own.join("previous");
    let _ = std::fs::remove_dir_all(&prev_dir);
    std::fs::rename(&staging, &prev_dir).map_err(|e| format!("it couldn't be kept ({e})"))?;
    keep(app_dir, &Kept { version: ready.from.clone(), name: p.name.clone(), sha256: Some(p.sha256.clone()) })
        .map_err(|e| format!("its record couldn't be written ({e})"))?;
    Ok(ready.from.clone())
}

/// The shell command that opens the app at `bundle` once process `pid`
/// (this app) has ended: `open` would only bring forward a copy still
/// running from that path. `background`: in the menu bar only, as Start
/// at login opens it, for an app that had no window open.
pub fn reopen_command(pid: u32, bundle: &Path, background: bool) -> String {
    let path = bundle.display().to_string().replace('\'', "'\\''");
    let args = if background { format!(" --args {}", crate::autostart::BACKGROUND) } else { String::new() };
    format!(
        "i=0; while kill -0 {pid} 2>/dev/null && [ $i -lt 300 ]; do sleep 0.2; i=$((i+1)); done; /usr/bin/open '{path}'{args}"
    )
}

/// Why an install or a way back on a Mac didn't happen, in the page's
/// words, and whether a later try can work. Install now shows the words
/// either way; the updater tries again only when `again`, and otherwise
/// leaves that release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotSwapped {
    /// What happened, and what is in place now.
    pub words: String,
    /// A passing cause (the validator didn't stop in time, another update
    /// under way, a full disk); not a check that failed.
    pub again: bool,
    /// The image went to Finder ([`swap_or_finder`]): its copy stays for
    /// the disk image mounter ([`end_download`]).
    pub finder: bool,
}

impl NotSwapped {
    /// A passing cause.
    pub fn again(words: impl Into<String>) -> NotSwapped {
        NotSwapped { words: words.into(), again: true, finder: false }
    }

    /// A check that failed, or a state a later try can't mend.
    pub fn never(words: impl Into<String>) -> NotSwapped {
        NotSwapped { words: words.into(), again: false, finder: false }
    }
}

/// `--install-dmg` and `--roll-back` replaced the app.
pub const SWAPPED: &str = "swapped";
/// Nothing changed, for a passing cause: the updater tries again.
pub const AGAIN: &str = "again";
/// Nothing was installed, and a later try wouldn't change that.
pub const FAILED: &str = "failed";

/// How `--install-dmg` or `--roll-back` ended: the one line of JSON it
/// prints, which the updater reads (crates/validator,
/// src/updater/macos.rs), and its exit code.
///
/// - `{"outcome":"swapped","why":"","words":"..."}`, exit 0;
/// - `"again"`, exit 75 (sysexits' EX_TEMPFAIL); `"failed"`, exit 1; 64
///   for words it can't read (EX_USAGE).
///
/// `words` go to the updater's log; `why` ([`short_reason`]) goes in the
/// holder's line.
pub fn ended(r: &Result<String, NotSwapped>) -> (String, u8) {
    let (outcome, words, code) = match r {
        Ok(w) => (SWAPPED, w.as_str(), 0),
        Err(e) if e.again => (AGAIN, e.words.as_str(), 75),
        Err(e) => (FAILED, e.words.as_str(), 1),
    };
    let why = if code == 0 { String::new() } else { short_reason(words) };
    (serde_json::json!({ "outcome": outcome, "why": why, "words": words }).to_string(), code)
}

/// The line for arguments `--install-dmg` or `--roll-back` can't take.
pub fn usage_ended(why: &str) -> (String, u8) {
    (serde_json::json!({ "outcome": FAILED, "why": short_reason(why), "words": why }).to_string(), 64)
}

/// The reason in the page's `words`, for the holder's one line ("0.1.0-rc.15
/// couldn't be installed: the new app's signature doesn't check out. This
/// validator still runs 0.1.0-rc.14."): its first clause, without what the
/// page adds after it (", so nothing ...", a tool's own words in
/// parentheses, the next sentence), and in lower case unless it starts
/// with a name such as macOS.
pub fn short_reason(words: &str) -> String {
    let mut s = words.trim();
    for cut in [", so ", " (", ". "] {
        if let Some(i) = s.find(cut) {
            s = &s[..i];
        }
    }
    let s = s.trim_end_matches('.');
    let mut c = s.chars();
    match (c.next(), c.next()) {
        (Some(f), Some(n)) if f.is_uppercase() && n.is_lowercase() => {
            f.to_lowercase().chain(s[f.len_utf8()..].chars()).collect()
        }
        _ => s.to_string(),
    }
}

/// Trades the folders at its two paths in one step, so neither path
/// stands empty at any moment: macOS's renamex_np with RENAME_SWAP
/// (`sys::macos`). An error of kind `Unsupported` where the volume can't.
pub type Exchange<'a> = &'a dyn Fn(&Path, &Path) -> std::io::Result<()>;

// The Mac swap also runs against ordinary fixture directories in cross-platform tests.
fn sync_folder(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

// Publish the destination before forgetting the source. Attempt both, even
// if the first fails. Keep sync errors distinct from failed renames since
// a completed exchange must never be retried as two renames.
pub(crate) fn sync_moved(src: &Path, dst: &Path) -> std::io::Result<()> {
    let parent = |p: &Path| sync_folder(p.parent().ok_or(std::io::ErrorKind::InvalidInput)?);
    parent(dst).and(parent(src))
}

/// Puts `staged` in place of the app at `bundle`, and keeps the app it
/// replaces in the app's `update/previous/`, as release `from`, for going
/// back. The two apps trade places in one step (`exchange`), so the app's
/// path, which the updater and the validator's agent run from, is never
/// empty; then the replaced app moves to `previous/`. Where the volume
/// can't trade in one step, two renames do it, and the note says so. The
/// release kept before waits in `previous.old/` until the new app is in
/// place, and a failure puts everything back. The validator runs from
/// inside the app, so the caller stops it first and starts it after. `Ok`:
/// a note for the log.
///
/// # Errors
///
/// In the page's words; nothing changed, unless the words say where the
/// app is.
pub fn swap_bundles(
    app_dir: &Path,
    bundle: &Path,
    staged: &Path,
    from: &str,
    exchange: Exchange<'_>,
) -> Result<Option<String>, NotSwapped> {
    swap_bundles_with_sync(app_dir, bundle, staged, from, exchange, &sync_moved)
}

fn swap_bundles_with_sync(
    app_dir: &Path,
    bundle: &Path,
    staged: &Path,
    from: &str,
    exchange: Exchange<'_>,
    sync: &dyn Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<Option<String>, NotSwapped> {
    // Never an app in the update folder itself, the kept release opened
    // from the Dock: moving `previous/` aside would move it (the callers
    // ask first, before the validator stops; this holds whatever calls).
    may_swap_out(bundle, app_dir, "nothing changed").map_err(NotSwapped::again)?;
    let own = own_dir(app_dir);
    let prev_dir = own.join("previous");
    let old_prev = own.join("previous.old");
    let prev = prev_dir.join(MAC_BUNDLE);
    // No app in place (a swap in two renames cut short between them): the
    // new one goes there, and nothing is kept.
    if !bundle.exists() {
        std::fs::rename(staged, bundle).map_err(|e| {
            NotSwapped::never(format!(
                "No app is in {}, and the new one couldn't be moved there ({e}).",
                bundle.display()
            ))
        })?;
        let mut note = "no app was in place; the new one is now".to_string();
        if let Err(e) = sync(staged, bundle) {
            note.push_str(&format!("; its move couldn't be synced ({e})"));
        }
        return Ok(Some(note));
    }
    // The release of the app to keep, as its own validator says it: asked
    // while it is still the app in place, so nothing runs from the update
    // folder here. The caller's word only for a build without one.
    let replaced = version_in(bundle).unwrap_or_else(|| from.into());
    let _ = std::fs::remove_dir_all(&old_prev);
    if prev_dir.exists() {
        std::fs::rename(&prev_dir, &old_prev).map_err(|e| {
            NotSwapped::again(format!("The release kept before couldn't be moved aside ({e}), so nothing changed."))
        })?;
    }
    let put_back_kept = || {
        let _ = std::fs::remove_dir_all(&prev_dir);
        if old_prev.exists() {
            let _ = std::fs::rename(&old_prev, &prev_dir);
        }
        let _ = sync_folder(&own);
    };
    let prepared =
        std::fs::create_dir_all(&prev_dir).and_then(|()| sync_folder(&own)).and_then(|()| sync_folder(app_dir));
    if let Err(e) = prepared {
        put_back_kept();
        return Err(NotSwapped::again(format!(
            "The app couldn't prepare {} ({e}), so nothing changed.",
            prev_dir.display()
        )));
    }
    let mut notes = Vec::new();
    match exchange(staged, bundle) {
        // The new app is in place, and the one it replaced at `staged`.
        Ok(()) => {
            if let Err(e) = sync(staged, bundle) {
                return Ok(Some(format!("the exchange couldn't be synced ({e}); the replaced app stays in new/")));
            }
            if let Err(e) = std::fs::rename(staged, &prev) {
                put_back_kept();
                return Ok(Some(format!("the app it replaced couldn't be kept for going back ({e})")));
            }
            if let Err(e) = sync(staged, &prev) {
                return Ok(Some(format!("the replaced app couldn't be synced ({e})")));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
            notes.push(format!("this volume can't trade two folders in one step ({e}), so the app moved in two"));
            if let Err(e) = std::fs::rename(bundle, &prev) {
                put_back_kept();
                return Err(NotSwapped::again(format!("The app couldn't be moved aside ({e}), so nothing changed.")));
            }
            // The first rename must be durable before the second starts.
            if let Err(e) = sync(bundle, &prev).and_then(|()| std::fs::rename(staged, bundle)) {
                if let Err(back) = std::fs::rename(&prev, bundle) {
                    let folder = bundle.parent().map(|p| p.display().to_string()).unwrap_or_default();
                    // The instruction first: the holder's line keeps the
                    // first sentence (short_reason).
                    return Err(NotSwapped::never(format!(
                        "The app is in {}: move it back to {folder}, then open it. The new app couldn't be moved \
                         into place ({e}), and the app before couldn't be put back ({back}).",
                        prev.display()
                    )));
                }
                let _ = sync(&prev, bundle);
                put_back_kept();
                return Err(NotSwapped::again(format!(
                    "The new app couldn't be moved into place ({e}), so nothing changed."
                )));
            }
            if let Err(e) = sync(staged, bundle) {
                notes.push(format!("the new app's move couldn't be synced ({e})"));
                return Ok(Some(notes.join("; ")));
            }
        }
        // Another volume: no later try can rename across it.
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
            put_back_kept();
            return Err(NotSwapped::never(format!("{OTHER_DISK} Nothing changed. ({e})")));
        }
        Err(e) => {
            put_back_kept();
            return Err(NotSwapped::again(format!(
                "The new app couldn't be moved into place ({e}), so nothing changed."
            )));
        }
    }
    let kept = Kept { version: replaced, name: MAC_BUNDLE.into(), sha256: None };
    if let Err(e) = keep(app_dir, &kept) {
        notes.push(format!("the record of {} couldn't be saved ({e})", kept.version));
    } else if std::fs::remove_dir_all(&old_prev).is_ok() {
        if let Err(e) = sync_folder(&own) {
            notes.push(format!("the cleanup of the earlier release couldn't be synced ({e})"));
        }
    }
    Ok((!notes.is_empty()).then(|| notes.join("; ")))
}

/// What a swap cut short left in the app's update folder, put back before
/// the next one, under its [`SwapMark`]: the log's words when it did.
/// `expect`: the release that may be kept, when the caller knows it (the
/// release the updater installs over, or goes back to); no other release
/// is ever recorded as the kept one, so the release that failed never is.
///
/// 1. A swap moves `previous/` aside to `previous.old/` before the apps
///    move: it comes back while `previous/` holds no app.
/// 2. A going back moves the kept app to `new/` before its swap, and a
///    swap leaves the app it replaced there until it moves it on: an app
///    in `new/` of the release to keep goes back to `previous/`, in place
///    of any other.
/// 3. An app kept without its record gets it again, from the release its
///    own validator says ([`version_in`]): only the release expected, or,
///    with none expected, when nothing else is left half moved.
///
/// An app in `new/` or `previous/` is asked its release only once it passes
/// `checked` (codesign, the bundle ID and this app's team): `new/` can hold
/// an app an install copied out and was stopped before checking. One in
/// `new/` or `previous.old/` that fails them is removed first ([`discard`]),
/// so an older release's own repair, which runs it unchecked (a way back to
/// rc.14 runs rc.14's), finds nothing there. A check that fails for a
/// passing cause then costs a kept release that a Go back cut short left
/// in `new/`.
pub fn mend_kept(app_dir: &Path, expect: Option<&str>, checked: &dyn Fn(&Path) -> bool) -> Option<String> {
    let own = own_dir(app_dir);
    let prev_dir = own.join("previous");
    let prev = prev_dir.join(MAC_BUNDLE);
    let old_prev = own.join("previous.old");
    let staged = own.join("new").join(MAC_BUNDLE);
    let recorded = |dir: &Path| -> Option<String> {
        let k: Kept = serde_json::from_slice(&std::fs::read(dir.join("previous.json")).ok()?).ok()?;
        Some(k.version)
    };
    let mut done: Vec<String> = Vec::new();
    for (folder, what) in [(own.join("new"), "update/new"), (old_prev.clone(), "update/previous.old")] {
        if folder.join(MAC_BUNDLE).exists() && !checked(&folder.join(MAC_BUNDLE)) {
            done.push(match discard(&folder) {
                Ok(()) => format!("the app in {what} failed its signature checks, so it is removed"),
                Err(e) => format!("the app in {what} failed its signature checks and couldn't be removed ({e})"),
            });
        }
    }
    if !prev.exists() && (old_prev.join(MAC_BUNDLE).is_dir() || recorded(&old_prev).is_some()) {
        let _ = std::fs::remove_dir_all(&prev_dir);
        if std::fs::rename(&old_prev, &prev_dir).is_ok() {
            if let Err(e) = sync_folder(&own) {
                return Some(format!("the release moved back but its folder couldn't be synced ({e})"));
            }
            done.push("the release kept before is back in its folder, after a swap cut short".into());
        }
    }
    let staged_passes = staged.exists() && checked(&staged);
    let to_keep = expect.map(str::to_string).or_else(|| recorded(&prev_dir));
    if let Some(v) = to_keep.filter(|v| staged_passes && staged.is_dir() && version_in(&staged).as_ref() == Some(v)) {
        if !(prev.is_dir() && checked(&prev) && version_in(&prev).as_ref() == Some(&v)) {
            let _ = std::fs::remove_dir_all(&prev);
            let _ = std::fs::create_dir_all(&prev_dir);
            if std::fs::rename(&staged, &prev).is_ok() {
                let kept = Kept { version: v, name: MAC_BUNDLE.into(), sha256: None };
                if let Err(e) = sync_moved(&staged, &prev).and_then(|()| keep(app_dir, &kept)) {
                    return Some(format!("the release moved back but its record couldn't be saved ({e})"));
                }
                done.push(
                    "the release kept for going back is back in its folder, from where a swap cut short left it".into(),
                );
            }
        }
    }
    let settled = !staged.exists() && !old_prev.exists();
    if prev.is_dir() && recorded(&prev_dir).is_none() && checked(&prev) {
        let v = version_in(&prev).filter(|v| expect.map_or(settled, |e| e == v));
        if let Some(v) = v {
            if keep(app_dir, &Kept { version: v, name: MAC_BUNDLE.into(), sha256: None }).is_ok() {
                done.push("the kept release's record is written again".into());
            }
        }
    }
    // Only once the kept app has its record: until then, what lies aside
    // may still be needed.
    if prev.is_dir() && recorded(&prev_dir).is_some() && old_prev.exists() {
        let cleanup = sync_folder(&prev_dir)
            .and_then(|()| sync_folder(&own))
            .and_then(|()| std::fs::remove_dir_all(&old_prev))
            .and_then(|()| sync_folder(&own));
        if let Err(e) = cleanup {
            done.push(format!("cleanup of the earlier release couldn't be completed ({e})"));
        }
    }
    (!done.is_empty()).then(|| done.join("; "))
}

/// Removes the folder `dir` from where any release looks for an app: moved
/// aside within its folder first (`dir` with `.left-` and this process's
/// ID), so nothing is at `dir` from then on even when deleting is slow or
/// fails, then deleted as far as it goes ([`clear_dir`]). The next install
/// sweeps what is left.
///
/// # Errors
///
/// Something is still at `dir`.
pub fn discard(dir: &Path) -> std::io::Result<()> {
    if std::fs::symlink_metadata(dir).is_err() {
        return Ok(());
    }
    let mut aside = dir.as_os_str().to_owned();
    aside.push(format!(".left-{}", std::process::id()));
    let aside = PathBuf::from(aside);
    let _ = clear_dir(&aside);
    if std::fs::rename(dir, &aside).is_ok() {
        let _ = clear_dir(&aside);
        return Ok(());
    }
    clear_dir(dir)
}

/// The release kept for going back ([`kept`]), read once a swap cut
/// short is repaired ([`mend_kept`], with `checked`), under the swap mark:
/// a Go back cut short leaves the kept app in `new/`, where [`kept`] alone
/// finds none. With the repair's words, when it made one. Go back's own
/// swap repairs again under the mark, which then finds nothing to do, and
/// checks that the kept app is the release read here. `bundle`: the app Go
/// back would replace, this copy's own; one in the app's update folder is
/// refused first ([`may_swap_out`]), before the repair can move it.
///
/// # Errors
///
/// That refusal; [`SwapMark::take`]'s: another swap holds the mark past its
/// wait.
pub fn kept_after_mend(
    app_dir: &Path,
    bundle: Option<&Path>,
    checked: &dyn Fn(&Path) -> bool,
) -> Result<(Option<String>, Option<Kept>), NotSwapped> {
    if let Some(b) = bundle {
        may_swap_out(b, app_dir, "nothing changed").map_err(NotSwapped::never)?;
    }
    let _mark = SwapMark::take(app_dir)?;
    let mended = mend_kept(app_dir, None, checked);
    Ok((mended, kept(app_dir)))
}

/// The release an install puts in place, as 6529's signed list names it:
/// its name and its software ID (keccak-256 of its `release.json`, by
/// which a release finds itself in the list), with the list's other
/// releases by software ID, to name an app that is one of them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    /// The release (`0.1.0-rc.14`).
    pub version: String,
    /// Its software ID.
    pub software_id: [u8; 32],
    /// The list's other releases, by name and software ID.
    pub known: Vec<(String, [u8; 32])>,
}

impl Wanted {
    /// Release `version` of `feed`.
    ///
    /// # Errors
    ///
    /// In the page's words: the list doesn't name it, or gives no software
    /// ID of it.
    pub fn of(feed: &releases::Feed, version: &str) -> Result<Wanted, String> {
        let r = feed
            .releases
            .iter()
            .find(|r| r.version == version)
            .ok_or_else(|| format!("6529's release list doesn't name {version}, so nothing was installed."))?;
        let software_id = r.software_id().ok_or_else(|| {
            format!("6529's release list gives no software ID of {version}, so nothing was installed.")
        })?;
        let known = feed
            .releases
            .iter()
            .filter(|o| o.version != version)
            .filter_map(|o| Some((o.version.clone(), o.software_id()?)))
            .collect();
        Ok(Wanted { version: version.into(), software_id, known })
    }
}

/// Whether the app at `app` is the release `want`: the keccak-256 of its
/// `Contents/Resources/release.json` is the list's software ID of it, as a
/// release finds itself in the list (crates/validator, `software_id_of`).
/// Nothing of the app runs for it; codesign checked the file first, as the
/// bundle seals its resources. The version field inside is Cargo's,
/// "0.1.0" for every candidate up to rc.26, so it names no candidate.
///
/// # Errors
///
/// In the page's words: the app is another release, or names none.
pub fn is_wanted_release(app: &Path, want: &Wanted) -> Result<(), String> {
    // What to do next, after each refusal.
    const NEXT: &str =
        "This release keeps running, and the app tries again with 6529's next list. Use Report a problem to tell 6529.";
    let bytes = match std::fs::read(app.join("Contents").join("Resources").join("release.json")) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "The new app has no release.json to say which release it is, so nothing was installed. {NEXT}"
            ))
        }
        Err(e) => {
            return Err(format!("The new app's release.json couldn't be read ({e}), so nothing was installed. {NEXT}"))
        }
    };
    let id = commit::keccak256(&bytes);
    if id == want.software_id {
        return Ok(());
    }
    let named = "the release 6529's list names for this download";
    Err(match want.known.iter().find(|(_, k)| *k == id) {
        Some((v, _)) => format!("The new app is {v}, not {}, {named}, so nothing was installed. {NEXT}", want.version),
        None => format!(
            "The new app isn't {}, {named}, or any other release on the list, so nothing was installed. {NEXT}",
            want.version
        ),
    })
}

/// The checks of the app copied to `update/new` before anything of it runs
/// or replaces this app, in this order: `verify`, codesign's own check of
/// its signature (`codesign --verify --deep --strict`); `maker`, its
/// bundle ID and Developer ID team ([`may_replace`]); then the release the
/// list names ([`is_wanted_release`]), whose file codesign has checked by
/// then. `sys::install_dmg` passes the real tools, and the tests stand-ins.
///
/// # Errors
///
/// The first that fails, in the page's words: a check a later try
/// wouldn't change.
pub fn check_staged(
    staged: &Path,
    verify: impl FnOnce(&Path) -> Result<(), String>,
    maker: impl FnOnce(&Path) -> Result<(), String>,
    want: &Wanted,
) -> Result<(), NotSwapped> {
    verify(staged).map_err(|e| {
        NotSwapped::never(format!("The new app's signature doesn't check out, so nothing was installed. ({e})"))
    })?;
    maker(staged).map_err(NotSwapped::never)?;
    is_wanted_release(staged, want).map_err(NotSwapped::never)
}

/// A Mac install's checked copy of the download, in `own`/download
/// ([`copy_checked`]). A copy that fails removes the folder, an image an
/// earlier install kept for Finder included ([`end_download`]): nothing
/// uses it after that.
///
/// # Errors
///
/// [`copy_checked`]'s, in the page's words.
pub fn copy_download(src: &Path, own: &Path, file: &File) -> Result<PathBuf, String> {
    copy_checked(src, &own.join("download"), &file.name, file.size, &file.sha256).inspect_err(|_| {
        let _ = std::fs::remove_dir_all(own.join("download"));
    })
}

/// The end of a Mac install's copy of the download, `own`/download: removed
/// once the install ended, except when the image went to Finder
/// ([`swap_or_finder`]). The app has only asked `open` to mount it then, and
/// the page says it is open in Finder; the next install's copy replaces it,
/// and the end of that install removes it.
pub fn end_download<T>(own: &Path, r: &Result<T, NotSwapped>) {
    if !matches!(r, Err(e) if e.finder) {
        let _ = std::fs::remove_dir_all(own.join("download"));
    }
}

/// The last step of a Mac install, reached only once every check passed
/// ([`stage_and_swap`]): the swap, or, for an account that can't replace
/// the app here (`finder`: the words that say what to do), the image given
/// to Finder (`open`) and those words, which a later try wouldn't change.
/// So Finder only ever gets an image that passed spctl, codesign, the team
/// and the release check. That end is marked `finder`, so the image's copy
/// stays for the mounter ([`end_download`]).
///
/// # Errors
///
/// `finder`'s words, or the swap's.
pub fn swap_or_finder<T>(
    staged: &Path,
    finder: Option<&str>,
    open: impl FnOnce(),
    swap: impl FnOnce(&Path) -> Result<T, NotSwapped>,
) -> Result<T, NotSwapped> {
    match finder {
        Some(words) => {
            open();
            Err(NotSwapped { finder: true, ..NotSwapped::never(words) })
        }
        None => swap(staged),
    }
}

/// A new app installed from the app's update folder `own`: `copy` puts it
/// at `new/6529 Validator.app`, `check` checks it there (codesign, the
/// bundle ID, the team and the release: [`check_staged`]), and only then
/// `swap` puts it in place, the first step that can run it. On every way
/// out but a swap that went ahead, `new/` is removed, so an app that failed
/// its checks never stays
/// where a later run looks for the kept release ([`mend_kept`], and the
/// updater's way back). A run stopped before its checks can still leave
/// one there, so neither runs an app there that doesn't pass them. The
/// caller holds the swap mark ([`SwapMark`]), under which what an earlier
/// [`clear_dir`] moved aside goes first.
///
/// # Errors
///
/// The first step's that failed.
pub fn stage_and_swap<T>(
    own: &Path,
    copy: impl FnOnce(&Path) -> Result<(), NotSwapped>,
    check: impl FnOnce(&Path) -> Result<(), NotSwapped>,
    swap: impl FnOnce(&Path) -> Result<T, NotSwapped>,
) -> Result<T, NotSwapped> {
    sweep_left(own);
    let dir = own.join("new");
    let staged = dir.join(MAC_BUNDLE);
    clear_dir(&dir).map_err(|e| {
        NotSwapped::again(format!("{} couldn't be emptied ({e}), so nothing was installed.", dir.display()))
    })?;
    let r = std::fs::create_dir_all(&dir)
        .map_err(|e| NotSwapped::again(format!("The app couldn't make {} ({e}).", dir.display())))
        .and_then(|()| copy(&staged))
        .and_then(|()| check(&staged))
        .and_then(|()| swap(&staged));
    match r {
        Err(e) => Err(match clear_dir(&dir) {
            Ok(()) => e,
            Err(left) => {
                NotSwapped { words: format!("{} Then {} couldn't be emptied ({left}).", e.words, dir.display()), ..e }
            }
        }),
        ok => ok,
    }
}

/// Removes the folder `dir` and everything in it, even what `ditto` copied
/// read-only out of a disk image: removed; else made writable by its owner,
/// links not followed, and removed again; else moved aside within its
/// folder (`dir` with `.left-` and this process's ID), where nothing looks
/// for an app, then removed as far as it goes. `Ok` once nothing is at
/// `dir`.
///
/// # Errors
///
/// Something is still at `dir`: the last error.
pub fn clear_dir(dir: &Path) -> std::io::Result<()> {
    let gone = |r: std::io::Result<()>| match r {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    if gone(std::fs::remove_dir_all(dir)).is_ok() {
        return Ok(());
    }
    make_writable(dir);
    let Err(e) = gone(std::fs::remove_dir_all(dir)) else { return Ok(()) };
    let mut aside = dir.as_os_str().to_owned();
    aside.push(format!(".left-{}", std::process::id()));
    let aside = PathBuf::from(aside);
    let _ = std::fs::remove_dir_all(&aside);
    if std::fs::rename(dir, &aside).is_err() {
        return Err(e);
    }
    let _ = std::fs::remove_dir_all(&aside);
    Ok(())
}

/// The folders [`clear_dir`] and [`discard`] moved aside in `own` and
/// couldn't remove then (`new.left-` or `previous.old.left-` and a process
/// ID), removed as far as they go, as the Mac
/// app's swap detaches disk images an earlier run left mounted.
fn sweep_left(own: &Path) {
    let Ok(entries) = std::fs::read_dir(own) else { return };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with("new.left-") || name.starts_with("previous.old.left-") {
            let p = e.path();
            if std::fs::remove_dir_all(&p).is_err() {
                make_writable(&p);
                let _ = std::fs::remove_dir_all(&p);
            }
        }
    }
}

/// `path` and everything below it made writable by its owner; a link is
/// left as it is, and so is what it points to.
fn make_writable(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else { return };
    if meta.file_type().is_symlink() {
        return;
    }
    let mut perm = meta.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        perm.set_mode(perm.mode() | 0o200);
    }
    #[cfg(not(unix))]
    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    let _ = std::fs::set_permissions(path, perm);
    if meta.is_dir() {
        for e in std::fs::read_dir(path).into_iter().flatten().flatten() {
            make_writable(&e.path());
        }
    }
}

/// Whether the app at `bundle` is still release `from`, the release an
/// install was checked to go over, once it holds the swap mark: another
/// swap can run while it waits for the mark (the updater's, behind the
/// holder's Install now, or the other way round), and a second swap of the
/// same release would keep the first copy as the way back and lose the
/// release before. An app whose validator can't say its release counts as
/// `from`.
///
/// # Errors
///
/// The app in place is another release now, in the page's words; a later
/// try reads what is installed then.
pub fn in_place_is(bundle: &Path, from: &str) -> Result<(), NotSwapped> {
    match version_in(bundle) {
        Some(v) if v != from => {
            Err(NotSwapped::again(format!("The app in place is {v}, not {from}, so nothing was installed.")))
        }
        _ => Ok(()),
    }
}

/// Why an app on another volume than the app's own folder doesn't replace
/// itself: the swap trades and moves the apps by renames, which can't
/// cross volumes.
pub const OTHER_DISK: &str =
    "This app is on a different disk from this Mac account's home folder, so it can't replace itself.";

/// Whether `a` and `b`, or their nearest folders that exist, are on one
/// volume: `None` where it can't be told (any system but Unix).
pub fn same_volume(a: &Path, b: &Path) -> Option<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let dev = |p: &Path| p.ancestors().find_map(|q| std::fs::metadata(q).ok()).map(|m| m.dev());
        Some(dev(a)? == dev(b)?)
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        None
    }
}

/// The release of the app at `bundle`, as its validator says it: the first
/// line of `Contents/Resources/validator --version`, `validator
/// 0.1.0-rc.91 …`, given [`VERSION_SAYS_WITHIN`]. `None` for an app whose
/// validator isn't there, fails, says another thing or doesn't answer in
/// time (one being moved, or a broken one): such an app is never taken for
/// a known release. Its `release.json` says Cargo's version, "0.1.0" for
/// every candidate up to rc.26, so it names no candidate; tests' stand-in
/// apps, whose validator can't run, use it.
pub fn version_in(bundle: &Path) -> Option<String> {
    let resources = bundle.join("Contents").join("Resources");
    if let Some(v) = said_release(&resources.join("validator")) {
        return Some(v);
    }
    #[cfg(test)]
    {
        let v: Value = serde_json::from_slice(&std::fs::read(resources.join("release.json")).ok()?).ok()?;
        return v["version"].as_str().filter(|s| safe_name(s)).map(str::to_string);
    }
    #[allow(unreachable_code)]
    None
}

/// Marks the program at `path` as installed by hand: its modified time set
/// to now, its bytes untouched, so its signature holds (codesign seals
/// contents, not times). The updater keeps the installed program's file
/// identity (size, times, device and inode) and takes a new one for an
/// install by hand, which it never overrules (crates/validator, updater
/// `program_file_of`). Go back moves the kept app back as it was, so
/// without this its program would look like the one the updater saw before
/// the update, and the updater would install that update again.
///
/// # Errors
///
/// The file can't be opened, or its time set.
pub fn mark_installed_by_hand(path: &Path) -> std::io::Result<()> {
    // Unix: the owner may set the times through any descriptor.
    #[cfg(unix)]
    let f = std::fs::File::open(path)?;
    #[cfg(not(unix))]
    let f = std::fs::OpenOptions::new().write(true).open(path)?;
    f.set_modified(std::time::SystemTime::now())?;
    #[cfg(target_os = "macos")]
    f.sync_all()?;
    Ok(())
}

/// How long [`version_in`] gives a validator to say its release.
pub const VERSION_SAYS_WITHIN: Duration = Duration::from_secs(10);

/// The release `validator --version` names on its first line; `None` when
/// the program isn't there, fails, or doesn't answer in time (stopped).
fn said_release(program: &Path) -> Option<String> {
    if !program.is_file() {
        return None;
    }
    let mut child = std::process::Command::new(program)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let until = std::time::Instant::now() + VERSION_SAYS_WITHIN;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if std::time::Instant::now() < until => std::thread::sleep(Duration::from_millis(100)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let mut out = String::new();
    child.stdout.take()?.read_to_string(&mut out).ok()?;
    let v = out.lines().next()?.strip_prefix("validator ")?.split_whitespace().next()?;
    (status.success() && safe_name(v)).then(|| v.to_string())
}

/// The mark of a swap under way, in the app's update folder ([`own_dir`]):
/// the process that replaces the app's bundle (Install now, Go back, or
/// the updater's `--install-dmg` and `--roll-back`) holds it locked, so a
/// second swap waits for the next try, and the running app's watch
/// doesn't start the validator from a bundle being moved
/// ([`swap_under_way`]). The file stays: the lock, which ends with its
/// process, says whether a swap is under way, so a swap cut short leaves
/// no mark that holds.
pub const SWAP_MARK: &str = "swapping";

/// A swap's hold on [`SWAP_MARK`], for as long as it lives.
#[derive(Debug)]
pub struct SwapMark(#[allow(dead_code)] std::fs::File);

impl SwapMark {
    /// Takes the mark, trying for [`SWAP_MARK_WAIT`]: the running app
    /// holds it shared while it loads or restarts the validator's agent
    /// ([`SwapMark::shared`]).
    ///
    /// # Errors
    ///
    /// Another swap holds it, or the file can't be used; in the page's
    /// words, a passing cause.
    pub fn take(app_dir: &Path) -> Result<SwapMark, NotSwapped> {
        SwapMark::take_within(app_dir, SWAP_MARK_WAIT)
    }

    /// [`SwapMark::take`], trying for `within`.
    ///
    /// # Errors
    ///
    /// As [`SwapMark::take`].
    pub fn take_within(app_dir: &Path, within: Duration) -> Result<SwapMark, NotSwapped> {
        let until = std::time::Instant::now() + within;
        let dir = own_dir(app_dir);
        let path = dir.join(SWAP_MARK);
        let file = std::fs::create_dir_all(&dir)
            .and_then(|()| std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&path))
            .map_err(|e| {
                NotSwapped::again(format!("The app couldn't use {} ({e}), so nothing changed.", path.display()))
            })?;
        loop {
            match file.try_lock() {
                Ok(()) => {
                    let now =
                        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
                    let note = format!("{{\"pid\": {}, \"since_unix\": {now}}}\n", std::process::id());
                    // For support only: the lock is the mark.
                    let _ = file.set_len(0).and_then(|()| (&file).write_all(note.as_bytes()));
                    return Ok(SwapMark(file));
                }
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(NotSwapped::again(
                        "Another update of the app is under way, so this one didn't start. Nothing changed.",
                    ))
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(NotSwapped::again(format!(
                        "The app couldn't lock {} ({e}), so nothing changed.",
                        path.display()
                    )))
                }
            }
        }
    }

    /// The mark held shared, for as long as the guard lives: no swap can
    /// begin until it ends. `None` while a swap holds it. The running app
    /// holds it while it loads or restarts the validator's agent, so it
    /// never starts the validator from an app about to be moved.
    pub fn shared(app_dir: &Path) -> Option<SwapGuard> {
        let dir = own_dir(app_dir);
        let opened = std::fs::create_dir_all(&dir).and_then(|()| {
            std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(SWAP_MARK))
        });
        // A mark that can't be made or locked holds no swap either: no
        // swap can take it.
        let Ok(file) = opened else { return Some(SwapGuard(None)) };
        match file.try_lock_shared() {
            Ok(()) => Some(SwapGuard(Some(file))),
            Err(std::fs::TryLockError::WouldBlock) => None,
            Err(std::fs::TryLockError::Error(_)) => Some(SwapGuard(Some(file))),
        }
    }
}

/// How long a swap waits for the running app to finish with the
/// validator's agent ([`SwapMark::shared`]): its longest hold is its open,
/// about a minute at most (an agent to let go, a load, its start, a
/// restart).
pub const SWAP_MARK_WAIT: Duration = Duration::from_secs(120);

/// [`SwapMark::shared`]'s hold.
#[derive(Debug)]
pub struct SwapGuard(#[allow(dead_code)] Option<std::fs::File>);

/// The waits between tries of `launchctl bootstrap` when the app starts the
/// validator's agent after an update's swap (macOS `sys::start_agent`):
/// launchd refuses one for a moment after a bootout of the same label
/// (exit 5 or 37). About 30 seconds in all, with backoff. The updater's own
/// start after the app's run, and each of its runs, wait the same
/// (crates/validator `updater::macos::BOOTSTRAP_WAITS`).
pub const AGENT_START_WAITS: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(15),
];

/// The waits of the app's other loads of an agent (at its open, the
/// watch, the updater's agent): a few seconds, as before rc.26, so a window
/// that waits on them isn't held up.
pub const AGENT_LOAD_WAITS: [Duration; 3] = [Duration::from_secs(1); 3];

/// Quit for an update's mark in the app's update folder ([`own_dir`]): its
/// time keeps the updater, whose runs otherwise load the validator's agent
/// again when nothing runs it, from doing so while the holder replaces the
/// app in Finder: until the app next opens, which takes it off, or 12 hours
/// at most (crates/validator `updater::macos::QUIT_HOLD`).
pub const QUIT_MARK: &str = "quit-for-update";

/// Writes [`QUIT_MARK`] with the time now (Unix seconds); the updater
/// reads the file's own time.
///
/// # Errors
///
/// The folder or the file couldn't be written.
pub fn note_quit_for_update(app_dir: &Path) -> std::io::Result<()> {
    let dir = own_dir(app_dir);
    std::fs::create_dir_all(&dir)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    std::fs::write(dir.join(QUIT_MARK), format!("{now}\n"))
}

/// Takes [`QUIT_MARK`] off: the app is open, and looks after the agent.
pub fn end_quit_for_update(app_dir: &Path) {
    let _ = std::fs::remove_file(own_dir(app_dir).join(QUIT_MARK));
}

/// Whether a swap holds [`SWAP_MARK`] now, in this process or another.
pub fn swap_under_way(app_dir: &Path) -> bool {
    let Ok(file) = std::fs::File::open(own_dir(app_dir).join(SWAP_MARK)) else { return false };
    matches!(file.try_lock_shared(), Err(std::fs::TryLockError::WouldBlock))
}

/// The updater's LaunchAgent on a Mac: `validator update install-ready`
/// of the app's own validator, as this user, every [`UPDATER_EVERY_SECS`]
/// and at login (docs/releases-feed.md, section 10). It runs no
/// `validator run`, so the validator's guards never take it for the
/// validator's service.
pub const UPDATER_AGENT: &str = "io.6529.validator.updater";

/// How often launchd starts the updater: every 15 minutes.
pub const UPDATER_EVERY_SECS: u32 = 900;

/// The updater's LaunchAgent: `validator` (the app's
/// `Contents/Resources/validator`) with the validator's own `data_dir`.
/// Its words go to its own log, in its folder, which it keeps under 1 MB;
/// launchd keeps only what it writes on standard error (a panic), beside
/// the validator's logs. It is a Background job: launchd starts it every 15
/// minutes and no one waits on it (the validator's own agent is Standard
/// from 0.28.1, packaging/macos/io.6529.validator.agent.plist, once the app
/// has opened on that release). It sets no Umask: the app it moves into place
/// must stay open to every account on the Mac, and its own files are in
/// ~/Library, which is the user's alone.
pub fn updater_plist(validator: &Path, data_dir: &Path) -> String {
    let x = |p: &Path| p.display().to_string().replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let (v, d) = (x(validator), x(data_dir));
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{UPDATER_AGENT}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{v}</string>
		<string>update</string>
		<string>install-ready</string>
		<string>--data-dir</string>
		<string>{d}</string>
	</array>
	<key>StartInterval</key>
	<integer>{UPDATER_EVERY_SECS}</integer>
	<key>RunAtLoad</key>
	<true/>
	<key>ProcessType</key>
	<string>Background</string>
	<key>StandardErrorPath</key>
	<string>{d}/logs/updater-stderr.log</string>
</dict>
</plist>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("validator-app-update-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The node's own record (node-api's `install::Ready`) reads here.
    #[test]
    fn the_validators_record_reads_here() {
        let d = dir("record");
        let r = node_api::install::Ready {
            format: node_api::install::READY_FORMAT,
            version: "0.1.0-rc.11".into(),
            name: "6529-Validator-Setup-0.1.0-x64.exe".into(),
            size: 36_048_560,
            sha256: "ab".repeat(32),
            from: "0.1.0-rc.10".into(),
            previous: Some(node_api::status::UpdateFile {
                name: "6529-Validator-Setup-0.1.0-x64.exe".into(),
                size: 36_000_000,
                sha256: "cd".repeat(32),
            }),
            install: "windows".into(),
            checked_unix: 1_794_000_000,
        };
        let folder = node_api::install::dir(&d);
        assert_eq!(folder, ready_dir(&d));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join(node_api::install::READY_FILE), serde_json::to_vec(&r).unwrap()).unwrap();
        let mine = read_ready(&d, "windows").unwrap();
        assert_eq!((mine.version.as_str(), mine.name.as_str(), mine.size), ("0.1.0-rc.11", r.name.as_str(), r.size));
        assert_eq!(mine.previous.unwrap().sha256, "cd".repeat(32));
        assert!(read_ready(&d, "mac").unwrap_err().contains("another kind of install"));
        // Kinds and names as node-api writes them.
        assert_eq!(node_api::install::Install::Windows.word(), "windows");
        assert_eq!(node_api::install::Install::MacApp.word(), "mac");
        for n in ["6529-Validator-0.1.0.dmg", "../x.dmg", ".x", "a b"] {
            assert_eq!(safe_name(n), node_api::install::safe_name(n), "{n}");
        }
        // The release before, as the validator records it (node-api's
        // install::Previous), reads here too.
        let prev = node_api::install::Previous {
            format: node_api::install::READY_FORMAT,
            version: "0.1.0-rc.10".into(),
            file: r.previous.clone().unwrap(),
        };
        assert!(read_previous(&d).unwrap_err().contains("no record of the release before"));
        std::fs::write(folder.join(node_api::install::PREVIOUS_FILE), serde_json::to_vec(&prev).unwrap()).unwrap();
        let mine = read_previous(&d).unwrap();
        assert_eq!((mine.version.as_str(), mine.file.sha256.as_str()), ("0.1.0-rc.10", "cd".repeat(32).as_str()));
        std::fs::remove_file(folder.join("ready.json")).unwrap();
        assert!(read_ready(&d, "windows").unwrap_err().starts_with("The validator has no checked download."));
        std::fs::write(
            folder.join("ready.json"),
            br#"{"format":1,"version":"x","name":"../a","size":1,"sha256":"00","from":"y","install":"windows"}"#,
        )
        .unwrap();
        assert_eq!(read_ready(&d, "windows").unwrap_err(), "The validator's download record isn't valid.");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_the_newest_release_installs() {
        let r = Ready {
            format: 1,
            version: "0.1.0-rc.11".into(),
            name: "6529-Validator-0.1.0.dmg".into(),
            size: 1,
            sha256: "a".repeat(64),
            from: "0.1.0-rc.10".into(),
            previous: None,
            install: "mac".into(),
        };
        // No answer from the validator: nothing installs, and the words give
        // the download page.
        assert_eq!(is_newest(&r, None).unwrap_err(), NO_ANSWER);
        assert!(NO_ANSWER.contains("6529.io/validator") && !NO_ANSWER.contains("  "));
        let ready = json!({ "state": "READY", "version": "0.1.0-rc.11", "sha256": "a".repeat(64) });
        assert_eq!(
            is_newest(&r, Some(&json!({ "update": { "newer": true, "latest": "0.1.0-rc.11", "download": ready } }))),
            Ok(())
        );
        // The validator stopped offering it (its list marks it unsafe, say):
        // the view has no download, and the file on disk installs nothing.
        assert!(is_newest(&r, Some(&json!({ "update": { "newer": true, "latest": "0.1.0-rc.11" } })))
            .unwrap_err()
            .contains("no longer offers"));
        let other = json!({ "state": "READY", "version": "0.1.0-rc.11", "sha256": "b".repeat(64) });
        assert!(is_newest(
            &r,
            Some(&json!({ "update": { "newer": true, "latest": "0.1.0-rc.11", "download": other } }))
        )
        .is_err());
        assert_eq!(
            is_newest(&r, Some(&json!({ "update": { "newer": true, "latest": "0.1.0-rc.12" } }))).unwrap_err(),
            "The download is 0.1.0-rc.11, not 0.1.0-rc.12, the newest release. Press Update now to download it again."
        );
        assert!(is_newest(&r, Some(&json!({ "update": { "newer": false, "latest": "0.1.0-rc.11" } }))).is_err());
    }

    /// Windows, across a version drop: the app asks the updater, only when
    /// the validator says the updater holds both installers and nothing
    /// stops it.
    #[test]
    fn the_updater_goes_back_only_when_the_validator_says_it_can() {
        let st = |by: bool, blocked: Option<&str>| json!({ "update": { "go_back": "0.1.0-rc.26", "go_back_by_updater": by, "go_back_blocked": blocked } });
        assert_eq!(by_updater(Some(&st(true, None))).as_deref(), Some("0.1.0-rc.26"));
        assert_eq!(by_updater(Some(&st(false, None))), None);
        assert_eq!(by_updater(Some(&st(true, Some("no")))), None);
        assert_eq!(by_updater(Some(&json!({ "update": { "go_back": "0.1.0-rc.26" } }))), None, "an older validator");
        assert_eq!(by_updater(None), None);
        let told = Told { asked_back: Some(asked_back_words("0.1.0-rc.26")), ..Told::default() };
        assert!(told.script().contains(r#""asked_back":"The updater goes back to 0.1.0-rc.26 at its next run"#));
    }

    #[test]
    fn go_back_only_as_the_validator_allows() {
        assert_eq!(may_go_back("0.1.0-rc.10", Some(&json!({ "update": { "go_back": "0.1.0-rc.10" } }))), Ok(()));
        assert!(may_go_back("0.1.0-rc.10", Some(&json!({ "update": { "go_back": null } })))
            .unwrap_err()
            .starts_with("6529's release list no longer allows going back to 0.1.0-rc.10"));
        assert!(may_go_back("0.1.0-rc.10", Some(&json!({ "update": { "go_back": "0.1.0-rc.9" } }))).is_err());
        assert!(may_go_back("0.1.0-rc.10", Some(&json!({}))).is_err());
        assert!(may_go_back("0.1.0-rc.10", None).unwrap_err().starts_with("The validator isn't answering"));
        // The validator says why Go back waits (automatic updates off, to a
        // release before them): refused, in its words.
        let why = "Turn on Settings › About › Install updates automatically first. 0.1.0-rc.13 doesn't read that \
                   setting, so it wouldn't start.";
        let s = json!({ "update": { "go_back": "0.1.0-rc.13", "go_back_blocked": why } });
        assert_eq!(may_go_back("0.1.0-rc.13", Some(&s)), Err(why.to_string()));
        let s = json!({ "update": { "go_back": "0.1.0-rc.13", "go_back_blocked": null } });
        assert_eq!(may_go_back("0.1.0-rc.13", Some(&s)), Ok(()));
    }

    #[test]
    fn setups_exit_codes_in_plain_words() {
        let setup_result_i = |c| setup_result(c, Press::Install);
        assert_eq!(setup_result_i(0), Ok(SetupEnd::Installed));
        assert_eq!(After::of(SetupEnd::Installed), After::Stay);
        assert_eq!(After::of(SetupEnd::Restart), After::Restart);
        // 3010: not installed until Windows restarts (the old validator.exe
        // can stay beside the new release.json).
        assert_eq!(setup_result_i(3010), Ok(SetupEnd::Restart));
        assert_eq!(RESTART_WORDS, "Restart Windows to finish the update. Until then the release before keeps running.");
        assert_eq!(
            setup_result_i(1602).unwrap_err(),
            "The installer was closed before it finished. Nothing changed. Press Install now to try again."
        );
        assert_eq!(
            setup_result_i(1618).unwrap_err(),
            "Another installation was running, so this one didn't start. Nothing changed. Try again once it has finished."
        );
        assert_eq!(
            setup_result_i(1603).unwrap_err(),
            "The update didn't finish, and the release before is back. The validator starts again on it by itself, within a few minutes."
        );
        assert!(setup_result_i(1).unwrap_err().starts_with("The installer stopped with code 1."));
        // Burn's HRESULTs for the same ends.
        assert_eq!(setup_result_i(0x8007_0BC2), Ok(SetupEnd::Restart));
        assert_eq!(setup_result_i(0x8007_0642), setup_result_i(1602));
        assert_eq!(setup_result_i(0x8007_0643), setup_result_i(1603));
        assert_eq!(setup_result_i(0x8007_0652), setup_result_i(1618));
        assert_eq!(
            setup_result_i(0x8007_04C7).unwrap_err(),
            "Windows' permission prompt was closed, so nothing changed."
        );
        assert_eq!(setup_result_i(1223), setup_result_i(0x8007_04C7));
        for c in [1602, 1603, 1618, 7] {
            assert!(!setup_result_i(c).unwrap_err().contains("  "), "{c}");
        }
        // Go back's words name Go back, and the release that stays.
        assert_eq!(setup_result(1602, Press::GoBack).unwrap_err(), CLOSED_ON_GO_BACK);
        assert!(CLOSED_ON_GO_BACK.ends_with("Press Go back to try again."));
        assert!(setup_result(1603, Press::GoBack)
            .unwrap_err()
            .starts_with("Going back didn't finish, and this release stays"));
        assert_eq!(setup_result(1618, Press::GoBack), setup_result(1618, Press::Install));
        assert_eq!(setup_result(0, Press::GoBack), Ok(SetupEnd::Installed));
    }

    #[test]
    fn only_a_matching_copy_is_kept() {
        let d = dir("copy");
        let src = d.join("src.exe");
        std::fs::write(&src, b"signed installer").unwrap();
        let sha = sha256_file(&src).unwrap();
        let out = copy_checked(&src, &d.join("new"), "Setup.exe", 16, &sha).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"signed installer");
        // Another size or hash: no copy left.
        let e = copy_checked(&src, &d.join("bad"), "Setup.exe", 16, &"0".repeat(64)).unwrap_err();
        assert!(e.starts_with("The download doesn't match 6529's release list"), "{e}");
        assert!(!d.join("bad").join("Setup.exe").exists());
        assert!(copy_checked(&src, &d.join("bad"), "Setup.exe", 15, &sha).is_err());
        assert!(copy_checked(&src, &d.join("bad"), "../Setup.exe", 16, &sha).is_err());
        assert!(copy_checked(&d.join("none"), &d.join("bad"), "Setup.exe", 16, &sha).is_err());
        // Known hash.
        let abc = d.join("abc");
        std::fs::write(&abc, b"abc").unwrap();
        assert_eq!(sha256_file(&abc).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_new_app_must_be_ours_and_signed_by_this_apps_team() {
        let out = "Executable=/x/6529 Validator.app/Contents/MacOS/validator-app\nIdentifier=io.6529.validator\n\
                   Format=app bundle with Mach-O universal (x86_64 arm64)\nAuthority=Developer ID Application: 6529 \
                   Collection LLC (TEAM123456)\nTeamIdentifier=TEAM123456\n";
        let new = codesign_fields(out);
        assert_eq!(new, (Some("io.6529.validator".into()), Some("TEAM123456".into())));
        assert_eq!(same_maker(&new, &new.clone()), Ok(()));
        let other = (Some("io.6529.validator".into()), Some("OTHERTEAM1".into()));
        assert_eq!(
            same_maker(&other, &new).unwrap_err(),
            "The downloaded app isn't signed by 6529 Collection LLC, so nothing was installed."
        );
        let adhoc = codesign_fields("Identifier=io.6529.validator\nSignature=adhoc\nTeamIdentifier=not set\n");
        assert_eq!(adhoc.1, None);
        assert!(same_maker(&adhoc, &new).is_err());
        assert!(same_maker(&new, &adhoc)
            .unwrap_err()
            .starts_with("This copy of the app has no Developer ID signature"));
        let wrong = (Some("com.example.other".into()), Some("TEAM123456".into()));
        assert!(same_maker(&wrong, &new).unwrap_err().starts_with("The downloaded app isn't 6529 Validator"));
    }

    /// The team is the one TeamIdentifier line's whole value, a Developer ID
    /// team's ten capital letters and digits, compared exactly: a prefix or
    /// a suffix of this app's team, a space, no line, or two lines is no
    /// team, which refuses. The identifier is one line's whole value too.
    #[test]
    fn the_team_is_read_exactly() {
        let ours = (Some(MAC_BUNDLE_ID.to_string()), Some("TEAM123456".to_string()));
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
            assert!(same_maker(&(Some(MAC_BUNDLE_ID.into()), t), &ours).is_err(), "{bad:?}");
        }
        let two = "Identifier=io.6529.validator\nIdentifier=io.6529.validator.x\nTeamIdentifier=TEAM123456\n";
        assert_eq!(codesign_fields(two).0, None);
        assert_eq!(codesign_fields("Identifier= io.6529.validator\n").0, None);
    }

    #[test]
    fn words_from_the_page() {
        assert_eq!(Word::parse("update-install"), Some(Word::Install));
        assert_eq!(Word::parse("update-after-vote"), Some(Word::AfterVote));
        assert_eq!(Word::parse("update-cancel-wait"), Some(Word::CancelAfterVote));
        assert_eq!(Word::parse("update-rollback"), Some(Word::Rollback));
        assert_eq!(Word::parse("update-now"), None);
        let t = Told {
            previous: Some("0.1.0-rc.10".into()),
            error: Some("It's \"not\" signed.".into()),
            ..Told::default()
        };
        assert_eq!(
            t.script(),
            r#"window.appUpdate && window.appUpdate({"asked_at":null,"asked_back":null,"back_error":null,"error":"It's \"not\" signed.","installing":false,"opened":false,"previous":"0.1.0-rc.10","restart":false,"updater":null,"waiting_vote":false})"#
        );
        // A Go back's failure goes to the page as its own line.
        let back = Told { back_error: Some(CLOSED_ON_GO_BACK.into()), ..Told::default() };
        assert!(back.script().contains(&format!(r#""back_error":"{CLOSED_ON_GO_BACK}""#)), "{}", back.script());
        assert!(back.script().contains(r#""error":null"#));
    }

    fn status(now: u64, state: &str, keys: Value) -> Value {
        let today = now / 86_400;
        json!({
            "now_unix": now, "today": today, "role": "SIGNER", "signing_paused": false,
            "keys": [{ "key": { "key_id": "0xaa" } }],
            "cycles": [{ "day": today, "state": state, "window": { "opens": today * 86_400 }, "keys": keys }],
        })
    }

    #[test]
    fn the_vote_is_due_around_midnight_until_it_is_sent() {
        let day = 20_765u64 * 86_400;
        let pending = json!([{ "key_id": "0xaa", "outcome": "PENDING", "published_unix": null }]);
        // 23:50 UTC: the next day's vote starts within 15 minutes; it is the
        // one to wait for.
        let before = status(day - 10 * 60, "FINAL", json!([]));
        assert!(vote_due(&before));
        assert_eq!(vote_day(&before), Some(20_765));
        assert!(!vote_out(&before, 20_765), "no record of the next day yet");
        assert!(!vote_due(&status(day - 20 * 60, "FINAL", json!([]))));
        // 00:10: waiting for Ethereum, computing, signed and sending.
        for s in ["OPEN", "CLOSED", "COMPUTING", "SIGNED"] {
            let st = status(day + 10 * 60, s, pending.clone());
            assert!(vote_due(&st), "{s}");
            assert!(!vote_out(&st, 20_765), "{s}");
        }
        // Just after midnight, before the node has the day's record.
        let mut early = status(day + 30, "OPEN", pending.clone());
        early["cycles"] = json!([]);
        assert!(vote_due(&early));
        assert!(!vote_out(&early, 20_765));
        // Sent, or passed over today.
        let sent = json!([{ "key_id": "0xaa", "outcome": "SIGNED", "published_unix": day + 1_200 }]);
        assert!(!vote_due(&status(day + 25 * 60, "SIGNED", sent.clone())));
        assert!(vote_out(&status(day + 25 * 60, "SIGNED", sent), 20_765));
        let passed = json!([{ "key_id": "0xaa", "outcome": "NOT_SIGNED", "published_unix": null }]);
        assert!(vote_out(&status(day + 25 * 60, "SIGNED", passed), 20_765));
        // Another computer's key sent; this one's not yet.
        let other = json!([{ "key_id": "0xbb", "outcome": "SIGNED", "published_unix": day + 1_200 }]);
        assert!(vote_due(&status(day + 25 * 60, "SIGNED", other.clone())));
        assert!(!vote_out(&status(day + 25 * 60, "SIGNED", other), 20_765));
        // Two keys here: out once both are.
        let mut two = status(
            day + 25 * 60,
            "SIGNED",
            json!([
                { "key_id": "0xaa", "outcome": "SIGNED", "published_unix": day + 1_200 },
                { "key_id": "0xcc", "outcome": "PENDING", "published_unix": null }
            ]),
        );
        two["keys"] = json!([{ "key": { "key_id": "0xaa" } }, { "key": { "key_id": "0xcc" } }]);
        assert!(vote_due(&two));
        assert!(!vote_out(&two, 20_765));
        // The day went on without this computer's keys.
        assert!(vote_out(&status(day + 3 * 3600, "FINAL", json!([])), 20_765));
        // Two hours into the day: no longer offered; still not out.
        let late = status(day + 2 * 3600, "OPEN", pending.clone());
        assert!(!vote_due(&late));
        assert!(!vote_out(&late, 20_765));
        // Paused, or not a signer: nothing to wait for.
        let mut p = status(day + 600, "OPEN", pending.clone());
        p["signing_paused"] = json!(true);
        assert!(!vote_due(&p));
        assert!(vote_out(&p, 20_765));
        let mut w = status(day + 600, "OPEN", pending);
        w["role"] = json!("WATCHER");
        assert!(!vote_due(&w));
        assert!(!vote_due(&json!({})));
    }

    /// The cases the page's voteDueSoon runs too (tests/vote_cases.json).
    #[test]
    fn the_vote_rule_is_the_pages() {
        let all: Value = serde_json::from_str(include_str!("../tests/vote_cases.json")).unwrap();
        let day = 20_765u64 * 86_400;
        for c in all["cases"].as_array().unwrap() {
            let now = (day as i64 + c["t"].as_i64().unwrap()) as u64;
            let today = now / 86_400;
            let at = |s: &Value| s.as_i64().map(|t| (day as i64 + t) as u64);
            let keys: Vec<Value> = c["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| json!({ "key_id": k[0], "outcome": k[1], "published_unix": at(&k[2]) }))
                .collect();
            let mine: Vec<Value> = c["mine"]
                .as_array()
                .cloned()
                .unwrap_or_else(|| vec![json!("0xaa")])
                .into_iter()
                .map(|k| json!({ "key": { "key_id": k } }))
                .collect();
            let cycles = if c["record"] == false {
                json!([])
            } else {
                json!([{ "day": today, "state": c["state"], "window": { "opens": today * 86_400 }, "keys": keys }])
            };
            let st = json!({
                "now_unix": now, "today": today, "role": c["role"].as_str().unwrap_or("SIGNER"),
                "signing_paused": c["paused"].as_bool().unwrap_or(false), "keys": mine, "cycles": cycles,
            });
            let name = c["name"].as_str().unwrap();
            assert_eq!(vote_due(&st), c["due"].as_bool().unwrap(), "due: {name}");
            assert_eq!(vote_out(&st, vote_day(&st).unwrap()), c["out"].as_bool().unwrap(), "out: {name}");
        }
    }

    #[test]
    fn the_kept_release_is_named_by_its_record() {
        let d = dir("kept");
        assert_eq!(kept(&d), None);
        let k = Kept {
            version: "0.1.0-rc.10".into(),
            name: "6529-Validator-Setup-0.1.0-x64.exe".into(),
            sha256: Some("ab".repeat(32)),
        };
        keep(&d, &k).unwrap();
        assert_eq!(kept(&d), None, "the file itself is missing");
        std::fs::write(own_dir(&d).join("previous").join(&k.name), b"x").unwrap();
        assert_eq!(kept(&d), Some(k));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// "Install after today's vote" ends with the app: the next start
    /// finds the note once, and says so; installed or cancelled, none.
    #[test]
    fn a_wait_left_when_the_app_closed_is_said_once() {
        let d = dir("waiting");
        assert!(!wait_ended_with_the_app(&d));
        note_waiting(&d, 20_766);
        assert!(own_dir(&d).join(WAITING_FILE).is_file());
        assert!(wait_ended_with_the_app(&d), "the app closed while it waited");
        assert!(!wait_ended_with_the_app(&d), "said once");
        note_waiting(&d, 20_766);
        end_waiting(&d);
        assert!(!wait_ended_with_the_app(&d), "cancelled, installed or given up: nothing to say");
        assert!(!WAIT_ENDED_WORDS.contains("  "));
    }

    /// Windows: the installer the app installs is kept, and is the way back
    /// at the next update, only byte for byte as the validator's record says.
    #[test]
    fn the_installed_installer_is_the_next_way_back() {
        let d = dir("installed");
        let setup = d.join("Setup-rc11.exe");
        std::fs::write(&setup, b"rc.11's signed Setup.exe").unwrap();
        let sha = sha256_file(&setup).unwrap();
        let name = "6529-Validator-Setup-0.1.0-x64.exe";
        std::fs::create_dir_all(own_dir(&d).join("new")).unwrap();
        std::fs::copy(&setup, own_dir(&d).join("new").join(name)).unwrap();
        stage_installed(&d, "0.1.0-rc.11", name, &sha, &setup).unwrap();
        // Not yet running it (failed, or Windows restarts first): stays staged.
        assert_eq!(promote_installed(&d, "0.1.0-rc.10"), None);
        assert_eq!(promote_installed(&d, "0.1.0-rc.11").as_deref(), Some("0.1.0-rc.11"));
        assert!(own_dir(&d).join("installed").join(name).is_file());
        assert!(!own_dir(&d).join("installed.new").exists());
        assert!(!own_dir(&d).join("new").exists(), "the copy Setup.exe ran from is pruned");
        // The next update, rc.11 to rc.12: rc.11's installer is the way back.
        let file = File { name: name.into(), size: 24, sha256: sha.clone() };
        let ready = Ready {
            format: 1,
            version: "0.1.0-rc.12".into(),
            name: name.into(),
            size: 1,
            sha256: "a".repeat(64),
            from: "0.1.0-rc.11".into(),
            previous: Some(file.clone()),
            install: "windows".into(),
        };
        assert_eq!(keep_way_back(&d, &ready).as_deref(), Ok("0.1.0-rc.11"));
        let k = kept(&d).unwrap();
        assert_eq!((k.version.as_str(), k.sha256.as_deref()), ("0.1.0-rc.11", Some(sha.as_str())));
        // Another release running, a copy that changed, no record: none.
        let other = Ready { from: "0.1.0-rc.10".into(), ..ready.clone() };
        assert!(keep_way_back(&d, &other).unwrap_err().starts_with("the app's copy is of 0.1.0-rc.11"));
        let changed = Ready { previous: Some(File { sha256: "b".repeat(64), ..file }), ..ready.clone() };
        assert!(keep_way_back(&d, &changed).unwrap_err().starts_with("The download doesn't match"));
        assert_eq!(kept(&d).unwrap().version, "0.1.0-rc.11", "the way back kept before stays");
        let none = Ready { previous: None, ..ready.clone() };
        assert!(keep_way_back(&none_dir(&d), &none).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn none_dir(d: &Path) -> PathBuf {
        d.join("nothing-here")
    }

    #[test]
    fn the_new_app_opens_once_this_one_has_quit() {
        let c = reopen_command(4242, Path::new("/Applications/6529 Validator.app"), false);
        assert!(c.starts_with("i=0; while kill -0 4242 2>/dev/null"), "{c}");
        assert!(c.ends_with("/usr/bin/open '/Applications/6529 Validator.app'"), "{c}");
        assert!(reopen_command(1, Path::new("/x/it's.app"), false).ends_with(r#"/usr/bin/open '/x/it'\''s.app'"#));
        // An app that showed no window opens in the menu bar only.
        assert!(reopen_command(7, Path::new("/Applications/6529 Validator.app"), true)
            .ends_with("/usr/bin/open '/Applications/6529 Validator.app' --args --background"));
    }

    /// A test-feed build's test releases are signed ad hoc: the bundle ID
    /// still has to be the app's; a release build still wants the team.
    #[test]
    fn a_test_feed_build_checks_the_bundle_id_only() {
        let team = (Some(MAC_BUNDLE_ID.to_string()), Some("TEAM123456".to_string()));
        let adhoc = (Some(MAC_BUNDLE_ID.to_string()), None);
        let other = (Some("com.example.other".to_string()), None);
        assert_eq!(may_replace(&adhoc, &adhoc, true), Ok(()));
        assert!(may_replace(&other, &adhoc, true).unwrap_err().starts_with("The downloaded app isn't 6529 Validator"));
        assert!(may_replace(&adhoc, &adhoc, false).is_err());
        assert!(may_replace(&adhoc, &team, false).is_err());
        assert_eq!(may_replace(&team, &team, false), Ok(()));
        assert!(!TEST_FEED_CHECKS.contains("  "));
    }

    /// The one line the updater reads, and the exit codes it falls back on.
    #[test]
    fn the_updater_reads_one_line() {
        assert_eq!(
            ended(&Ok("6529-Validator-0.1.0-rc.15.dmg replaced".into())),
            (r#"{"outcome":"swapped","why":"","words":"6529-Validator-0.1.0-rc.15.dmg replaced"}"#.to_string(), 0)
        );
        assert_eq!(
            ended(&Err(NotSwapped::again("The validator didn't stop (still loaded), so nothing changed."))),
            (
                r#"{"outcome":"again","why":"the validator didn't stop","words":"The validator didn't stop (still loaded), so nothing changed."}"#
                    .to_string(),
                75
            )
        );
        assert_eq!(
            ended(&Err(NotSwapped::never("It isn't \"signed\"."))),
            (r#"{"outcome":"failed","why":"it isn't \"signed\"","words":"It isn't \"signed\"."}"#.to_string(), 1)
        );
        assert_eq!(usage_ended("unknown argument").1, 64);
        assert!(!ended(&Ok("a\nb".into())).0.contains('\n'), "one line");
    }

    /// The holder's line takes the reason only: no page advice, no tool's
    /// words, no second sentence.
    #[test]
    fn the_holders_line_takes_the_reason() {
        for (words, why) in [
            (
                "The new app's signature doesn't check out, so nothing was installed. (/usr/bin/codesign exited 1: x)",
                "the new app's signature doesn't check out",
            ),
            (
                "macOS doesn't accept the disk image's notarization, so nothing was installed. (spctl: rejected)",
                "macOS doesn't accept the disk image's notarization",
            ),
            (
                "The disk image has no 6529 Validator.app, so nothing was installed.",
                "the disk image has no 6529 Validator.app",
            ),
            (
                "This Mac account can't replace apps in /Applications. Nothing was installed.",
                "this Mac account can't replace apps in /Applications",
            ),
            (
                "Another update of the app is under way, so this one didn't start. Nothing changed.",
                "another update of the app is under way",
            ),
            ("No earlier release is kept on this computer.", "no earlier release is kept on this computer"),
            ("TCC said no", "TCC said no"),
        ] {
            assert_eq!(short_reason(words), why, "{words}");
        }
    }

    /// A folder with a file naming what it is, as an app stands in here.
    fn app_at(path: &Path, version: &str) {
        let res = path.join("Contents").join("Resources");
        std::fs::create_dir_all(&res).unwrap();
        std::fs::write(res.join("release.json"), format!(r#"{{"version":"{version}"}}"#)).unwrap();
    }

    /// A stand-in program at `path` that runs `script`, written by a `cp` of
    /// its own and renamed into place. A file this process wrote can't run
    /// while a child that another test thread forked meanwhile still holds
    /// it open for writing (Linux's ETXTBSY, "Text file busy"), and that
    /// run would fail as a broken validator's does (rc.14's pin CI on
    /// Ubuntu, in the updater's own test of this).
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

    /// Every app passes its checks: the stand-in for the tests that aren't
    /// about them.
    fn passes(_: &Path) -> bool {
        true
    }

    /// An app of another Developer ID team (`Contents/team` stands in for
    /// what `codesign -dv` would say), as release `version`. On Unix its
    /// validator says that release and leaves the file `ran` if anything
    /// runs it; elsewhere the tests' release.json says it.
    fn foreign_app_at(path: &Path, version: &str, ran: &Path) {
        app_at(path, version);
        std::fs::write(path.join("Contents").join("team"), "OTHERTEAM").unwrap();
        #[cfg(unix)]
        stand_in(
            &path.join("Contents").join("Resources").join("validator"),
            &format!("#!/bin/sh\ntouch '{}'\necho 'validator {version}'\n", ran.display()),
        );
        #[cfg(not(unix))]
        let _ = ran;
    }

    /// The team check as the app makes it ([`may_replace`]), with this app's
    /// team OURTEAM and the test app's from its `Contents/team`.
    fn team_check(app: &Path) -> Result<(), String> {
        let team = std::fs::read_to_string(app.join("Contents").join("team")).unwrap_or_else(|_| "OURTEAM".into());
        let mine = (Some(MAC_BUNDLE_ID.to_string()), Some("OURTEAM".to_string()));
        may_replace(&(Some(MAC_BUNDLE_ID.to_string()), Some(team)), &mine, false)
    }

    /// An app that fails the team check after it is copied out of the disk
    /// image is removed from update/new at once, so the next run's repair
    /// of a swap cut short finds nothing there to run or keep.
    #[test]
    fn a_staged_app_that_fails_its_team_check_is_removed() {
        let d = dir("staged-foreign");
        let own = own_dir(&d);
        let (new, ran) = (own.join("new"), d.join("ran"));
        // rc.13 is kept from an earlier update; rc.14 runs.
        app_at(&own.join("previous").join(MAC_BUNDLE), "0.1.0-rc.13");
        keep(&d, &Kept { version: "0.1.0-rc.13".into(), name: MAC_BUNDLE.into(), sha256: None }).unwrap();
        // The disk image's app says it is rc.14, the release the next update
        // installs over: the one that repair would keep.
        let e = stage_and_swap(
            &own,
            |s| {
                foreign_app_at(s, "0.1.0-rc.14", &ran);
                Ok(())
            },
            |s| team_check(s).map_err(NotSwapped::never),
            |_| -> Result<(), NotSwapped> { panic!("an app that failed its checks is never swapped in") },
        )
        .unwrap_err();
        assert_eq!(
            e,
            NotSwapped::never(format!("The downloaded app isn't signed by {SIGNER}, so nothing was installed."))
        );
        assert!(!new.exists(), "the app that failed its checks is still staged");
        // The next install over rc.14 repairs first.
        assert_eq!(mend_kept(&d, Some("0.1.0-rc.14"), &|a| team_check(a).is_ok()), None);
        assert!(!ran.exists(), "the staged app's validator ran");
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.13"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A record of the release kept in `dir`, as `keep` writes it in
    /// previous/.
    fn keep_in_dir(dir: &Path, version: &str) {
        std::fs::create_dir_all(dir).unwrap();
        let k = Kept { version: version.into(), name: MAC_BUNDLE.into(), sha256: None };
        std::fs::write(dir.join("previous.json"), serde_json::to_vec_pretty(&k).unwrap()).unwrap();
    }

    /// An app in the update folder runs only once it passes its checks. One
    /// of another team left in update/new by a run stopped before its
    /// checks (the updater ends one at 15 minutes) is never run or kept, and
    /// is removed by the next repair, as one in previous.old is; one kept
    /// without its record isn't asked its release.
    #[test]
    fn an_app_in_the_update_folder_runs_only_once_it_passes_its_checks() {
        let d = dir("left-foreign");
        let own = own_dir(&d);
        let (new, ran) = (own.join("new"), d.join("ran"));
        let check = |a: &Path| team_check(a).is_ok();
        app_at(&own.join("previous").join(MAC_BUNDLE), "0.1.0-rc.13");
        keep(&d, &Kept { version: "0.1.0-rc.13".into(), name: MAC_BUNDLE.into(), sha256: None }).unwrap();
        foreign_app_at(&new.join(MAC_BUNDLE), "0.1.0-rc.14", &ran);
        let said = mend_kept(&d, Some("0.1.0-rc.14"), &check);
        assert!(!ran.exists(), "the validator of an app that failed its checks ran");
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.13"));
        assert_eq!(version_in(&own.join("previous").join(MAC_BUNDLE)).as_deref(), Some("0.1.0-rc.13"));
        // Removed, so no older release's own repair (rc.14's runs it
        // unchecked) finds it there.
        assert_eq!(said.as_deref(), Some("the app in update/new failed its signature checks, so it is removed"));
        assert!(!new.exists() && !ran.exists());
        // The same in previous.old, before it would come back as the kept
        // release; a kept release that passes stays.
        let old = own.join("previous.old");
        foreign_app_at(&old.join(MAC_BUNDLE), "0.1.0-rc.14", &ran);
        keep_in_dir(&old, "0.1.0-rc.14");
        let said = mend_kept(&d, Some("0.1.0-rc.14"), &check).unwrap_or_default();
        assert!(
            said.contains("the app in update/previous.old failed its signature checks, so it is removed"),
            "{said}"
        );
        assert!(!old.exists() && !ran.exists());
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.13"));
        // Moved aside first: nothing left at either path, even read-only.
        foreign_app_at(&new.join(MAC_BUNDLE), "0.1.0-rc.14", &ran);
        read_only_tree(&new);
        let _ = mend_kept(&d, None, &check);
        assert!(!new.exists() && !ran.exists());
        // An app kept without its record.
        let _ = std::fs::remove_dir_all(&own);
        foreign_app_at(&own.join("previous").join(MAC_BUNDLE), "0.1.0-rc.14", &ran);
        assert_eq!(mend_kept(&d, None, &check), None);
        assert_eq!(mend_kept(&d, Some("0.1.0-rc.14"), &check), None);
        assert!(!ran.exists() && kept(&d).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `path`, and everything in it, made read-only, as `ditto` can copy an
    /// app out of a disk image.
    fn read_only_tree(path: &Path) {
        if path.is_dir() {
            for e in std::fs::read_dir(path).unwrap() {
                read_only_tree(&e.unwrap().path());
            }
        }
        let mut perm = std::fs::metadata(path).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            perm.set_mode(if path.is_dir() { 0o555 } else { 0o444 });
        }
        #[cfg(not(unix))]
        perm.set_readonly(true);
        std::fs::set_permissions(path, perm).unwrap();
    }

    /// update/new is emptied even when what lies there is read-only, before
    /// the copy and after a failure; one that can't be emptied stops the
    /// install, before anything is copied, with a line that names it.
    #[test]
    fn update_new_is_emptied_even_when_read_only() {
        let d = dir("staged-read-only");
        let own = own_dir(&d);
        let new = own.join("new");
        // Left by a run stopped after its copy.
        app_at(&new.join(MAC_BUNDLE), "0.1.0-rc.14");
        read_only_tree(&new);
        let e = stage_and_swap(
            &own,
            |s| {
                assert!(!s.exists(), "update/new still holds what an earlier run left");
                app_at(s, "0.1.0-rc.15");
                read_only_tree(s);
                Ok(())
            },
            |_| Err(NotSwapped::never("The new app's signature doesn't check out, so nothing was installed.")),
            |_| -> Result<(), NotSwapped> { panic!("never swapped") },
        )
        .unwrap_err();
        assert_eq!(e.words, "The new app's signature doesn't check out, so nothing was installed.");
        assert!(!new.exists(), "the read-only app that failed its checks is still staged");
        // What an earlier run moved aside and couldn't remove then goes at
        // the next install's start.
        for left in ["new.left-41", "new.left-42"] {
            app_at(&own.join(left).join(MAC_BUNDLE), "0.1.0-rc.14");
        }
        read_only_tree(&own.join("new.left-41"));
        let _ = stage_and_swap(&own, |_| Err(NotSwapped::again("x")), |_| Ok(()), |_| Ok(()));
        assert!(!own.join("new.left-41").exists() && !own.join("new.left-42").exists());
        // The app's folder itself can't be written (Unix: a user's own
        // folder made read-only).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::create_dir_all(new.join(MAC_BUNDLE)).unwrap();
            std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o555)).unwrap();
            let e = stage_and_swap(
                &own,
                |_| panic!("nothing is copied into a folder that wasn't emptied"),
                |_| Ok(()),
                |_| Ok(()),
            );
            std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
            let e = e.unwrap_err();
            assert!(e.again, "{e:?}");
            assert!(e.words.starts_with(&format!("{} couldn't be emptied (", new.display())), "{}", e.words);
            assert!(e.words.ends_with("), so nothing was installed."), "{}", e.words);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The staged app's checks run in order, each only once the one before
    /// passed: codesign, then the bundle ID and team, then the release.
    /// rc.13's app under rc.14's name passes the first two and is refused by
    /// the third, through the same function install_dmg calls, and
    /// update/new goes.
    #[test]
    fn the_staged_apps_checks_refuse_another_release_after_codesign_and_the_team() {
        let d = dir("check-staged");
        let own = own_dir(&d);
        let id = |v: &str| commit::keccak256(format!(r#"{{"version":"{v}"}}"#).as_bytes());
        let want = Wanted {
            version: "0.1.0-rc.14".into(),
            software_id: id("0.1.0-rc.14"),
            known: vec![("0.1.0-rc.13".into(), id("0.1.0-rc.13"))],
        };
        let ran = std::cell::RefCell::new(Vec::new());
        let verify = |ok: bool| {
            let ran = &ran;
            move |_: &Path| {
                ran.borrow_mut().push("codesign");
                if ok {
                    Ok(())
                } else {
                    Err("a sealed resource is missing or invalid".to_string())
                }
            }
        };
        let maker = |ok: bool| {
            let ran = &ran;
            move |_: &Path| {
                ran.borrow_mut().push("team");
                if ok {
                    Ok(())
                } else {
                    Err(format!("The downloaded app isn't signed by {SIGNER}, so nothing was installed."))
                }
            }
        };
        // Through the install's staging, as install_dmg runs it.
        let e = stage_and_swap(
            &own,
            |s| {
                app_at(s, "0.1.0-rc.13");
                Ok(())
            },
            |s| check_staged(s, verify(true), maker(true), &want),
            |_| -> Result<(), NotSwapped> { panic!("another release is never swapped in") },
        )
        .unwrap_err();
        assert!(!e.again && e.words.starts_with("The new app is 0.1.0-rc.13, not 0.1.0-rc.14"), "{}", e.words);
        assert_eq!(*ran.borrow(), ["codesign", "team"]);
        assert!(!own.join("new").exists());
        // The release itself passes all three.
        let app = d.join("other").join(MAC_BUNDLE);
        app_at(&app, "0.1.0-rc.14");
        assert_eq!(check_staged(&app, verify(true), maker(true), &want), Ok(()));
        // A signature that fails stops there; a team that fails stops there,
        // before the release is looked at (this app has no release.json).
        std::fs::remove_file(app.join("Contents").join("Resources").join("release.json")).unwrap();
        ran.borrow_mut().clear();
        let e = check_staged(&app, verify(false), maker(true), &want).unwrap_err();
        assert!(e.words.starts_with("The new app's signature doesn't check out"), "{}", e.words);
        assert_eq!(*ran.borrow(), ["codesign"]);
        ran.borrow_mut().clear();
        let e = check_staged(&app, verify(true), maker(false), &want).unwrap_err();
        assert!(e.words.starts_with("The downloaded app isn't signed by"), "{}", e.words);
        assert_eq!(*ran.borrow(), ["codesign", "team"]);
        let e = check_staged(&app, verify(true), maker(true), &want).unwrap_err();
        assert!(e.words.contains("release.json"), "{}", e.words);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The app copied out of the disk image must be the release 6529's list
    /// names: its sealed release.json hashes to the list's software ID of
    /// it, and nothing of the app runs. rc.13's own app under rc.14's name (the Mac
    /// box's case) is refused, named for what it is, and update/new goes.
    #[test]
    fn a_staged_app_of_another_release_is_refused_and_removed() {
        let d = dir("staged-other-release");
        let own = own_dir(&d);
        let (new, ran) = (own.join("new"), d.join("ran"));
        let id = |v: &str| commit::keccak256(format!(r#"{{"version":"{v}"}}"#).as_bytes());
        let want = Wanted {
            version: "0.1.0-rc.14".into(),
            software_id: id("0.1.0-rc.14"),
            known: vec![("0.1.0-rc.13".into(), id("0.1.0-rc.13"))],
        };
        let e = stage_and_swap(
            &own,
            |s| {
                foreign_app_at(s, "0.1.0-rc.13", &ran);
                Ok(())
            },
            |s| is_wanted_release(s, &want).map_err(NotSwapped::never),
            |_| -> Result<(), NotSwapped> { panic!("an app of another release is never swapped in") },
        )
        .unwrap_err();
        assert_eq!(
            e.words,
            "The new app is 0.1.0-rc.13, not 0.1.0-rc.14, the release 6529's list names for this download, so \
             nothing was installed. This release keeps running, and the app tries again with 6529's next list. Use Report a problem to tell 6529."
        );
        assert!(!e.again && !new.exists() && !ran.exists());
        // The release itself; one the list doesn't know; none named at all.
        let app = d.join("other").join(MAC_BUNDLE);
        app_at(&app, "0.1.0-rc.14");
        assert_eq!(is_wanted_release(&app, &want), Ok(()));
        app_at(&app, "0.1.0-rc.99");
        assert_eq!(
            is_wanted_release(&app, &want).unwrap_err(),
            "The new app isn't 0.1.0-rc.14, the release 6529's list names for this download, or any other \
             release on the list, so nothing was installed. This release keeps running, and the app tries again with 6529's next list. Use Report a problem to tell 6529."
        );
        let file = app.join("Contents").join("Resources").join("release.json");
        std::fs::remove_file(&file).unwrap();
        assert_eq!(
            is_wanted_release(&app, &want).unwrap_err(),
            "The new app has no release.json to say which release it is, so nothing was installed. This release keeps running, and the app tries again with 6529's next list. Use Report a problem to tell 6529."
        );
        // One that is there but can't be read says that, with the error.
        std::fs::create_dir_all(&file).unwrap();
        let e = is_wanted_release(&app, &want).unwrap_err();
        assert!(e.starts_with("The new app's release.json couldn't be read ("), "{e}");
        assert!(e.ends_with("), so nothing was installed. This release keeps running, and the app tries again with 6529's next list. Use Report a problem to tell 6529."), "{e}");
        // The release and the others as the list names them.
        let entry = |v: &str, sid: String| {
            json!({ "version": v, "channel": "test", "date": "2026-11-08", "commit": "0".repeat(40),
                    "software_id": sid, "notes": "x", "files": [] })
        };
        let hex = |b: [u8; 32]| format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
        let feed: releases::Feed = serde_json::from_value(json!({
            "format": 1, "sequence": 1, "published": "2026-11-08T00:00:00Z",
            "releases": [entry("0.1.0-rc.14", hex(id("0.1.0-rc.14"))), entry("0.1.0-rc.13", hex(id("0.1.0-rc.13")))],
        }))
        .unwrap();
        assert_eq!(Wanted::of(&feed, "0.1.0-rc.14"), Ok(want));
        assert!(Wanted::of(&feed, "0.1.0-rc.12").unwrap_err().contains("doesn't name 0.1.0-rc.12"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An account that can't replace the app gets the image in Finder only
    /// after every check passed, and never when one fails; an account that
    /// can gets the swap.
    #[test]
    fn finder_gets_the_image_only_after_the_checks() {
        let d = dir("finder-after");
        let own = own_dir(&d);
        let words = "This Mac account can't replace apps in /Applications. The download is open in Finder: choose \
                     Quit for an update in the menu, then drag the app to Applications.";
        let opened = std::cell::Cell::new(0);
        let swapped = std::cell::Cell::new(0);
        let run = |check_ok: bool, finder: Option<&str>| {
            stage_and_swap(
                &own,
                |s| {
                    app_at(s, "0.1.0-rc.15");
                    Ok(())
                },
                |_| {
                    if check_ok {
                        Ok(())
                    } else {
                        Err(NotSwapped::never("The new app's signature doesn't check out, so nothing was installed."))
                    }
                },
                |s| {
                    swap_or_finder(
                        s,
                        finder,
                        || opened.set(opened.get() + 1),
                        |_| {
                            swapped.set(swapped.get() + 1);
                            Ok(())
                        },
                    )
                },
            )
        };
        // A check that fails: nothing opens.
        let e = run(false, Some(words)).unwrap_err();
        assert!(e.words.starts_with("The new app's signature doesn't check out"), "{}", e.words);
        assert_eq!((opened.get(), swapped.get()), (0, 0));
        // Every check passed: Finder, the words, no swap, and update/new goes.
        assert_eq!(run(true, Some(words)), Err(NotSwapped { finder: true, ..NotSwapped::never(words) }));
        assert_eq!((opened.get(), swapped.get()), (1, 0));
        assert!(!own.join("new").exists());
        // An account that can replace the app: the swap.
        assert_eq!(run(true, None), Ok(()));
        assert_eq!((opened.get(), swapped.get()), (1, 1));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A copy of the next download that fails removes update/download, an
    /// image an earlier install kept for Finder included. One that works
    /// replaces it.
    #[test]
    fn a_failed_copy_removes_the_image_kept_for_finder() {
        let d = dir("dl-copy");
        let own = own_dir(&d);
        let kept_image = own.join("download").join("6529-Validator-0.1.0.dmg");
        let keep_one = || {
            std::fs::create_dir_all(kept_image.parent().unwrap()).unwrap();
            std::fs::write(&kept_image, b"the image Finder got").unwrap();
        };
        let src = d.join("ready").join("6529-Validator-0.1.0.dmg");
        std::fs::create_dir_all(src.parent().unwrap()).unwrap();
        std::fs::write(&src, b"the next release!").unwrap();
        let file = File { name: "6529-Validator-0.1.0.dmg".into(), size: 17, sha256: sha256_file(&src).unwrap() };
        // A download that doesn't match, and one that isn't there.
        keep_one();
        assert!(copy_download(&src, &own, &File { size: 16, ..file.clone() }).is_err());
        assert!(!own.join("download").exists(), "the image kept for Finder goes");
        keep_one();
        assert!(copy_download(&d.join("none.dmg"), &own, &file).is_err());
        assert!(!own.join("download").exists(), "the image kept for Finder goes");
        // A copy that works replaces it.
        keep_one();
        assert_eq!(copy_download(&src, &own, &file), Ok(kept_image.clone()));
        assert_eq!(std::fs::read(&kept_image).unwrap(), b"the next release!");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The image Finder gets is still there once the install ended: the app
    /// has only asked `open` to mount it. Any other end removes the copy.
    #[test]
    fn the_image_finder_gets_stays() {
        let d = dir("finder-keeps");
        let own = own_dir(&d);
        let dl = own.join("download");
        let image = dl.join("6529-Validator-0.1.0.dmg");
        let put = || {
            std::fs::create_dir_all(&dl).unwrap();
            std::fs::write(&image, b"image").unwrap();
        };
        let words = "This Mac account can't replace apps in /Applications. The download is open in Finder.";
        put();
        let r: Result<(), NotSwapped> = swap_or_finder(&d, Some(words), || {}, |_| Ok(()));
        assert_eq!(r.as_ref().map_err(|e| (e.words.as_str(), e.again)), Err((words, false)));
        end_download(&own, &r);
        assert!(image.is_file(), "Finder reads the image after the install ended");
        // The next install's copy replaces it, and its end removes it.
        end_download(&own, &swap_or_finder(&d, None, || {}, |_| Ok(())));
        assert!(!dl.exists());
        put();
        let failed: Result<(), NotSwapped> =
            Err(NotSwapped::never("The new app's signature doesn't check out, so nothing was installed."));
        end_download(&own, &failed);
        assert!(!dl.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Every way out of an install that didn't swap leaves no app in
    /// update/new: a copy cut short, a signature or team that fails, a swap
    /// that fails. The check runs after the copy and the swap only after
    /// the check.
    #[test]
    fn update_new_is_emptied_on_every_failure_after_the_copy() {
        let d = dir("staged-failures");
        let own = own_dir(&d);
        let new = own.join("new");
        let steps = std::cell::RefCell::new(Vec::new());
        let copy = |ok: bool| {
            let steps = &steps;
            move |s: &Path| {
                steps.borrow_mut().push("copy");
                app_at(s, "0.1.0-rc.15");
                if ok {
                    Ok(())
                } else {
                    Err(NotSwapped::again("The new app couldn't be copied out of the disk image."))
                }
            }
        };
        let check = |ok: bool| {
            let steps = &steps;
            move |s: &Path| {
                steps.borrow_mut().push("check");
                assert!(s.is_dir() && s.ends_with(Path::new("new").join(MAC_BUNDLE)), "{}", s.display());
                if ok {
                    Ok(())
                } else {
                    Err(NotSwapped::never("The new app's signature doesn't check out, so nothing was installed."))
                }
            }
        };
        let placed = d.join("in place");
        let swap = |ok: bool| {
            let (steps, placed) = (&steps, &placed);
            move |s: &Path| {
                steps.borrow_mut().push("swap");
                if ok {
                    std::fs::rename(s, placed).unwrap();
                    Ok("swapped")
                } else {
                    Err(NotSwapped::again("The validator didn't stop within 80 seconds, so nothing changed."))
                }
            }
        };
        // ditto stopped half way, codesign refused the app, the validator
        // didn't stop for the swap: each time, update/new goes.
        for (c, k, s, ran) in [
            (false, true, true, vec!["copy"]),
            (true, false, true, vec!["copy", "check"]),
            (true, true, false, vec!["copy", "check", "swap"]),
        ] {
            steps.borrow_mut().clear();
            assert!(stage_and_swap(&own, copy(c), check(k), swap(s)).is_err());
            assert_eq!(*steps.borrow(), ran);
            assert!(!new.exists(), "{ran:?}");
        }
        // A swap that went ahead: update/new is as the swap left it.
        steps.borrow_mut().clear();
        assert_eq!(stage_and_swap(&own, copy(true), check(true), swap(true)), Ok("swapped"));
        assert_eq!(*steps.borrow(), ["copy", "check", "swap"]);
        assert!(new.is_dir() && placed.is_dir());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The one-step trade as a test makes it: three renames by a path no
    /// one else uses. Like renamex_np, both paths must be there.
    fn trade(a: &Path, b: &Path) -> std::io::Result<()> {
        if !a.exists() || !b.exists() {
            return Err(std::io::ErrorKind::NotFound.into());
        }
        let t = a.with_extension("trading");
        std::fs::rename(a, &t)?;
        std::fs::rename(b, a)?;
        std::fs::rename(&t, b)
    }

    fn no_trade(_: &Path, _: &Path) -> std::io::Result<()> {
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "not APFS"))
    }

    fn other_disk(_: &Path, _: &Path) -> std::io::Result<()> {
        Err(std::io::ErrorKind::CrossesDevices.into())
    }

    /// The program in the app at `app`.
    fn program_in(app: &Path) -> PathBuf {
        app.join("Contents").join("MacOS").join(MAC_PROGRAM)
    }

    /// `path`, from the root, as a path relative to the current folder: up
    /// to the root, then down. None on another drive.
    fn relative(path: &Path) -> Option<PathBuf> {
        use std::path::Component;
        let here = std::env::current_dir().ok()?;
        let root = |p: &Path| p.components().take_while(|c| !matches!(c, Component::Normal(_))).collect::<PathBuf>();
        if root(&here) != root(path) {
            return None;
        }
        let names = |p: &Path| p.components().filter(|c| matches!(c, Component::Normal(_))).count();
        let mut r: PathBuf = std::iter::repeat_n("..", names(&here)).collect();
        r.extend(path.components().filter(|c| matches!(c, Component::Normal(_))));
        Some(r)
    }

    /// The app's update folder, and only it: an app kept in `previous/`, one
    /// in `new/` or anywhere else there, written with `.` and `..`, by a
    /// relative path or through a link; never Applications, nor a folder
    /// whose name only looks like it.
    #[test]
    fn what_lies_in_the_update_folder() {
        let d = dir("in-update");
        let own = own_dir(&d);
        let kept_app = own.join("previous").join(MAC_BUNDLE);
        let staged = own.join("new").join(MAC_BUNDLE);
        let applications = d.join("Applications").join(MAC_BUNDLE);
        for app in [&kept_app, &staged, &applications] {
            app_at(app, "0.31.1");
        }
        assert!(in_update_folder(&kept_app, &d));
        assert!(in_update_folder(&program_in(&kept_app), &d));
        assert!(in_update_folder(&staged, &d));
        assert!(in_update_folder(&own.join("previous.old").join(MAC_BUNDLE), &d), "one not there (yet) too");
        assert!(in_update_folder(&own, &d));
        assert!(!in_update_folder(&applications, &d));
        assert!(!in_update_folder(&program_in(&applications), &d));
        assert!(!in_update_folder(Path::new("/Applications/6529 Validator.app/Contents/MacOS/validator-app"), &d));
        assert!(!in_update_folder(&d, &d), "the app's own folder isn't its update folder");
        // Written with `.` and `..`.
        let roundabout = d.join("Applications").join("..").join("update").join(".").join("previous").join(MAC_BUNDLE);
        assert!(in_update_folder(&roundabout, &d));
        assert!(!in_update_folder(&own.join("..").join("Applications").join(MAC_BUNDLE), &d));
        // Names that only look like it, beside it or elsewhere.
        for other in ["update.old", "updates", "update-previous", "previous"] {
            let app = d.join(other).join("previous").join(MAC_BUNDLE);
            app_at(&app, "0.31.1");
            assert!(!in_update_folder(&app, &d), "{other}");
        }
        assert!(!in_update_folder(&d.join("Applications").join("update").join("previous").join(MAC_BUNDLE), &d));
        let named = d.join("6529 Validator");
        let lookalike = d.join("6529 Validator 2").join("update").join("previous").join(MAC_BUNDLE);
        app_at(&lookalike, "0.31.1");
        assert!(!in_update_folder(&lookalike, &named));
        assert!(in_update_folder(&own_dir(&named).join("previous").join(MAC_BUNDLE), &named));
        // From the current folder (on Windows, unless that is on another
        // drive).
        let rel = (relative(&kept_app), relative(&applications), relative(&d));
        assert!(rel.0.is_some() || cfg!(windows), "a relative path on Unix");
        if let (Some(kept_rel), Some(apps_rel), Some(d_rel)) = rel {
            assert!(kept_rel.is_relative() && d_rel.is_relative());
            assert!(in_update_folder(&kept_rel, &d));
            assert!(in_update_folder(&kept_app, &d_rel));
            assert!(in_update_folder(&kept_rel, &d_rel));
            assert!(!in_update_folder(&apps_rel, &d));
            assert!(!in_update_folder(&apps_rel, &d_rel));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // A link to the kept app from elsewhere leads into the folder.
            let desktop = d.join("Desktop");
            std::fs::create_dir_all(&desktop).unwrap();
            symlink(&kept_app, desktop.join(MAC_BUNDLE)).unwrap();
            assert!(in_update_folder(&desktop.join(MAC_BUNDLE), &d));
            assert!(in_update_folder(&program_in(&desktop.join(MAC_BUNDLE)), &d));
            // A link to an app elsewhere, in the folder: in it as written.
            symlink(&applications, own.join("linked")).unwrap();
            assert!(in_update_folder(&own.join("linked"), &d));
            // The app's folder by a link is the same folder.
            let d_link = d.with_extension("link");
            let _ = std::fs::remove_file(&d_link);
            symlink(&d, &d_link).unwrap();
            assert!(in_update_folder(&kept_app, &d_link));
            assert!(in_update_folder(&own_dir(&d_link).join("previous").join(MAC_BUNDLE), &d));
            assert!(!in_update_folder(&applications, &d_link));
            std::fs::remove_file(&d_link).unwrap();
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Folder by folder: a longer name is another folder; case counts only
    /// where asked (a Mac's disks ignore it by default); the root alone
    /// holds nothing.
    #[test]
    fn a_folder_holds_what_lies_under_it_only() {
        let (folder, app) = (Path::new("/u/update"), "6529 Validator.app");
        assert!(within(&folder.join("previous").join(app), folder, false));
        assert!(within(folder, folder, false));
        assert!(!within(Path::new("/u/updates/previous"), folder, false));
        assert!(!within(Path::new("/u/update.old/previous"), folder, false));
        assert!(!within(Path::new("/u"), folder, false));
        assert!(!within(Path::new("/u/Update/previous"), folder, false));
        assert!(within(Path::new("/u/Update/previous"), folder, true));
        assert!(!within(Path::new("/u/Updates/previous"), folder, true));
        assert!(!within(Path::new("/u/update/previous"), Path::new("/"), false));
    }

    /// The kept app, opened from the Dock after an update, pressed Install:
    /// the app it would replace is itself, in update/previous. Refused, with
    /// what to do and as a passing cause (the app in Applications installs),
    /// before anything moves: the kept app, its record, the app in
    /// Applications and the new app all stay where they are. It used to
    /// move previous/ aside with the running app in it, then find no app at
    /// its path to trade ("No such file or directory"), at every try.
    #[test]
    fn the_kept_app_never_replaces_itself() {
        let d = dir("swap-kept");
        let own = own_dir(&d);
        let applications = d.join("Applications").join(MAC_BUNDLE);
        app_at(&applications, "0.31.0");
        let staged = own.join("new").join(MAC_BUNDLE);
        app_at(&staged, "0.31.1");
        assert_eq!(swap_bundles(&d, &applications, &staged, "0.31.0", &trade), Ok(None));
        let kept_app = own.join("previous").join(MAC_BUNDLE);
        assert_eq!(version_in(&kept_app).as_deref(), Some("0.31.0"));
        fn words(nothing: &str) -> String {
            format!(
                "This copy of 6529 Validator is the one an update keeps in the app's own folder, not the app in \
                 Applications, so {nothing}. Quit it, then open 6529 Validator from Applications."
            )
        }
        assert_eq!(may_swap_out(&kept_app, &d, "nothing was installed"), Err(words("nothing was installed")));
        assert_eq!(may_swap_out(&staged, &d, "nothing changed"), Err(words("nothing changed")));
        assert_eq!(may_swap_out(&applications, &d, "nothing was installed"), Ok(()));
        // Its Install of 0.31.2, at every try and either way of swapping.
        app_at(&staged, "0.31.2");
        let ways: [Exchange<'_>; 2] = [&trade, &no_trade];
        for exchange in ways {
            let e = swap_bundles(&d, &kept_app, &staged, "0.31.0", exchange).unwrap_err();
            assert_eq!(e, NotSwapped::again(words("nothing changed")));
            assert_eq!(
                short_reason(&e.words),
                "this copy of 6529 Validator is the one an update keeps in the app's own folder, not the app in \
                 Applications"
            );
            assert_eq!(version_in(&kept_app).as_deref(), Some("0.31.0"), "the kept app stays");
            assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.31.0"));
            assert_eq!(version_in(&applications).as_deref(), Some("0.31.1"));
            assert_eq!(version_in(&staged).as_deref(), Some("0.31.2"));
            assert!(!own.join("previous.old").exists());
        }
        // One in new/ never replaces itself either.
        let other = own.join("other").join(MAC_BUNDLE);
        app_at(&other, "0.31.3");
        assert_eq!(
            swap_bundles(&d, &staged, &other, "0.31.2", &trade),
            Err(NotSwapped::again(words("nothing changed")))
        );
        assert_eq!(version_in(&staged).as_deref(), Some("0.31.2"));
        // From the app in Applications, the same install goes ahead.
        assert_eq!(swap_bundles(&d, &applications, &staged, "0.31.1", &trade), Ok(None));
        assert_eq!(version_in(&applications).as_deref(), Some("0.31.2"));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.31.1"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A copy that runs from the app's update folder opens the app in
    /// Applications instead, else the one in the holder's own Applications
    /// folder, and only one whose program is there and outside the update
    /// folder (a link back into it would open the kept copy again). A copy
    /// anywhere else opens nothing instead; with no app to open, the kept
    /// copy runs on.
    #[test]
    fn the_kept_copy_opens_the_app_in_applications_instead() {
        let d = dir("instead");
        let with_program = |app: &Path| {
            std::fs::create_dir_all(program_in(app).parent().unwrap()).unwrap();
            std::fs::write(program_in(app), "").unwrap();
        };
        let kept_app = own_dir(&d).join("previous").join(MAC_BUNDLE);
        let staged = own_dir(&d).join("new").join(MAC_BUNDLE);
        let applications = d.join("Applications").join(MAC_BUNDLE);
        let mine = d.join("home").join("Applications").join(MAC_BUNDLE);
        with_program(&kept_app);
        with_program(&staged);
        let candidates = [applications.clone(), mine.clone()];
        assert_eq!(app_instead(&program_in(&kept_app), &d, &candidates), None, "no app in either");
        // A folder without the program isn't the app.
        std::fs::create_dir_all(&applications).unwrap();
        assert_eq!(app_instead(&program_in(&kept_app), &d, &candidates), None);
        with_program(&mine);
        assert_eq!(app_instead(&program_in(&kept_app), &d, &candidates), Some(mine.clone()));
        with_program(&applications);
        assert_eq!(app_instead(&program_in(&kept_app), &d, &candidates), Some(applications.clone()));
        assert_eq!(app_instead(&program_in(&staged), &d, &candidates), Some(applications.clone()));
        // The app in either place, or anywhere else, runs as itself.
        assert_eq!(app_instead(&program_in(&applications), &d, &candidates), None);
        assert_eq!(app_instead(&program_in(&mine), &d, &candidates), None);
        assert_eq!(app_instead(&program_in(&d.join("Desktop").join(MAC_BUNDLE)), &d, &candidates), None);
        #[cfg(unix)]
        {
            std::fs::remove_dir_all(&applications).unwrap();
            std::os::unix::fs::symlink(&kept_app, &applications).unwrap();
            assert!(in_update_folder(&program_in(&applications), &d));
            assert_eq!(app_instead(&program_in(&kept_app), &d, &candidates), Some(mine.clone()));
            std::fs::remove_file(program_in(&mine)).unwrap();
            assert_eq!(app_instead(&program_in(&kept_app), &d, &candidates), None);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Install now behind the updater's swap of the same release: once it
    /// holds the mark, the app in place is the new release, not the one it
    /// was checked to go over, so it stops. A second swap of the same
    /// release would keep that release as the way back and lose the one
    /// before (the advisor's smallest proof).
    #[test]
    fn an_install_behind_another_swap_of_the_same_release_stops() {
        let d = dir("swap-twice");
        let bundle = d.join("Applications").join(MAC_BUNDLE);
        app_at(&bundle, "0.1.0-rc.14");
        let staged = own_dir(&d).join("new").join(MAC_BUNDLE);
        // The updater's swap of rc.15 over rc.14.
        assert_eq!(in_place_is(&bundle, "0.1.0-rc.14"), Ok(()));
        app_at(&staged, "0.1.0-rc.15");
        assert_eq!(swap_bundles(&d, &bundle, &staged, "0.1.0-rc.14", &trade), Ok(None));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.14"));
        // Install now, checked against rc.14 before it took the mark: stops.
        assert_eq!(
            in_place_is(&bundle, "0.1.0-rc.14"),
            Err(NotSwapped::again("The app in place is 0.1.0-rc.15, not 0.1.0-rc.14, so nothing was installed."))
        );
        // What the second swap would have done: rc.15 kept, rc.14 lost.
        app_at(&staged, "0.1.0-rc.15");
        assert_eq!(swap_bundles(&d, &bundle, &staged, "0.1.0-rc.14", &trade), Ok(None));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.15"));
        // An app that can't say its release counts as the one checked.
        std::fs::remove_file(bundle.join("Contents").join("Resources").join("release.json")).unwrap();
        assert_eq!(in_place_is(&bundle, "0.1.0-rc.14"), Ok(()));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An app on another volume than the app's folder: refused at once, not
    /// tried again, and nothing moved.
    #[test]
    fn an_app_on_another_disk_is_refused_at_once() {
        let d = dir("swap-exdev");
        let bundle = d.join("Applications").join(MAC_BUNDLE);
        app_at(&bundle, "0.1.0-rc.14");
        let staged = own_dir(&d).join("new").join(MAC_BUNDLE);
        app_at(&staged, "0.1.0-rc.15");
        assert_eq!(swap_bundles(&d, &bundle, &staged, "0.1.0-rc.14", &trade), Ok(None));
        app_at(&staged, "0.1.0-rc.16");
        let e = swap_bundles(&d, &bundle, &staged, "0.1.0-rc.15", &other_disk).unwrap_err();
        assert!(!e.again && e.words.starts_with(OTHER_DISK), "{e:?}");
        assert_eq!(short_reason(&e.words), "this app is on a different disk from this Mac account's home folder");
        assert_eq!(version_in(&bundle).as_deref(), Some("0.1.0-rc.15"));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.14"));
        assert!(!own_dir(&d).join("previous.old").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// One volume or two, as the system tells it; a path not made yet counts
    /// as its nearest folder's.
    #[test]
    fn the_volume_of_a_path() {
        let d = dir("volume");
        let t = std::env::temp_dir();
        if cfg!(unix) {
            assert_eq!(same_volume(&d, &t), Some(true));
            assert_eq!(same_volume(&d.join("not").join("yet"), &t), Some(true));
            // A system volume of its own: /proc on Linux, /dev on macOS.
            let other = if cfg!(target_os = "macos") { "/dev" } else { "/proc" };
            assert_eq!(same_volume(Path::new(other), &t), Some(false));
        } else {
            assert_eq!(same_volume(&d, &t), None);
        }
        // macOS: Applications and the home folder are one volume (the data
        // volume), so no standard install is refused.
        #[cfg(target_os = "macos")]
        if let Some(home) = std::env::var_os("HOME") {
            assert_eq!(same_volume(Path::new("/Applications"), &PathBuf::from(home)), Some(true));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The swap: the new app in place in one step, the app it replaced kept
    /// as `from`, the release kept before gone; a failure puts all back.
    #[test]
    fn the_swap_keeps_one_release_and_puts_back_on_failure() {
        let d = dir("swap-bundles");
        let bundle = d.join("Applications").join(MAC_BUNDLE);
        app_at(&bundle, "0.1.0-rc.14");
        let staged = own_dir(&d).join("new").join(MAC_BUNDLE);
        app_at(&staged, "0.1.0-rc.15");
        assert_eq!(swap_bundles(&d, &bundle, &staged, "0.1.0-rc.14", &trade), Ok(None));
        assert_eq!(version_in(&bundle).as_deref(), Some("0.1.0-rc.15"));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.14"));
        assert_eq!(version_in(&own_dir(&d).join("previous").join(MAC_BUNDLE)).as_deref(), Some("0.1.0-rc.14"));
        assert!(!staged.exists() && !own_dir(&d).join("previous.old").exists());
        // The next: rc.15 kept in place of rc.14.
        app_at(&staged, "0.1.0-rc.16");
        assert_eq!(swap_bundles(&d, &bundle, &staged, "0.1.0-rc.15", &trade), Ok(None));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.15"));
        // No new app to trade: the app and the release kept stay as they were.
        let none = own_dir(&d).join("none").join(MAC_BUNDLE);
        let e = swap_bundles(&d, &bundle, &none, "0.1.0-rc.16", &trade).unwrap_err();
        assert!(e.again && e.words.starts_with("The new app couldn't be moved into place"), "{e:?}");
        assert_eq!(version_in(&bundle).as_deref(), Some("0.1.0-rc.16"));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.15"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_failed_sync_between_renames_restores_the_installed_and_kept_releases() {
        let d = dir("swap-first-sync");
        let bundle = d.join("Applications").join(MAC_BUNDLE);
        let staged = own_dir(&d).join("new").join(MAC_BUNDLE);
        let prev = own_dir(&d).join("previous").join(MAC_BUNDLE);
        app_at(&bundle, "0.31.0");
        app_at(&staged, "0.31.1");
        swap_bundles(&d, &bundle, &staged, "0.31.0", &trade).unwrap();
        app_at(&staged, "0.31.2");
        let moves = std::cell::Cell::new(0);
        let sync = |src: &Path, dst: &Path| {
            moves.set(moves.get() + 1);
            if moves.get() == 1 {
                assert_eq!((src, dst), (bundle.as_path(), prev.as_path()));
                assert!(!bundle.exists());
                assert_eq!(version_in(&prev).as_deref(), Some("0.31.1"));
                return Err(std::io::Error::other("fixture sync"));
            }
            assert_eq!((src, dst), (prev.as_path(), bundle.as_path()));
            sync_moved(src, dst)
        };
        let err = swap_bundles_with_sync(&d, &bundle, &staged, "0.31.1", &no_trade, &sync).unwrap_err();
        assert!(err.again && err.words.contains("fixture sync"));
        assert_eq!(moves.get(), 2);
        assert_eq!(version_in(&bundle).as_deref(), Some("0.31.1"));
        assert_eq!(version_in(&staged).as_deref(), Some("0.31.2"));
        assert_eq!(kept(&d).unwrap().version, "0.31.0");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_completed_exchange_is_not_retried_when_its_sync_fails() {
        let d = dir("swap-exchanged-sync");
        let bundle = d.join("Applications").join(MAC_BUNDLE);
        let staged = own_dir(&d).join("new").join(MAC_BUNDLE);
        app_at(&bundle, "0.31.0");
        app_at(&staged, "0.31.1");
        let sync = |src: &Path, dst: &Path| {
            assert_eq!((src, dst), (staged.as_path(), bundle.as_path()));
            Err(std::io::ErrorKind::Unsupported.into())
        };
        let note = swap_bundles_with_sync(&d, &bundle, &staged, "0.31.0", &trade, &sync).unwrap().unwrap();
        assert!(note.contains("couldn't be synced"));
        assert_eq!(version_in(&bundle).as_deref(), Some("0.31.1"));
        assert_eq!(version_in(&staged).as_deref(), Some("0.31.0"));
        assert!(mend_kept(&d, Some("0.31.0"), &passes).is_some());
        assert_eq!(kept(&d).unwrap().version, "0.31.0");
        assert_eq!(mend_kept(&d, Some("0.31.0"), &passes), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_previous_backup_waits_for_the_new_record_to_be_saved() {
        let d = dir("swap-record-sync");
        let bundle = d.join("Applications").join(MAC_BUNDLE);
        let own = own_dir(&d);
        let staged = own.join("new").join(MAC_BUNDLE);
        let prev = own.join("previous").join(MAC_BUNDLE);
        let old = own.join("previous.old");
        app_at(&bundle, "0.31.0");
        app_at(&staged, "0.31.1");
        swap_bundles(&d, &bundle, &staged, "0.31.0", &trade).unwrap();
        app_at(&staged, "0.31.2");
        let sync = |src: &Path, dst: &Path| {
            if dst == prev.as_path() {
                return Err(std::io::Error::other("fixture sync"));
            }
            sync_moved(src, dst)
        };
        let note = swap_bundles_with_sync(&d, &bundle, &staged, "0.31.1", &trade, &sync).unwrap().unwrap();
        assert!(note.contains("fixture sync"));
        assert_eq!(version_in(&bundle).as_deref(), Some("0.31.2"));
        assert_eq!(version_in(&prev).as_deref(), Some("0.31.1"));
        assert_eq!(version_in(&old.join(MAC_BUNDLE)).as_deref(), Some("0.31.0"));
        assert_eq!(kept(&d), None);
        assert!(mend_kept(&d, Some("0.31.1"), &passes).is_some());
        assert_eq!(kept(&d).unwrap().version, "0.31.1");
        assert!(!old.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A volume that can't trade in one step: two renames, said in the note.
    /// A path left empty by two renames cut short gets the new app.
    #[test]
    fn without_a_one_step_trade_two_renames_do_it() {
        let d = dir("swap-two");
        let bundle = d.join("Applications").join(MAC_BUNDLE);
        app_at(&bundle, "0.1.0-rc.14");
        let staged = own_dir(&d).join("new").join(MAC_BUNDLE);
        app_at(&staged, "0.1.0-rc.15");
        let note = swap_bundles(&d, &bundle, &staged, "0.1.0-rc.14", &no_trade).unwrap().unwrap();
        assert!(note.starts_with("this volume can't trade two folders in one step"), "{note}");
        assert_eq!(version_in(&bundle).as_deref(), Some("0.1.0-rc.15"));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.14"));
        // Cut short between the two renames: no app in place.
        std::fs::remove_dir_all(&bundle).unwrap();
        app_at(&staged, "0.1.0-rc.16");
        let note = swap_bundles(&d, &bundle, &staged, "0.1.0-rc.15", &trade).unwrap().unwrap();
        assert_eq!(note, "no app was in place; the new one is now");
        assert_eq!(version_in(&bundle).as_deref(), Some("0.1.0-rc.16"));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.14"), "the release kept stays");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A Go back cut short after it moved the kept app to update/new: the
    /// next Go back still finds it, since the repair runs before the record
    /// is read. An app there that fails its checks is never found.
    #[test]
    fn a_go_back_cut_short_still_finds_the_kept_app() {
        let d = dir("go-back-cut");
        let own = own_dir(&d);
        let set_up = || {
            let _ = std::fs::remove_dir_all(&own);
            app_at(&own.join("new").join(MAC_BUNDLE), "0.1.0-rc.14");
            keep(&d, &Kept { version: "0.1.0-rc.14".into(), name: MAC_BUNDLE.into(), sha256: None }).unwrap();
        };
        set_up();
        assert_eq!(kept(&d), None, "the record alone names no app");
        let (said, k) = kept_after_mend(&d, None, &passes).unwrap();
        assert_eq!(k.map(|k| k.version).as_deref(), Some("0.1.0-rc.14"));
        assert!(said.unwrap_or_default().contains("from where a swap cut short left it"));
        assert!(own.join("previous").join(MAC_BUNDLE).is_dir() && !own.join("new").join(MAC_BUNDLE).exists());
        set_up();
        assert_eq!(kept_after_mend(&d, None, &|_| false).unwrap().1, None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Go back pressed in a copy that runs from the app's update folder (the
    /// kept app a Go back cut short left in update/new, opened from the
    /// Dock): refused before the repair, which would move that very app to
    /// update/previous. From the app in Applications the repair runs.
    #[test]
    fn go_back_in_a_copy_in_the_update_folder_moves_nothing() {
        let d = dir("go-back-kept");
        let own = own_dir(&d);
        let staged = own.join("new").join(MAC_BUNDLE);
        app_at(&staged, "0.31.0");
        keep(&d, &Kept { version: "0.31.0".into(), name: MAC_BUNDLE.into(), sha256: None }).unwrap();
        let e = kept_after_mend(&d, Some(&staged), &passes).unwrap_err();
        assert_eq!(e, NotSwapped::never(may_swap_out(&staged, &d, "nothing changed").unwrap_err()));
        assert!(e.words.ends_with("so nothing changed. Quit it, then open 6529 Validator from Applications."));
        assert!(staged.is_dir() && !own.join("previous").join(MAC_BUNDLE).exists(), "it stays where it runs");
        let applications = d.join("Applications").join(MAC_BUNDLE);
        app_at(&applications, "0.31.1");
        let (_, k) = kept_after_mend(&d, Some(&applications), &passes).unwrap();
        assert_eq!(k.map(|k| k.version).as_deref(), Some("0.31.0"));
        assert!(own.join("previous").join(MAC_BUNDLE).is_dir() && !staged.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A swap cut short at each step it can be cut at, then mended.
    #[test]
    fn a_swap_cut_short_is_mended() {
        let d = dir("mend-kept");
        let own = own_dir(&d);
        let (prev_dir, old, staged) =
            (own.join("previous"), own.join("previous.old"), own.join("new").join(MAC_BUNDLE));
        let record = |v: &str| keep(&d, &Kept { version: v.into(), name: MAC_BUNDLE.into(), sha256: None }).unwrap();
        assert_eq!(mend_kept(&d, None, &passes), None, "nothing kept, nothing to mend");
        // A going back moved the kept app to new/ and stopped there.
        app_at(&staged, "0.1.0-rc.14");
        record("0.1.0-rc.14");
        assert!(mend_kept(&d, None, &passes).unwrap().contains("from where a swap cut short left it"));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.14"));
        assert!(!staged.exists());
        // A new release staged for an install is never taken for the kept one.
        std::fs::remove_dir_all(prev_dir.join(MAC_BUNDLE)).unwrap();
        app_at(&staged, "0.1.0-rc.16");
        assert_eq!(mend_kept(&d, None, &passes), None);
        assert_eq!(mend_kept(&d, Some("0.1.0-rc.14"), &passes), None);
        assert!(staged.exists());
        let _ = std::fs::remove_dir_all(&own);
        // A swap moved previous/ aside, and the app didn't move yet.
        app_at(&prev_dir.join(MAC_BUNDLE), "0.1.0-rc.14");
        record("0.1.0-rc.14");
        std::fs::rename(&prev_dir, &old).unwrap();
        std::fs::create_dir_all(&prev_dir).unwrap();
        assert!(mend_kept(&d, None, &passes).unwrap().contains("after a swap cut short"));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.14"));
        assert!(!old.exists());
        // A going back moved the kept app to new/, and the swap then moved
        // previous/, which held only its record, aside.
        let _ = std::fs::remove_dir_all(&own);
        app_at(&staged, "0.1.0-rc.14");
        record("0.1.0-rc.14");
        std::fs::rename(&prev_dir, &old).unwrap();
        let said = mend_kept(&d, Some("0.1.0-rc.14"), &passes).unwrap();
        assert!(said.contains("after a swap cut short") && said.contains("from where a swap cut short"), "{said}");
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.14"));
        assert!(!old.exists() && !staged.exists());
        // The app moved, its record not written yet.
        std::fs::remove_file(prev_dir.join("previous.json")).unwrap();
        assert_eq!(mend_kept(&d, None, &passes).as_deref(), Some("the kept release's record is written again"));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.14"));
        assert_eq!(mend_kept(&d, None, &passes), None, "once");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The release that failed is never recorded as the kept one. A going
    /// back to rc.14 from rc.15 cut short between two renames leaves rc.15
    /// in previous/ with no record, rc.14 in new/, and rc.14's record aside.
    #[test]
    fn the_release_that_failed_is_never_kept() {
        let d = dir("mend-failed");
        let own = own_dir(&d);
        let (prev_dir, old, staged) =
            (own.join("previous"), own.join("previous.old"), own.join("new").join(MAC_BUNDLE));
        let set_up = || {
            let _ = std::fs::remove_dir_all(&own);
            keep(&d, &Kept { version: "0.1.0-rc.14".into(), name: MAC_BUNDLE.into(), sha256: None }).unwrap();
            std::fs::rename(&prev_dir, &old).unwrap();
            app_at(&prev_dir.join(MAC_BUNDLE), "0.1.0-rc.15");
            app_at(&staged, "0.1.0-rc.14");
        };
        set_up();
        // The way back to rc.14 expects rc.14: it is kept, rc.15 is gone.
        assert!(mend_kept(&d, Some("0.1.0-rc.14"), &passes).is_some());
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.14"));
        assert_eq!(version_in(&prev_dir.join(MAC_BUNDLE)).as_deref(), Some("0.1.0-rc.14"));
        // Expecting nothing: rc.15 isn't recorded while rc.14 lies in new/.
        set_up();
        let _ = mend_kept(&d, None, &passes);
        assert_ne!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.15"));
        // rc.15 alone in previous/, the way back to rc.14 expected: not kept.
        let _ = std::fs::remove_dir_all(&own);
        app_at(&prev_dir.join(MAC_BUNDLE), "0.1.0-rc.15");
        assert_eq!(mend_kept(&d, Some("0.1.0-rc.14"), &passes), None);
        assert_eq!(kept(&d), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Cut short after the one-step trade, before the app it replaced moved
    /// on: the way back to that app finds it kept.
    #[test]
    fn a_trade_cut_short_keeps_the_app_it_replaced() {
        let d = dir("mend-trade");
        let own = own_dir(&d);
        let (prev_dir, old, staged) =
            (own.join("previous"), own.join("previous.old"), own.join("new").join(MAC_BUNDLE));
        app_at(&prev_dir.join(MAC_BUNDLE), "0.1.0-rc.13");
        keep(&d, &Kept { version: "0.1.0-rc.13".into(), name: MAC_BUNDLE.into(), sha256: None }).unwrap();
        std::fs::rename(&prev_dir, &old).unwrap();
        std::fs::create_dir_all(&prev_dir).unwrap();
        app_at(&staged, "0.1.0-rc.14");
        // The updater, installing over rc.15 now in place, expects rc.15:
        // rc.13 comes back as it was, and rc.14 isn't taken for it.
        assert!(mend_kept(&d, Some("0.1.0-rc.15"), &passes).unwrap().contains("after a swap cut short"));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.13"));
        // The way back to rc.14 expects rc.14, and keeps it.
        assert!(mend_kept(&d, Some("0.1.0-rc.14"), &passes).unwrap().contains("from where a swap cut short"));
        assert_eq!(kept(&d).map(|k| k.version).as_deref(), Some("0.1.0-rc.14"));
        assert!(!staged.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The validator's own word comes first: release.json says "0.1.0" for
    /// every candidate up to rc.26.
    #[cfg(unix)]
    #[test]
    fn the_release_of_an_app_is_what_its_validator_says() {
        let d = dir("version-says");
        let app = d.join("6529 Validator.app");
        app_at(&app, "0.1.0");
        let v = app.join("Contents").join("Resources").join("validator");
        stand_in(&v, "#!/bin/sh\necho 'validator 0.1.0-rc.95 (commit 0123abcd)'\necho 'a second line'\n");
        assert_eq!(version_in(&app).as_deref(), Some("0.1.0-rc.95"));
        // A validator that fails, says something else or hangs names no
        // release (here the tests' stand-in, release.json, answers instead).
        stand_in(&v, "#!/bin/sh\nexit 3\n");
        assert_eq!(said_release(&v), None);
        stand_in(&v, "#!/bin/sh\necho 'hello'\n");
        assert_eq!(said_release(&v), None);
        stand_in(&v, "#!/bin/sh\nsleep 30\n");
        let t0 = std::time::Instant::now();
        assert_eq!(said_release(&v), None);
        // It ran (a stand-in that didn't start would answer at once), and
        // was stopped at the limit.
        assert!(t0.elapsed() >= VERSION_SAYS_WITHIN, "{:?}", t0.elapsed());
        assert!(t0.elapsed() < VERSION_SAYS_WITHIN + Duration::from_secs(5), "{:?}", t0.elapsed());
        assert_eq!(said_release(&app.join("none")), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Go back's mark: a new modified time, the same bytes.
    #[test]
    fn a_program_put_back_by_hand_gets_a_new_time() {
        let d = dir("by-hand");
        let p = d.join("validator");
        std::fs::write(&p, b"the program").unwrap();
        let old = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        std::fs::OpenOptions::new().write(true).open(&p).unwrap().set_modified(old).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().modified().unwrap(), old);
        mark_installed_by_hand(&p).unwrap();
        let now = std::fs::metadata(&p).unwrap().modified().unwrap();
        assert!(now > old + Duration::from_secs(86_400), "{now:?}");
        assert_eq!(std::fs::read(&p).unwrap(), b"the program");
        assert!(mark_installed_by_hand(&d.join("none")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_release_of_an_app_is_its_validators() {
        let d = dir("version-in");
        let app = d.join("6529 Validator.app");
        assert_eq!(version_in(&app), None);
        let res = app.join("Contents").join("Resources");
        std::fs::create_dir_all(&res).unwrap();
        std::fs::write(res.join("release.json"), br#"{"version":"0.1.0-rc.15","targets":{}}"#).unwrap();
        assert_eq!(version_in(&app).as_deref(), Some("0.1.0-rc.15"));
        std::fs::write(res.join("release.json"), br#"{"version":"../x"}"#).unwrap();
        assert_eq!(version_in(&app), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// One swap at a time, across processes; the watch sees one under way;
    /// a mark whose holder ended holds nothing.
    #[test]
    fn one_swap_at_a_time() {
        // A program another test thread starts holds a copy of every open
        // file between its fork and its exec, the mark's too, and the lock
        // goes with its last copy: on Linux, while another thread starts
        // programs, a few drops in a thousand are still held at the next
        // look. So a look after a drop waits for it, up to 5 seconds.
        let freed = |d: &Path| {
            let until = std::time::Instant::now() + Duration::from_secs(5);
            while swap_under_way(d) && std::time::Instant::now() < until {
                std::thread::sleep(Duration::from_millis(10));
            }
            !swap_under_way(d)
        };
        let d = dir("swap-mark");
        assert!(!swap_under_way(&d), "no file yet");
        let held = SwapMark::take(&d).unwrap();
        assert!(swap_under_way(&d));
        let e = SwapMark::take_within(&d, Duration::from_millis(300)).unwrap_err();
        assert!(e.again && e.words.starts_with("Another update of the app is under way"), "{e:?}");
        let note = std::fs::read_to_string(own_dir(&d).join(SWAP_MARK)).unwrap_or_default();
        // Windows locks the bytes too; elsewhere the note is readable.
        assert!(cfg!(windows) || note.contains(&format!("\"pid\": {}", std::process::id())), "{note}");
        drop(held);
        assert!(own_dir(&d).join(SWAP_MARK).is_file(), "the file stays");
        assert!(freed(&d), "a mark whose holder ended still holds");
        drop(SwapMark::take(&d).unwrap());
        assert!(freed(&d), "a mark whose holder ended still holds");
        // The running app's hold: no swap begins until it ends; none while
        // a swap holds the mark.
        let guard = SwapMark::shared(&d).unwrap();
        assert!(SwapMark::shared(&d).is_some(), "shared with another look");
        assert!(SwapMark::take_within(&d, Duration::from_millis(300)).is_err());
        drop(guard);
        let held = SwapMark::take_within(&d, Duration::from_secs(5)).unwrap();
        assert!(SwapMark::shared(&d).is_none());
        drop(held);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The updater's LaunchAgent: the app's own validator, `update
    /// install-ready` with the validator's data folder, every 15 minutes
    /// and at login; never `run`, so it is never taken for the validator.
    #[test]
    fn the_updaters_agent() {
        let p = updater_plist(
            Path::new("/Applications/6529 Validator.app/Contents/Resources/validator"),
            Path::new("/Users/a&b/Library/Application Support/6529-validator"),
        );
        let args = "<array>\n\t\t<string>/Applications/6529 Validator.app/Contents/Resources/validator</string>\n\t\t\
                    <string>update</string>\n\t\t<string>install-ready</string>\n\t\t<string>--data-dir</string>\n\t\t\
                    <string>/Users/a&amp;b/Library/Application Support/6529-validator</string>\n\t</array>";
        assert!(p.contains(args), "{p}");
        assert!(p.contains("<key>Label</key>\n\t<string>io.6529.validator.updater</string>"), "{p}");
        assert!(p.contains("<key>StartInterval</key>\n\t<integer>900</integer>"), "{p}");
        assert!(p.contains("<key>RunAtLoad</key>\n\t<true/>"), "{p}");
        assert!(!p.contains("<string>run</string>") && !p.contains("KeepAlive"), "{p}");
        // Not one of the labels the validator's guards count as its service.
        assert_ne!(UPDATER_AGENT, crate::control::MAC_AGENT);
        assert_ne!(UPDATER_AGENT, crate::control::MAC_DAEMON);
        assert_eq!(p.matches("<string>").count(), 8);
    }

    /// rc.26: the start of the validator's agent after a swap tries for
    /// about 30 seconds, each wait no shorter than the one before, as the
    /// updater's (crates/validator updater/macos.rs BOOTSTRAP_WAITS, the
    /// same numbers); the app's other loads keep their few seconds.
    #[test]
    fn the_agents_start_after_a_swap_tries_for_about_30_seconds() {
        let total: Duration = AGENT_START_WAITS.iter().sum();
        assert!((Duration::from_secs(25)..=Duration::from_secs(35)).contains(&total), "{total:?}");
        assert!(AGENT_START_WAITS.windows(2).all(|w| w[0] <= w[1]));
        assert_eq!(AGENT_LOAD_WAITS.iter().sum::<Duration>(), Duration::from_secs(3));
        let updater = include_str!("../../validator/src/updater/macos.rs");
        let at = updater.find("pub const BOOTSTRAP_WAITS").expect("the updater's waits");
        let secs: Vec<u64> = updater[at..]
            .split("];")
            .next()
            .unwrap()
            .split("Duration::from_secs(")
            .skip(1)
            .map(|s| s.split(')').next().unwrap().parse().unwrap())
            .collect();
        assert_eq!(secs, AGENT_START_WAITS.iter().map(Duration::as_secs).collect::<Vec<_>>());
    }

    /// rc.26: the app looks after the updater's LaunchAgent at its first
    /// poll, every 15 minutes, and a minute after a look that failed or
    /// found it busy; the page hears why it failed from the second failed
    /// look in a row (one that passes never shows) until a look works, and
    /// the log hears each failure once.
    #[test]
    fn the_app_looks_after_the_updater_and_tells_the_page_why_it_failed() {
        let mut l = UpdaterLook::default();
        assert!(l.due(0), "the first poll");
        assert_eq!(l.looked(0, UpdaterSet::Done(Some("updater: loaded".into()))).as_deref(), Some("updater: loaded"));
        assert_eq!(l.failed, None);
        assert!(!l.due(UPDATER_LOOK_EVERY - 1) && l.due(UPDATER_LOOK_EVERY));
        let failed =
            || UpdaterSet::Failed { words: updater_unloaded_words("exit code 5"), log: "updater: no (5)".into() };
        let t = UPDATER_LOOK_EVERY;
        assert_eq!(l.looked(t, failed()).as_deref(), Some("updater: no (5)"));
        assert_eq!(l.failed, None, "one failed look isn't told: launchd refuses a label for a moment");
        assert!(!l.due(t + UPDATER_LOOK_AGAIN - 1) && l.due(t + UPDATER_LOOK_AGAIN), "a minute later");
        assert_eq!(l.looked(t + 60, failed()), None, "the same failure is logged once");
        assert_eq!(l.failed.as_deref(), Some(updater_unloaded_words("exit code 5").as_str()), "the second is told");
        // A failure that passed: nothing told.
        let mut once = UpdaterLook::default();
        once.looked(0, failed());
        assert_eq!(
            once.looked(60, UpdaterSet::Done(Some("updater: loaded".into()))).as_deref(),
            Some("updater: loaded")
        );
        once.looked(60 + UPDATER_LOOK_EVERY, failed());
        assert_eq!(once.failed, None, "a failure after a look that worked starts again from one");
        // Busy (the updater runs): nothing to tell the page, looked at again
        // in a minute.
        assert_eq!(l.looked(t + 120, UpdaterSet::Busy("updater: busy".into())).as_deref(), Some("updater: busy"));
        assert_eq!((l.failed.as_deref(), l.due(t + 180)), (None, true));
        assert_eq!(l.looked(t + 180, UpdaterSet::Busy("updater: busy".into())), None);
        assert_eq!(
            l.looked(t + 240, UpdaterSet::Done(Some("updater: loaded".into()))).as_deref(),
            Some("updater: loaded")
        );
        assert_eq!(l.looked(t + 240 + UPDATER_LOOK_EVERY, UpdaterSet::Done(None)), None);
        assert_eq!(
            l.looked(t + 300 + UPDATER_LOOK_EVERY, failed()).as_deref(),
            Some("updater: no (5)"),
            "a new failure"
        );
        // The page's words: the app's steps for a refusal its owner
        // explains, kept last; else the error, and that it tries again.
        assert_eq!(
            updater_unloaded_words("exit code 5"),
            "Automatic updates aren't set up: macOS didn't start the updater (exit code 5). In System Settings, open \
             General, then Login Items (Login Items & Extensions on newer macOS). Under Allow in the Background, \
             turn on 6529 Collection LLC (the maker of 6529 Validator). The app tries again in a minute."
        );
        let plain =
            "/Users/a/Library/LaunchAgents/io.6529.validator.updater.plist: No space left on device (os error 28)";
        assert_eq!(
            updater_unwritten_words(plain, plain),
            format!("Automatic updates aren't set up: {plain}. The app tries again in a minute.")
        );
        let steps = "Your LaunchAgents folder doesn't let you add files, so 6529 Validator can't add its background \
                     item. Quit 6529 Validator from the menu bar (Quit app), run this line in Terminal, then open the \
                     app again: chmod u+rwx ~/Library/LaunchAgents";
        assert_eq!(updater_unwritten_words(steps, "log"), format!("Automatic updates aren't set up. {steps}"));
        // The page hears it.
        let told = Told { updater: Some(updater_unloaded_words("exit code 5")), ..Told::default() };
        assert!(told.script().contains(r#""updater":"Automatic updates aren't set up: macOS didn't start"#));
    }

    /// Every word of the app's that sends a Mac's holder to let it run in
    /// the background names the switch as macOS lists it: under Allow in the
    /// Background, the developer the app's Developer ID names, not the app.
    #[test]
    fn the_background_switch_is_named_as_macos_lists_it() {
        assert_eq!(SIGNER, "6529 Collection LLC");
        let switch = allow_in_background();
        assert_eq!(
            switch,
            "In System Settings, open General, then Login Items (Login Items & Extensions on newer macOS). Under \
             Allow in the Background, turn on 6529 Collection LLC (the maker of 6529 Validator)."
        );
        assert_eq!(
            agent_not_loaded_words(),
            format!("6529 Validator needs your permission to run in the background. {switch} Then open the app again.")
        );
        for words in [agent_not_loaded_words(), updater_unloaded_words("exit code 5")] {
            assert!(words.contains(&switch), "{words}");
            assert!(!words.contains("Allow 6529 Validator") && !words.contains("Allow it in"), "{words}");
        }
    }

    /// The window's words at the app's open come from
    /// [`agent_not_loaded_words`], not from a copy of its own: sys/macos.rs
    /// compiles on macOS alone, so its text is read here.
    #[test]
    fn the_mac_open_says_the_shared_words() {
        let mac = include_str!("sys/macos.rs");
        assert!(mac.contains("update::agent_not_loaded_words()"), "prepare's words");
        assert!(!mac.contains("Allow it in System"), "the old words, which named a switch macOS doesn't list");
    }

    /// The words name the maker's switch because none of the app's
    /// background items names the app it belongs to
    /// (AssociatedBundleIdentifiers): with it, macOS lists the app's own
    /// name, and [`allow_in_background`] would have to change.
    #[test]
    fn no_background_item_names_its_app() {
        let agent = include_str!("../../../packaging/macos/io.6529.validator.agent.plist");
        let app = "/Applications/6529 Validator.app/Contents";
        let updater = updater_plist(Path::new(&format!("{app}/Resources/validator")), Path::new("/d"));
        let login = crate::autostart::mac_plist(Path::new(&format!("{app}/MacOS/validator-app")));
        let items = [("the agent", agent.to_string()), ("the updater", updater), ("Start at login", login)];
        for (item, plist) in items {
            assert!(!plist.contains("AssociatedBundleIdentifiers"), "{item}: the words change with it");
        }
    }

    /// rc.26: an updater launchd has loaded that the validator says hasn't
    /// run for an hour, with the app open: started once; still silent at
    /// the next look, the page says it's stuck and how to report it, as
    /// opening the app can't help.
    #[test]
    fn a_loaded_updater_silent_for_an_hour_is_started_once_then_reported() {
        use LoadedUpdater::{Kick, Leave, Stuck, Watch};
        assert_eq!(loaded_updater(false, false, false), Leave);
        assert_eq!(loaded_updater(false, true, true), Leave, "it ran since");
        assert_eq!(loaded_updater(true, false, false), Kick);
        assert_eq!(loaded_updater(true, false, true), Watch, "running now: looked at again soon");
        assert_eq!(loaded_updater(true, true, false), Stuck);
        assert_eq!(loaded_updater(true, true, true), Stuck);
        // The status's word for it.
        let st = |state: &str, blocked: &str| json!({ "update": { "auto": { "state": state, "blocked": blocked } } });
        assert!(node_says_updater_silent(&st("BLOCKED", MAC_NO_UPDATER)));
        assert!(!node_says_updater_silent(&st("BLOCKED", MAC_NOT_SET_UP)));
        assert!(!node_says_updater_silent(&st("READY", MAC_NO_UPDATER)));
        assert!(!node_says_updater_silent(&json!({})));
        assert_eq!(
            [MAC_NOT_SET_UP, MAC_NO_UPDATER],
            [node_api::install::MAC_NOT_SET_UP, node_api::install::MAC_NO_UPDATER],
            "the node's own lines"
        );
        // The looks: started, looked at again in five minutes; still silent,
        // stuck, told from the second look in a row; once it runs, nothing.
        let mut l = UpdaterLook::default();
        assert!(!l.kicked());
        l.looked(0, UpdaterSet::Kicked("updater: started".into()));
        assert!(l.kicked() && !l.due(UPDATER_KICK_WAIT - 1) && l.due(UPDATER_KICK_WAIT));
        let stuck = || UpdaterSet::Failed { words: UPDATER_STUCK_WORDS.into(), log: "updater: stuck".into() };
        l.looked(UPDATER_KICK_WAIT, stuck());
        assert!(l.kicked() && l.failed.is_none());
        l.looked(UPDATER_KICK_WAIT + UPDATER_LOOK_AGAIN, stuck());
        assert_eq!(l.failed.as_deref(), Some(UPDATER_STUCK_WORDS));
        l.looked(UPDATER_KICK_WAIT + 2 * UPDATER_LOOK_AGAIN, UpdaterSet::Done(None));
        assert!(!l.kicked() && l.failed.is_none());
        assert!(UPDATER_STUCK_WORDS.contains("Report a problem") && UPDATER_STUCK_WORDS.contains("updater.log"));
        assert!(UPDATER_STUCK_WORDS.ends_with("(in Finder, choose Go › Go to Folder and paste the path)."));
        assert!(!UPDATER_STUCK_WORDS.contains("Open the 6529 Validator app"));
    }

    /// rc.26: Quit for an update leaves its mark, with the time, where the
    /// updater looks (its folder's parent's `update/`); the next open takes
    /// it off.
    #[test]
    fn quit_for_an_update_leaves_a_mark_until_the_app_opens() {
        let d = dir("quit-mark");
        note_quit_for_update(&d).unwrap();
        let mark = d.join("update").join(QUIT_MARK);
        let at: u64 = std::fs::read_to_string(&mark).unwrap().trim().parse().unwrap();
        assert!(at > 1_700_000_000, "{at}");
        let updater = include_str!("../../validator/src/updater/macos.rs");
        assert!(updater.contains(&format!("const QUIT_MARK: &str = \"{QUIT_MARK}\";")), "the updater's name for it");
        end_quit_for_update(&d);
        assert!(!mark.exists());
        end_quit_for_update(&d);
        let _ = std::fs::remove_dir_all(&d);
    }
}
