//! 6529's signed release list, as the app checks it before Install and Go
//! back (`docs/releases-feed.md`, sections 8.3 and 8.5).
//!
//! The validator's record of its download (`run/update/ready.json`), its
//! record of the release before (`previous.json`) and its status are its
//! word. A validator in error, or one someone broke into, could offer an
//! older 6529 installer as the newest release: it carries 6529's signature
//! as the newest does. So the app reads the list the validator holds, from
//! its copy in `run/update/` ([`LIST_FILE`]), and checks it as the
//! automatic updater does, with the same code and keys:
//!
//! - 6529's signature and its post-quantum co-signature, with the keys
//!   built into this release (`releases::TRUSTED`; tests pass their own):
//!   a list without a co-signature that verifies is refused like one that
//!   doesn't verify, and so is such a list the app kept before;
//! - a sequence never below the newest list the app verified before, which
//!   it keeps in its own folder ([`KEPT_FILE`]), from each look at the
//!   validator ([`Follow`]) as well as from each press;
//! - then the list's own word on the file ([`file_to_install`]) or on the
//!   release to go back to ([`way_back`]).
//!
//! What this holds against differs by system. On Windows the validator's
//! service runs as its own account, which can't write the app's folder or
//! sign a list: a validator someone broke into can't steer Install or Go
//! back. On a Mac the validator runs as the holder, who owns the app's
//! folder and the app, so this guards against a validator in error, not
//! one someone broke into (the updater's `--install-dmg` is that holder's
//! to run too).
//!
//! Every check fails toward not installing. For Go back only, a validator's
//! copy that doesn't verify gives way to the list the app kept, as the
//! updater's way back does: a release that failed can leave it broken.

use crate::update::{File, Ready};
use releases::{Feed, Held, Trust};
use std::io::{Read, Write};
use std::path::Path;

/// The validator's copy of the list it holds, in `run/update/` (node-api's
/// `install::LIST_FILE`).
pub const LIST_FILE: &str = "releases.envelope";

/// The newest list the app verified, in its own update folder
/// (`update::own_dir`): no older one is taken after it.
pub const KEPT_FILE: &str = "list.envelope";

/// The most of either file read: a list and its signature fit in 60 KiB.
const MAX_BYTES: u64 = 256 * 1024;

/// Why the validator's list can't be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// There is no copy, or it can't be read.
    NoList,
    /// It doesn't verify with this release's keys (its co-signature
    /// included), or isn't a list.
    Unverified(releases::Error),
    /// The validator and the app have different lists at one sequence.
    Conflict(u64),
    /// A newer list couldn't be saved in the app's own folder.
    Unrecorded,
    /// Its sequence is below the list the app kept.
    Older {
        /// The validator's.
        held: u64,
        /// The app's.
        kept: u64,
    },
}

impl Refused {
    /// What is wrong, as a clause for the log.
    pub fn what(&self) -> String {
        match self {
            Refused::NoList => "the validator has no copy of 6529's release list for the app to check".into(),
            Refused::Conflict(n) => format!("two copies of 6529's release list number {n} disagree"),
            Refused::Unrecorded => "the app couldn't save 6529's release list".into(),
            Refused::Unverified(e) => format!("6529's release list on this computer doesn't verify ({e})"),
            Refused::Older { held, kept } => format!(
                "the validator's copy of 6529's release list (number {held}) is older than the one the app checked \
                 before (number {kept})"
            ),
        }
    }

    /// What the holder can do. The validator writes its copy as it starts
    /// and with each newer list, and checks for one every hour.
    pub fn next(&self) -> &'static str {
        match self {
            // Refused for its co-signature alone: a list from 6529.io with
            // one replaces it at the validator's next check.
            Refused::Unverified(e) if e.is_co_signature() => {
                "Try again once the validator has checked for new releases. It checks every hour."
            }
            Refused::NoList | Refused::Unverified(_) => {
                "Stop the validator service from the app's menu, start it again, then try again."
            }
            Refused::Unrecorded => "Check that the app can write to its folder and try again.",
            Refused::Conflict(_) | Refused::Older { .. } => {
                "Try again once the validator has checked for new releases. It checks every hour."
            }
        }
    }

    /// In the page's words: what is wrong, what didn't happen (`done`:
    /// "nothing was installed"), and what to do.
    pub fn words(&self, done: &str) -> String {
        let what = self.what();
        let mut c = what.chars();
        let first: String = c.next().map(|f| f.to_uppercase().collect()).unwrap_or_default();
        format!("{first}{}, so {done}. {}", c.as_str(), self.next())
    }
}

/// At most [`MAX_BYTES`] of the file at `path`.
fn read_capped(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?.take(MAX_BYTES).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// An envelope verified with `trust`, its co-signature too: the updater's
/// two steps.
fn verify(envelope: &[u8], trust: Trust<'_>) -> Result<Held, releases::Error> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    releases::envelope::decode(envelope).and_then(|(json, sig)| Held::verify_at(json, sig, trust, now))
}

/// The list the app kept in `app_dir`, verified again with `trust`: one
/// kept before this release, without the co-signature, is none.
pub fn kept(app_dir: &Path, trust: Trust<'_>) -> Option<Feed> {
    let bytes = read_capped(&crate::update::own_dir(app_dir).join(KEPT_FILE)).ok()?;
    verify(&bytes, trust).ok().map(|h| h.feed)
}

/// One read, check and keep of the app's list at a time: the poller's
/// look and a press run on different threads, and each keeps only a list
/// newer than the one it read.
static TAKING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Each write's own temporary name in this process.
static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Keeps `envelope` as [`KEPT_FILE`], whole: a file of its own, made new
/// under a name no other write uses, then a rename over the one before.
fn keep(app_dir: &Path, envelope: &[u8]) -> std::io::Result<()> {
    let dir = crate::update::own_dir(app_dir);
    std::fs::create_dir_all(&dir)?;
    let n = WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dir.join(format!(".{KEPT_FILE}.{}.{n}.tmp", std::process::id()));
    let written = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(envelope)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, dir.join(KEPT_FILE))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// The validator's list (in `data_dir`), verified with `trust`, and never
/// older than the list the app kept in `app_dir`; a newer one is kept in
/// its place. `log` says when it can't be kept.
///
/// # Errors
///
/// Why it can't be used.
pub fn from_validator(data_dir: &Path, app_dir: &Path, trust: Trust<'_>, log: &dyn Fn(&str)) -> Result<Feed, Refused> {
    take(data_dir, app_dir, trust, log).map(|(feed, _)| feed)
}

/// [`from_validator`], and whether the list was kept as the app's newest.
fn take(data_dir: &Path, app_dir: &Path, trust: Trust<'_>, log: &dyn Fn(&str)) -> Result<(Feed, bool), Refused> {
    let _one = TAKING.lock().unwrap_or_else(|p| p.into_inner());
    let bytes = read_capped(&crate::update::ready_dir(data_dir).join(LIST_FILE)).map_err(|_| Refused::NoList)?;
    let held = verify(&bytes, trust).map_err(Refused::Unverified)?;
    let prior = kept(app_dir, trust);
    let floor = prior.as_ref().map_or(0, |f| f.sequence);
    if held.feed.sequence == floor && prior.as_ref().is_some_and(|f| f != &held.feed) {
        return Err(Refused::Conflict(floor));
    }
    if held.feed.sequence < floor {
        return Err(Refused::Older { held: held.feed.sequence, kept: floor });
    }
    let mut raised = false;
    if held.feed.sequence > floor {
        match keep(app_dir, &bytes) {
            Ok(()) => raised = true,
            Err(e) => {
                log(&format!(
                    "update: 6529's release list {} couldn't be kept in the app's folder ({e})",
                    held.feed.sequence
                ));
                return Err(Refused::Unrecorded);
            }
        }
    }
    Ok((held.feed, raised))
}

/// The app's look at the validator's copy between presses, so its floor
/// follows the validator's lists as they come and a press can't be handed
/// an older one than the app has seen. Each look reads only the file's size
/// and time; a copy that changed is verified and, when newer, kept.
#[derive(Debug, Default)]
pub struct Follow {
    /// The copy's size and modified time at the last look that read it.
    seen: Option<(u64, Option<std::time::SystemTime>)>,
}

impl Follow {
    /// One look, with `trust`; `log` gets a line when a newer list is kept,
    /// or when a changed copy is refused.
    pub fn look(&mut self, data_dir: &Path, app_dir: &Path, trust: Trust<'_>, log: &dyn Fn(&str)) {
        let path = crate::update::ready_dir(data_dir).join(LIST_FILE);
        let stamp = std::fs::metadata(&path).ok().map(|m| (m.len(), m.modified().ok()));
        if stamp.is_none() || stamp == self.seen {
            return;
        }
        self.seen = stamp;
        match take(data_dir, app_dir, trust, log) {
            Ok((feed, true)) => {
                log(&format!("update: 6529's release list {} is kept; the app takes no older one", feed.sequence))
            }
            Ok(_) | Err(Refused::NoList) => {}
            Err(why) => log(&format!("update: {}", why.what())),
        }
    }
}

/// For Go back: the validator's list ([`from_validator`]), else the list
/// the app kept.
///
/// # Errors
///
/// Why the validator's can't be used, when the app kept none.
pub fn for_going_back(data_dir: &Path, app_dir: &Path, trust: Trust<'_>, log: &dyn Fn(&str)) -> Result<Feed, Refused> {
    from_validator(data_dir, app_dir, trust, log).or_else(|why| {
        if matches!(why, Refused::Conflict(_) | Refused::Unrecorded) {
            return Err(why);
        }
        let feed = kept(app_dir, trust).ok_or_else(|| why.clone())?;
        log(&format!("update: {}; Go back uses the list the app kept, number {}", why.what(), feed.sequence));
        Ok(feed)
    })
}

/// Whether `name` is the file this install (`windows` or `mac`) takes:
/// node-api's `install::Install::takes`, which a test holds this to.
pub fn takes(install: &str, name: &str) -> bool {
    crate::update::safe_name(name)
        && match install {
            "windows" => name.starts_with("6529-Validator-Setup-") && name.ends_with("-x64.exe"),
            "mac" => name.starts_with("6529-Validator-") && name.ends_with(".dmg"),
            _ => false,
        }
}

/// The one file of `version` in `feed` for this install, as node-api's
/// `install::Install::pick` finds it: `None` when the list names none, or
/// more than one.
fn pick(feed: &Feed, version: &str, install: &str) -> Option<File> {
    let r = feed.releases.iter().find(|r| r.version == version)?;
    let mut it =
        r.files.iter().filter(|f| takes(install, &f.name) && f.size > 0 && crate::update::is_sha256(&f.sha256));
    let one = it.next()?;
    it.next().is_none().then(|| File { name: one.name.clone(), size: one.size, sha256: one.sha256.clone() })
}

/// The validator's download as `feed` names it: `ready`'s release must be
/// the newest the list offers this one (`current`), above it, neither
/// listed unsafe nor below the list's minimum (`releases::may_install`),
/// and its one file for this install must be `ready`'s, by name, size and
/// SHA-256. The file, as the list gives it.
///
/// # Errors
///
/// In the page's words: nothing installs.
pub fn file_to_install(feed: &Feed, ready: &Ready, current: &str) -> Result<File, String> {
    let v = &ready.version;
    if !feed.releases.iter().any(|r| &r.version == v) {
        return Err(format!("6529's release list doesn't name {v}, so nothing was installed."));
    }
    // This release as the list names it, so its channel is the list's.
    let own = feed.releases.iter().find(|r| r.version == current).and_then(|r| r.software_id());
    let a = releases::assess(feed, &releases::Build { software_id: own, version: current });
    // The newest offered is above this release whenever `newer` holds.
    match a.latest.as_ref().filter(|_| a.newer).map(|r| r.version.as_str()) {
        Some(l) if l == v => {}
        Some(l) => {
            return Err(format!(
                "The download is {v}, not {l}, the newest release. Press Update now to download it again."
            ))
        }
        None => return Err(format!("{v} isn't newer than this release ({current}), so nothing was installed.")),
    }
    if !releases::may_install(feed, v) {
        return Err(format!(
            "6529's release list no longer allows installing {v} from here, so nothing was installed. The download \
             page at 6529.io/validator has the release to install."
        ));
    }
    let file = pick(feed, v, &ready.install).ok_or_else(|| {
        format!("6529's release list names no one file of {v} for this computer, so nothing was installed.")
    })?;
    if (file.name.as_str(), file.size, file.sha256.as_str()) != (ready.name.as_str(), ready.size, ready.sha256.as_str())
    {
        return Err(format!(
            "The validator's download isn't the file 6529's release list names for {v}, so nothing was installed. \
             Press Update now to download it again."
        ));
    }
    Ok(file)
}

/// Whether `feed` lets this computer, on `current`, go back to `version`
/// on `day` (Unix days): `releases::may_go_back`, with the chain's floors
/// on every network, as the updater applies it. On Windows (`install`),
/// the installer of `version` the list names, to check the kept one
/// against; the Mac keeps an app, not a file.
///
/// # Errors
///
/// In the page's words: nothing changes.
pub fn way_back(feed: &Feed, version: &str, current: &str, day: u32, install: &str) -> Result<Option<File>, String> {
    if !releases::may_go_back(feed, version, current, day, true) {
        return Err(format!(
            "6529's release list doesn't allow going back to {version}, so nothing changed. Install the newest \
             release instead."
        ));
    }
    if install != "windows" {
        return Ok(None);
    }
    pick(feed, version, install).map(Some).ok_or_else(|| {
        format!("6529's release list names no installer of {version} for this computer, so nothing changed.")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The app's file rule is node-api's, which the validator downloads by.
    #[test]
    fn this_app_takes_the_files_node_api_takes() {
        use node_api::install::Install;
        let names = [
            "6529-Validator-Setup-0.1.0-x64.exe",
            "6529-Validator-Setup-0.1.0-rc.15-x64.exe",
            "6529-Validator-Setup-0.1.0-arm64.exe",
            "6529-Validator-0.1.0-x64.msi",
            "6529-Validator-0.1.0.dmg",
            "6529-Validator-0.1.0-rc.15.dmg",
            "6529-validator_0.1.0_amd64.deb",
            "6529-validator_0.1.0_arm64.deb",
            "6529-Validator-0.1.0-x86_64.AppImage",
            "NOTES.md",
            "../6529-Validator-0.1.0.dmg",
            ".6529-Validator-Setup-0.1.0-x64.exe",
            "",
        ];
        for n in names {
            assert_eq!(takes("windows", n), Install::Windows.takes(n), "{n}");
            assert_eq!(takes("mac", n), Install::MacApp.takes(n), "{n}");
            assert!(!takes("deb", n), "{n}");
        }
        assert_eq!((Install::Windows.word(), Install::MacApp.word()), ("windows", "mac"));
        assert_eq!(LIST_FILE, node_api::install::LIST_FILE);
    }

    #[test]
    fn a_refusal_says_what_didnt_happen_and_what_to_do() {
        let older = Refused::Older { held: 4, kept: 5 };
        let co = Refused::Unverified(releases::Error::NoCoSignature);
        for r in [Refused::NoList, Refused::Unverified(releases::Error::BadSignature), older, co.clone()] {
            let w = r.words("nothing changed");
            assert!(w.contains(", so nothing changed. ") && w.ends_with(r.next()), "{w}");
            assert!(w.contains("release list") && !w.contains("  "), "{w}");
        }
        assert_eq!(
            Refused::Unverified(releases::Error::BadSignature).words("nothing was installed"),
            "6529's release list on this computer doesn't verify (its signature is not 6529's), so nothing was \
             installed. Stop the validator service from the app's menu, start it again, then try again."
        );
        assert_eq!(
            Refused::Older { held: 4, kept: 5 }.words("nothing was installed"),
            "The validator's copy of 6529's release list (number 4) is older than the one the app checked before \
             (number 5), so nothing was installed. Try again once the validator has checked for new releases. It \
             checks every hour."
        );
        // Refused for its co-signature: restarting the validator changes
        // nothing; its next check brings a list that has one.
        assert_eq!(
            co.words("nothing was installed"),
            "6529's release list on this computer doesn't verify (it carries no post-quantum co-signature, which \
             this release requires), so nothing was installed. Try again once the validator has checked for new \
             releases. It checks every hour."
        );
    }
}
