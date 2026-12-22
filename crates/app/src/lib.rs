//! The 6529 Validator app (packaging/README.md, "The app"): a native window
//! with the validator's local page, a tray or menu-bar icon with today's
//! state, Pause and Resume, Stop and Start, and Start at login.
//!
//! The validator itself, the program that holds the key and signs, stays
//! the background service (`validator`, crates/validator). This program
//! only reads `run/api.json` in the validator's data folder, talks to the
//! local API as `validator open` and `validator pause` do, and asks the
//! service manager to start or stop the service. When the app is closed or
//! crashes, nothing changes for signing.
//!
//! The modules here are plain logic, tested on every platform; `main.rs`
//! puts them in a window (Windows and macOS only: there is no app for
//! Linux, whose validator keeps opening its page in the browser).

pub mod agentfile;
pub mod api;
pub mod applog;
pub mod autostart;
pub mod control;
pub mod icon;
pub mod instance;
pub mod list;
pub mod logview;
pub mod mend;
// The page's tabs and the ≡ list's actions: node-ui's own list, compiled
// here from its file, so the app's screens show what the page shows
// without the app depending on node-ui.
#[path = "../../node-ui/src/nav.rs"]
pub mod nav;
pub mod pages;
pub mod progress;
pub mod report;
pub mod settings;
pub mod sm;
pub mod state;
#[cfg(any(windows, target_os = "macos"))]
pub mod sys;
pub mod update;
pub mod window;

use std::path::{Path, PathBuf};

/// The app's name, everywhere a person reads it.
pub const NAME: &str = "6529 Validator";

/// The release's full name (`0.1.0-rc.6`): node-api's `RELEASE`, which
/// `build.rs` reads, since Cargo's version is `0.1.0` for every candidate.
/// The log's first line of each start names it.
pub const RELEASE: &str = env!("VALIDATOR_APP_RELEASE");

/// True in an app built with the Cargo feature `test-feed`, for testing
/// automatic updates with test releases (crates/releases, `TEST_FEED`).
pub const TEST_FEED: bool = cfg!(feature = "test-feed");

/// A test-feed build's first log line at each start: the text of
/// `releases::TEST_FEED_MARK`, written out here so that a test compares
/// the two sources in every build, the default one included, where the
/// releases crate has no mark.
/// packaging/scripts/no_test_feed.py fails a release whose programs hold it.
#[cfg(feature = "test-feed")]
pub const TEST_FEED_MARK: &str = "6529 validator TEST-FEED build: trusts a test release key; never ship";

/// Where this app finds the validator, and how it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setup {
    /// The validator's data folder (`run/api.json` is in it).
    pub data_dir: PathBuf,
    /// How to start and stop it.
    pub manager: control::Manager,
    /// Whose words the screens use.
    pub os: pages::Os,
}

/// The installed validator's data folder on Windows: the .msi's service.
pub fn windows_data_dir(program_data: Option<&str>) -> PathBuf {
    let base = program_data.filter(|p| !p.is_empty()).unwrap_or(r"C:\ProgramData");
    PathBuf::from(format!(r"{}\6529-validator", base.trim_end_matches(['\\', '/'])))
}

/// The app install's data folder on macOS (the user's LaunchAgent).
pub fn mac_agent_data_dir(home: &Path) -> PathBuf {
    home.join("Library").join("Application Support").join("6529-validator")
}

/// The system daemon's data folder on macOS (`sudo validator service install`).
pub const MAC_DAEMON_DATA_DIR: &str = "/Library/Application Support/6529-validator";
/// The system daemon's definition on macOS.
pub const MAC_DAEMON_PLIST: &str = "/Library/LaunchDaemons/io.6529.validator.plist";

/// The command line, as far as the app reads it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Args {
    /// Start in the tray, without a window (Start at login).
    pub background: bool,
    /// Another data folder (a test validator, or a custom install).
    pub data_dir: Option<PathBuf>,
}

/// Reads the arguments (without the program's name).
///
/// # Errors
///
/// An unknown argument.
pub fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut out = Args::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            autostart::BACKGROUND => out.background = true,
            "--data-dir" => out.data_dir = Some(PathBuf::from(it.next().ok_or("--data-dir needs a folder")?)),
            // Old macOS process serial numbers from Finder.
            a if a.starts_with("-psn_") => {}
            other => return Err(format!("unknown argument {other:?}; the app takes --background and --data-dir DIR")),
        }
    }
    Ok(out)
}

/// What the updater asks of the app's program on a Mac, with no window
/// (crates/validator, `update install-ready`): read before anything else,
/// so neither a window, the menu-bar icon nor the one-app check starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Headless {
    /// `--install-dmg DMG --from VERSION --release VERSION --software-id ID`:
    /// the updater's checked copy of a release's disk image installed over
    /// the app this program belongs to, as Install now does it
    /// (`sys::install_dmg`); the app replaced, release `from`, is kept for
    /// going back. The new app must be the release the updater's verified
    /// list names, by its software ID.
    InstallDmg {
        /// The disk image.
        dmg: PathBuf,
        /// The release installed now.
        from: String,
        /// The release the new app must be.
        want: update::Wanted,
    },
    /// `--roll-back [--bundle APP] [--to VERSION]`: the release kept in the
    /// app's folder put back in place of APP, by default this program's own
    /// app, as Go back does it (`sys::rollback_mac`). The updater runs the
    /// kept release's own program, so it names the app to replace, and the
    /// release it expects back.
    RollBack {
        /// The app to replace.
        bundle: Option<PathBuf>,
        /// The release the kept app must be.
        to: Option<String>,
    },
}

/// The updater's words to the app ([`Headless`]), with `--data-dir DIR`
/// in the [`Args`]; `None` when the arguments have neither
/// `--install-dmg` nor `--roll-back` ([`parse_args`] reads them).
///
/// # Errors
///
/// A word missing its value, an unknown one, or both jobs at once.
pub fn parse_headless(args: &[String]) -> Option<Result<(Headless, Args), String>> {
    if !args.iter().any(|a| a == "--install-dmg" || a == "--roll-back") {
        return None;
    }
    Some(parse_headless_words(args))
}

fn parse_headless_words(args: &[String]) -> Result<(Headless, Args), String> {
    const USAGE: &str = "the app takes --install-dmg DMG --from VERSION --release VERSION --software-id ID \
                         [--known VERSION=ID ...], or --roll-back [--bundle APP] [--to VERSION], each with --data-dir \
                         DIR";
    let (mut dmg, mut from, mut back, mut bundle, mut to, mut out) = (None, None, false, None, None, Args::default());
    let (mut release, mut software_id, mut known) = (None, None, Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |what: &str| it.next().cloned().ok_or(format!("{a} needs {what}"));
        match a.as_str() {
            "--install-dmg" => dmg = Some(PathBuf::from(value("a disk image")?)),
            "--from" => from = Some(value("a release")?),
            "--release" => release = Some(value("a release")?),
            "--software-id" => software_id = Some(value("a software ID")?),
            "--known" => known.push(value("a release and its software ID")?),
            "--roll-back" => back = true,
            "--bundle" => bundle = Some(PathBuf::from(value("an app")?)),
            "--to" => to = Some(value("a release")?),
            "--data-dir" => out.data_dir = Some(PathBuf::from(value("a folder")?)),
            other => return Err(format!("unknown argument {other:?}; {USAGE}")),
        }
    }
    let job = match (dmg, back) {
        (Some(_), true) => return Err(format!("--install-dmg and --roll-back are two jobs; {USAGE}")),
        (Some(dmg), false) => {
            let from = from.ok_or(format!("--install-dmg needs --from; {USAGE}"))?;
            if !update::safe_name(&from) {
                return Err(format!("--from {from:?} isn't a release"));
            }
            if bundle.is_some() || to.is_some() {
                return Err(format!("--bundle and --to go with --roll-back; {USAGE}"));
            }
            let version = release.ok_or(format!("--install-dmg needs --release; {USAGE}"))?;
            if !update::safe_name(&version) {
                return Err(format!("--release {version:?} isn't a release"));
            }
            let id = software_id.ok_or(format!("--install-dmg needs --software-id; {USAGE}"))?;
            let software_id =
                releases::feed::hex32(&id).ok_or(format!("--software-id {id:?} isn't 0x and 64 hex digits"))?;
            // The list's other releases, to name a new app that is one.
            let known = known
                .iter()
                .map(|k| {
                    k.split_once('=')
                        .filter(|(v, _)| update::safe_name(v))
                        .and_then(|(v, id)| Some((v.to_string(), releases::feed::hex32(id)?)))
                        .ok_or(format!(
                            "--known {k:?} isn't a release and its software ID (VERSION=0x and 64 hex digits)"
                        ))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Headless::InstallDmg { dmg, from, want: update::Wanted { version, software_id, known } }
        }
        (None, _) => {
            if from.is_some() || release.is_some() || software_id.is_some() {
                return Err(format!("--from, --release and --software-id go with --install-dmg; {USAGE}"));
            }
            if !known.is_empty() {
                return Err(format!("--known goes with --install-dmg; {USAGE}"));
            }
            if to.as_deref().is_some_and(|t| !update::safe_name(t)) {
                return Err(format!("--to {:?} isn't a release", to.unwrap_or_default()));
            }
            Headless::RollBack { bundle, to }
        }
    };
    Ok((job, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_folders_match_the_validators_own() {
        assert_eq!(windows_data_dir(Some(r"C:\ProgramData")), PathBuf::from(r"C:\ProgramData\6529-validator"));
        assert_eq!(windows_data_dir(Some(r"D:\Data\")), PathBuf::from(r"D:\Data\6529-validator"));
        assert_eq!(windows_data_dir(None), PathBuf::from(r"C:\ProgramData\6529-validator"));
        assert_eq!(
            mac_agent_data_dir(Path::new("/Users/a")),
            PathBuf::from("/Users/a/Library/Application Support/6529-validator")
        );
        // The service's folder as `validator service` names it.
        assert_eq!(control::WINDOWS_SERVICE, "6529-validator");
        assert!(MAC_DAEMON_PLIST.ends_with(&format!("{}.plist", control::MAC_DAEMON)));
    }

    #[test]
    fn the_release_is_the_validators() {
        assert_eq!(RELEASE, node_api::RELEASE);
    }

    /// The app's mark is the releases crate's, read from both sources, so
    /// the check holds in the build every release ships too.
    #[test]
    fn the_test_feed_mark_is_the_releases_crates() {
        fn mark(source: &str) -> Option<&str> {
            const HEAD: &str = "pub const TEST_FEED_MARK: &str = \"";
            let rest = source.get(source.find(HEAD)? + HEAD.len()..)?;
            rest.get(..rest.find('"')?)
        }
        let ours = mark(include_str!("lib.rs")).expect("the app's mark");
        assert_eq!(Some(ours), mark(include_str!("../../releases/src/lib.rs")));
        assert!(ours.contains("TEST-FEED"));
        #[cfg(feature = "test-feed")]
        assert_eq!(TEST_FEED_MARK, ours);
    }

    #[test]
    fn arguments() {
        let a = |v: &[&str]| parse_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&[]).unwrap(), Args::default());
        assert!(a(&["--background"]).unwrap().background);
        assert_eq!(a(&["--data-dir", "D:/v"]).unwrap().data_dir, Some(PathBuf::from("D:/v")));
        assert!(a(&["-psn_0_12345"]).is_ok());
        assert!(a(&["--data-dir"]).is_err());
        assert!(a(&["--token", "x"]).is_err());
        // The updater's words are never a window's.
        assert!(a(&["--install-dmg", "x.dmg"]).is_err());
    }

    /// The updater's command lines (crates/validator, src/updater/macos.rs),
    /// and every way they can be wrong.
    #[test]
    fn the_updaters_words() {
        let h = |v: &[&str]| parse_headless(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(h(&[]), None);
        assert_eq!(h(&["--background", "--data-dir", "/d"]), None);
        let data = Args {
            data_dir: Some(PathBuf::from("/Users/a/Library/Application Support/6529-validator")),
            ..Args::default()
        };
        assert_eq!(
            h(&[
                "--install-dmg",
                "/u/work/6529-Validator-0.1.0-rc.15.dmg",
                "--from",
                "0.1.0-rc.14",
                "--release",
                "0.1.0-rc.15",
                "--software-id",
                "0xb2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
                "--known",
                "0.1.0-rc.14=0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
                "--data-dir",
                "/Users/a/Library/Application Support/6529-validator"
            ]),
            Some(Ok((
                Headless::InstallDmg {
                    dmg: PathBuf::from("/u/work/6529-Validator-0.1.0-rc.15.dmg"),
                    from: "0.1.0-rc.14".into(),
                    want: update::Wanted {
                        version: "0.1.0-rc.15".into(),
                        software_id: [0xb2; 32],
                        known: vec![("0.1.0-rc.14".into(), [0xa1; 32])]
                    }
                },
                data.clone()
            )))
        );
        assert_eq!(
            h(&[
                "--roll-back",
                "--bundle",
                "/Applications/6529 Validator.app",
                "--to",
                "0.1.0-rc.14",
                "--data-dir",
                "/Users/a/Library/Application Support/6529-validator"
            ]),
            Some(Ok((
                Headless::RollBack {
                    bundle: Some(PathBuf::from("/Applications/6529 Validator.app")),
                    to: Some("0.1.0-rc.14".into())
                },
                data
            )))
        );
        assert_eq!(h(&["--roll-back"]), Some(Ok((Headless::RollBack { bundle: None, to: None }, Args::default()))));
        for (bad, why) in [
            (&["--install-dmg"][..], "--install-dmg needs a disk image"),
            (&["--install-dmg", "x.dmg"], "--install-dmg needs --from"),
            (&["--install-dmg", "x.dmg", "--from", "../x"], "isn't a release"),
            (&["--install-dmg", "x.dmg", "--from", "1"], "--install-dmg needs --release"),
            (&["--install-dmg", "x.dmg", "--from", "1", "--release", "../x"], "--release \"../x\" isn't a release"),
            (&["--install-dmg", "x.dmg", "--from", "1", "--release", "2"], "--install-dmg needs --software-id"),
            (&["--install-dmg", "x.dmg", "--from", "1", "--release", "2", "--software-id", "0x12"], "isn't 0x and 64"),
            (
                &[
                    "--install-dmg",
                    "x.dmg",
                    "--from",
                    "1",
                    "--release",
                    "2",
                    "--software-id",
                    &format!("0x{}", "b2".repeat(32)),
                    "--known",
                    "3",
                ],
                "--known \"3\" isn't a release and its software ID",
            ),
            (
                &[
                    "--install-dmg",
                    "x.dmg",
                    "--from",
                    "1",
                    "--release",
                    "2",
                    "--software-id",
                    &format!("0x{}", "b2".repeat(32)),
                    "--known",
                    "../x=0x12",
                ],
                "isn't a release and its software ID",
            ),
            (&["--install-dmg", "x.dmg", "--from", "1", "--roll-back"], "two jobs"),
            (&["--install-dmg", "x.dmg", "--from", "1", "--bundle", "/a.app"], "--bundle and --to go with --roll-back"),
            (&["--roll-back", "--to", "../x"], "isn't a release"),
            (&["--roll-back", "--from", "1"], "--from, --release and --software-id go with --install-dmg"),
            (&["--roll-back", "--release", "1"], "--from, --release and --software-id go with --install-dmg"),
            (&["--roll-back", "--known", "1=0x12"], "--known goes with --install-dmg"),
            (&["--roll-back", "--background"], "unknown argument \"--background\""),
            (&["--roll-back", "--data-dir"], "--data-dir needs a folder"),
        ] {
            let e = h(bad).unwrap().unwrap_err();
            assert!(e.contains(why), "{bad:?}: {e}");
        }
    }
}
