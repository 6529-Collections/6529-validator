//! The window's hold on the validator's page: which run of the validator it
//! signed in to, where to sign in again when that run ends, and the one
//! kind of file the page may save.
//!
//! The page lives in the validator's memory: its session ends when the
//! validator restarts. The app reads `run/api.json` every few seconds, and
//! each run of the validator writes a new admin token there, so a new
//! token means a new run. The window then signs in again with a fresh
//! one-time token, on the page it was showing, so it keeps following the
//! node and its buttons keep working (owner, rc.5: the app's window "is not
//! synced").

use crate::api::ApiFile;
use crate::state::Service;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// One run of the validator, as `run/api.json` names it: its address and
/// its admin token, which each run makes anew. Compared, never shown.
pub fn run_mark(f: &ApiFile) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    f.url.hash(&mut h);
    f.token.hash(&mut h);
    h.finish()
}

/// Whether the window's page belongs to a run of the validator that has
/// ended: it signed in to `signed_in`, and `now` is the run `run/api.json`
/// names. Unknown on either side is no change.
pub fn run_changed(signed_in: Option<u64>, now: Option<u64>) -> bool {
    matches!((signed_in, now), (Some(a), Some(b)) if a != b)
}

/// Whether a page that stopped answering stays in the window: for
/// `patience`, as through a restart, and only while the service runs or
/// cannot be asked. A service that stopped, is starting or is not there
/// gets the app's own screen at once. Up to rc.8 the silence counted only
/// while the service ran, so a page stayed for good once it stopped: a
/// window whose page never started (B148) stayed at "Reading this
/// validator's state…" after Stop, never its Start button.
pub fn page_stays(service: Service, silent: Duration, patience: Duration) -> bool {
    matches!(service, Service::Running | Service::Unknown) && silent < patience
}

/// The login path that signs the window in and opens `current` (the
/// window's address) again, when it is one of the page's own paths on
/// `base`: `/login?next=/keys`. The validator checks `next` itself and
/// opens its home page for anything else (node-ui `routes::after_login`).
pub fn login_path(current: Option<&str>, base: &str) -> String {
    let path = current.and_then(|u| u.strip_prefix(base)).map(|p| p.split(['?', '#']).next().unwrap_or(""));
    match path {
        Some(p)
            if p.len() > 1
                && p.starts_with('/')
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'/' || b == b'-') =>
        {
            format!("/login?next={p}")
        }
        _ => "/login".to_string(),
    }
}

/// Whether the page may save `url`: only a file it made itself (a `blob:`
/// of the page's own origin), such as `grant.json` for a signing tool.
pub fn may_save(url: &str, base: Option<&str>) -> bool {
    base.is_some_and(|b| url.starts_with(&format!("blob:{b}/")))
}

/// Where a saved file goes: `wanted`, or beside it as `name (2).ext`,
/// `name (3).ext` ... when a file of that name is already there.
pub fn save_path(wanted: &Path) -> PathBuf {
    if !wanted.exists() {
        return wanted.to_path_buf();
    }
    let dir = wanted.parent().map(Path::to_path_buf).unwrap_or_default();
    let stem = wanted.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = wanted.extension().and_then(|s| s.to_str()).map(|e| format!(".{e}")).unwrap_or_default();
    (2..10_000)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
        .unwrap_or_else(|| wanted.to_path_buf())
}

/// The file in the app's own folder (per user) that says the holder has
/// seen [`background_words`] once.
pub const BACKGROUND_TOLD: &str = "told-runs-in-background";

/// The one-time notice the first time the window is closed (owner, rc.10:
/// testers who also run 6529 Desktop couldn't find the Validator once its
/// window was closed): its first sentence and the rest, as the page's
/// footer in the app's window says them (node-ui views.js backgroundWords).
pub fn background_words(os: crate::pages::Os) -> (&'static str, &'static str) {
    let rest = match os {
        crate::pages::Os::Windows => {
            "Closing this window doesn't stop it. The 6529 Validator logo by the clock opens it again."
        }
        crate::pages::Os::Mac | crate::pages::Os::MacDaemon => {
            "Closing this window doesn't stop it. The 6529 Validator logo in the menu bar opens it again."
        }
    };
    ("The validator runs in the background.", rest)
}

/// Whether the window's close is the one that shows [`background_words`]:
/// a plain close (the close button, Cmd+W), never Quit, Quit for an update
/// or a page that failed, and once per user. The mark is written first: a
/// notice that can't be marked is not shown, so it never comes at every
/// close.
pub fn tell_background(why: crate::applog::Why, quitting: bool, marker: &Path) -> bool {
    if why != crate::applog::Why::CloseButton || quitting || marker.exists() {
        return false;
    }
    if let Some(dir) = marker.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    std::fs::write(marker, "The app said once that the validator runs in the background.\n").is_ok()
}

/// The header that tells the page, as the window signs in, which release
/// the app is (rc.10): the page's top bar shows it under the logo, and
/// both releases when the service runs another one. node-ui keeps it with
/// the app's session only.
pub const APP_RELEASE_HEADER: &str = "X-Validator-App";

/// The header that carries the window's one-time sign-in token (node-ui
/// routes.rs LOGIN_HEADER): never in a URL.
pub const LOGIN_HEADER: &str = "X-Validator-Login";

/// The headers the window signs in with: the one-time token and, on macOS,
/// the app's release ([`APP_RELEASE_HEADER`]). On Windows the token goes
/// alone: wry 0.57 joins WebView2's request headers with "\n" where
/// WebView2 wants "\r\n", and with a second header WebView2 sent none, so
/// the window was never signed in (rc.10, found on the working branch
/// before any release). The page then names the service's release alone.
pub fn login_headers(token: &str, release: &str, windows: bool) -> Vec<(&'static str, String)> {
    let mut out = vec![(LOGIN_HEADER, token.to_string())];
    if let Some(r) = app_release_word(release).filter(|_| !windows) {
        out.push((APP_RELEASE_HEADER, r.to_string()));
    }
    out
}

/// Windows' sign-in path ([`login_path`]) with the app's release beside it
/// (`/login?next=/keys&app=0.1.0-rc.10`): the release Windows can't send
/// as a second header ([`login_headers`]), which node-ui routes.rs reads
/// beside the header sign-in only. A '+' goes as %2B, which the query
/// would read as a space.
pub fn with_app_release(path: &str, release: &str) -> String {
    match app_release_word(release) {
        Some(r) => format!("{path}{}app={}", if path.contains('?') { '&' } else { '?' }, r.replace('+', "%2B")),
        None => path.to_string(),
    }
}

/// `release` as the page takes it in [`APP_RELEASE_HEADER`]: 1 to 40
/// letters, digits, '.', '-' or '+' (node-ui), or nothing.
pub fn app_release_word(release: &str) -> Option<&str> {
    let ok = (1..=40).contains(&release.len())
        && release.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'));
    ok.then_some(release)
}

/// Run in the window's every page as it loads: the page's word that this
/// app says how each of its saves ended (rc.10), so the page says "Saving
/// …" and then the end ([`saved_script`]). An older app doesn't, and the
/// page says Saved as it starts the save, as before.
pub const SAYS_SAVES_SCRIPT: &str = "window.validatorApp = Object.freeze({ saves: 1 });";

/// The script that tells the page how one of its saves ended (node-ui
/// lib.js whenAppSaved): saved or not, the file's name as saved, such as
/// `grant (2).json`, and the save's own `blob:` address, which names the
/// press that made it (crate::sm::saves).
pub fn saved_script(ok: bool, name: Option<&str>, url: &str) -> String {
    let name = name.map_or_else(|| "null".to_string(), |n| serde_json::Value::String(n.to_string()).to_string());
    let url = serde_json::Value::String(url.to_string());
    format!("window.appSaved && window.appSaved({ok}, {name}, {url})")
}

/// The words when Report a problem's file wasn't saved in `dir`. macOS
/// asks once before an app may write to Downloads; after Don't Allow every
/// save there fails as "Operation not permitted", so it says where to
/// allow it.
pub fn report_not_saved(dir: &Path, e: &std::io::Error, os: crate::pages::Os) -> String {
    let mac = matches!(os, crate::pages::Os::Mac | crate::pages::Os::MacDaemon);
    if mac && e.kind() == std::io::ErrorKind::PermissionDenied {
        return "It wasn't saved: macOS doesn't let 6529 Validator save in your Downloads folder. Turn on Downloads Folder for 6529 Validator in System Settings › Privacy & Security › Files and Folders, then save it again.".to_string();
    }
    format!("It could not be saved in {}: {e}", dir.display())
}

/// The words the validator's own page may send the app's window (the rest
/// come only from the app's own screens): its menu's Show the log, Report a
/// problem, Quit and Open in your browser (node-ui nav.js, ≡'s list),
/// Update's Install, Install after today's vote, its cancel and
/// Go back (rc.10, crate::update::Word), and its scripts' failure reports.
pub fn page_may_say(word: &str) -> bool {
    matches!(word, "show-log" | "report-problem" | "quit" | "browser")
        // its bar, for the app's own screens (crate::pages::parse_bar)
        || word.starts_with("bar\n")
        || crate::update::Word::parse(word).is_some()
        || word.starts_with("page-failed\n")
        || word.starts_with("page-error\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page's own words to the app, and nothing that only the app's
    /// screens may say (Stop, Start, Restart, saving a report).
    #[test]
    fn the_page_may_ask_for_its_menus_items_only() {
        for w in [
            "show-log",
            "report-problem",
            "quit",
            "browser",
            "page-failed\nx",
            "page-error\n/settings x",
            "update-install",
            "update-after-vote",
            "update-cancel-wait",
            "update-rollback",
            "bar\n{}",
        ] {
            assert!(page_may_say(w), "{w:?}");
        }
        // A tab on the app's own screens opens a page; the page has its own.
        for w in [
            "stop",
            "start",
            "restart",
            "save-report\nx",
            "copy-log\nx",
            "copy-range\nx",
            "browser\n",
            "",
            "open",
            "open\n/network",
        ] {
            assert!(!page_may_say(w), "{w:?}");
        }
    }

    /// The first plain close says the validator runs in the background,
    /// once per user; Quit, Quit for an update and a failed page never.
    #[test]
    fn the_first_close_says_it_runs_in_the_background_once() {
        use crate::applog::Why;
        let dir = std::env::temp_dir().join(format!("validator-app-told-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let marker = dir.join("app").join(BACKGROUND_TOLD);
        // Quitting, from the menu, Cmd+Q, the page's menu or Quit for an
        // update, and a page that failed: no notice, and no mark either.
        assert!(!tell_background(Why::Quit, true, &marker));
        assert!(!tell_background(Why::CloseButton, true, &marker), "a close while quitting");
        assert!(!tell_background(Why::PageFailed, false, &marker));
        assert!(!marker.exists());
        // The first plain close, then never again.
        assert!(tell_background(Why::CloseButton, false, &marker));
        assert!(marker.exists());
        assert!(!tell_background(Why::CloseButton, false, &marker));
        assert!(!tell_background(Why::CloseButton, false, &marker));
        // A mark that can't be written: not shown, so not at every close.
        let blocked = dir.join("file");
        std::fs::write(&blocked, "").unwrap();
        assert!(!tell_background(Why::CloseButton, false, &blocked.join(BACKGROUND_TOLD)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The page's footer's words in the app's window (views.js
    /// backgroundWords), as the notice says them.
    #[test]
    fn the_notice_says_what_the_footer_says() {
        use crate::pages::Os;
        assert_eq!(
            background_words(Os::Mac),
            (
                "The validator runs in the background.",
                "Closing this window doesn't stop it. The 6529 Validator logo in the menu bar opens it again."
            )
        );
        assert_eq!(background_words(Os::MacDaemon), background_words(Os::Mac));
        assert_eq!(
            background_words(Os::Windows).1,
            "Closing this window doesn't stop it. The 6529 Validator logo by the clock opens it again."
        );
        let js = include_str!("../../node-ui/assets/views.js");
        for os in [Os::Mac, Os::Windows] {
            let (first, rest) = background_words(os);
            let tail = rest.split("logo ").nth(1).unwrap();
            assert!(js.contains(first) && js.contains("Closing this window doesn't stop it."), "{os:?}");
            assert!(js.contains(tail.trim_end_matches(" opens it again.")), "{os:?}: {tail}");
        }
    }

    /// How a save ended goes to the page as a script it runs: the name as
    /// a string of JSON, never as script.
    #[test]
    fn the_page_hears_how_a_save_ended() {
        assert_eq!(
            saved_script(true, Some("grant (2).json"), "blob:http://127.0.0.1:7655/0e0f"),
            r#"window.appSaved && window.appSaved(true, "grant (2).json", "blob:http://127.0.0.1:7655/0e0f")"#
        );
        assert_eq!(saved_script(false, None, "blob:x"), r#"window.appSaved && window.appSaved(false, null, "blob:x")"#);
        assert_eq!(
            saved_script(true, Some("a\"); alert(1); (\".png"), "blob:\"); alert(2); (\""),
            r#"window.appSaved && window.appSaved(true, "a\"); alert(1); (\".png", "blob:\"); alert(2); (\"")"#
        );
        assert!(SAYS_SAVES_SCRIPT.contains("validatorApp") && SAYS_SAVES_SCRIPT.contains("saves: 1"));
        // The page's side of it (node-ui lib.js).
        let lib = include_str!("../../node-ui/assets/lib.js");
        assert!(lib.contains("window.validatorApp && window.validatorApp.saves") && lib.contains("window.appSaved = "));
    }

    /// Report a problem's file: on a Mac that refused the Downloads folder,
    /// where to allow it; otherwise the system's own words.
    #[test]
    fn a_report_not_saved_says_what_to_do() {
        use crate::pages::Os;
        let dir = Path::new("/Users/a/Downloads");
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let mac = report_not_saved(dir, &denied, Os::Mac);
        assert!(mac.contains("System Settings › Privacy & Security › Files and Folders"), "{mac}");
        let full = std::io::Error::other("disk full");
        assert_eq!(report_not_saved(dir, &full, Os::Mac), "It could not be saved in /Users/a/Downloads: disk full");
        assert!(report_not_saved(dir, &denied, Os::Windows).starts_with("It could not be saved in "));
    }

    /// Windows signs in with the token alone: a second header made WebView2
    /// drop both (wry 0.57 joins them with "\n"), and the window was never
    /// signed in. macOS sends the release beside it.
    #[test]
    fn windows_signs_in_with_one_header() {
        assert_eq!(login_headers("t0k", "0.1.0-rc.10", true), vec![(LOGIN_HEADER, "t0k".to_string())]);
        assert_eq!(
            login_headers("t0k", "0.1.0-rc.10", false),
            vec![(LOGIN_HEADER, "t0k".to_string()), (APP_RELEASE_HEADER, "0.1.0-rc.10".to_string())]
        );
        assert_eq!(login_headers("t0k", "not a release", false), vec![(LOGIN_HEADER, "t0k".to_string())]);
        // Windows sends the release in the sign-in address instead.
        assert_eq!(with_app_release("/login", "0.1.0-rc.10"), "/login?app=0.1.0-rc.10");
        assert_eq!(with_app_release("/login?next=/keys", "0.1.0-rc.10"), "/login?next=/keys&app=0.1.0-rc.10");
        assert_eq!(with_app_release("/login", "1.2.3+b7"), "/login?app=1.2.3%2Bb7");
        assert_eq!(with_app_release("/login?next=/keys", "not a release"), "/login?next=/keys");
    }

    /// The release the app tells the page is one the page keeps.
    #[test]
    fn the_page_takes_the_apps_release() {
        assert_eq!(app_release_word(crate::RELEASE), Some(crate::RELEASE));
        for r in ["0.1.0-rc.10", "0.1.0", "1.2.3+build.7"] {
            assert_eq!(app_release_word(r), Some(r));
        }
        for r in ["", "0.1.0 rc.10", "0.1.0\r\nX-Validator-Login: x", "0.1.0/rc", &"9".repeat(41)] {
            assert_eq!(app_release_word(r), None, "{r:?}");
        }
    }

    #[test]
    fn a_silent_page_stays_only_while_the_service_runs() {
        let p = Duration::from_secs(10);
        assert!(page_stays(Service::Running, Duration::ZERO, p));
        assert!(page_stays(Service::Running, Duration::from_secs(9), p));
        assert!(!page_stays(Service::Running, Duration::from_secs(10), p));
        assert!(page_stays(Service::Unknown, Duration::from_secs(3), p));
        // rc.8 kept the page here for good: its silence was never counted.
        for s in [Service::Stopped, Service::Down, Service::Changing, Service::Missing] {
            assert!(!page_stays(s, Duration::ZERO, p), "{s:?}");
        }
    }

    fn file(url: &str, token: &str) -> ApiFile {
        ApiFile { url: url.into(), token: token.into(), pid: None }
    }

    #[test]
    fn a_new_token_is_a_new_run() {
        let a = run_mark(&file("http://127.0.0.1:27183", "aa"));
        assert_eq!(a, run_mark(&file("http://127.0.0.1:27183", "aa")));
        let restarted = run_mark(&file("http://127.0.0.1:27183", "bb"));
        let moved = run_mark(&file("http://127.0.0.1:27184", "aa"));
        assert!(run_changed(Some(a), Some(restarted)));
        assert!(run_changed(Some(a), Some(moved)));
        assert!(!run_changed(Some(a), Some(a)));
        // not signed in yet, or the file can't be read just now: no change
        assert!(!run_changed(None, Some(a)));
        assert!(!run_changed(Some(a), None));
    }

    #[test]
    fn signing_in_again_opens_the_same_page() {
        let base = "http://127.0.0.1:27183";
        assert_eq!(login_path(None, base), "/login");
        assert_eq!(login_path(Some("http://127.0.0.1:27183/"), base), "/login");
        assert_eq!(login_path(Some("http://127.0.0.1:27183/keys"), base), "/login?next=/keys");
        assert_eq!(login_path(Some("http://127.0.0.1:27183/setup/authorize"), base), "/login?next=/setup/authorize");
        assert_eq!(
            login_path(Some("http://127.0.0.1:27183/certificate/20771?t=1#x"), base),
            "/login?next=/certificate/20771"
        );
        assert_eq!(login_path(Some("http://127.0.0.1:27183/settings#peers"), base), "/login?next=/settings");
        // another origin, the app's own screens, odd characters: home
        assert_eq!(login_path(Some("http://127.0.0.1:27184/keys"), base), "/login");
        assert_eq!(login_path(Some("validator-app://localhost/screen?n=3"), base), "/login");
        assert_eq!(login_path(Some("http://127.0.0.1:27183/a%2F..%2Fb"), base), "/login");
        assert_eq!(login_path(Some("http://127.0.0.1:27183//evil.example"), base), "/login");
    }

    #[test]
    fn the_page_saves_only_its_own_files() {
        let base = Some("http://127.0.0.1:27183");
        assert!(may_save("blob:http://127.0.0.1:27183/1f0c-44", base));
        assert!(!may_save("blob:http://127.0.0.1:27184/1f0c-44", base));
        assert!(!may_save("https://example.com/grant.json", base));
        assert!(!may_save("http://127.0.0.1:27183/assets/app.css", base));
        assert!(!may_save("blob:http://127.0.0.1:27183/1f0c-44", None), "no page signed in");
    }

    #[test]
    fn a_saved_file_never_replaces_another() {
        let dir = std::env::temp_dir().join(format!("validator-app-save-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let want = dir.join("grant.json");
        assert_eq!(save_path(&want), want);
        std::fs::write(&want, "{}").unwrap();
        assert_eq!(save_path(&want), dir.join("grant (2).json"));
        std::fs::write(dir.join("grant (2).json"), "{}").unwrap();
        assert_eq!(save_path(&want), dir.join("grant (3).json"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
