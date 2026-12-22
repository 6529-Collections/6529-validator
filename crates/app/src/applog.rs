//! The app's log, `app.log` in its folder: a line for each thing someone
//! may later need to tell apart. Which copy of the app started, with what,
//! and whether it ran; each window it opened or closed, and why; each
//! failure of the web view and what the app did about it; and errors.
//!
//! Owner, rc.5 (B98): blank windows stacked on a Windows PC, and the log,
//! which then held errors only, could not say whose windows they were.
//!
//! ```text
//! 2026-11-04T10:26:02Z [4242] window: opened (a click on the tray icon)
//! ```
//!
//! The time is UTC. The process ID tells two copies apart in one file. A
//! line that repeats the one before is counted instead of written again,
//! and the count is written before the next different line, so a failure
//! the app meets every few seconds takes two lines, not thousands. Past
//! 512 KB the file becomes `app.old.log` and a new one starts.

use std::io::Write as _;
use std::path::{Path, PathBuf};

/// The log's file in the app's folder.
pub const FILE: &str = "app.log";
/// The file before it.
pub const OLD_FILE: &str = "app.old.log";
/// The size past which a new file starts.
pub const CAP: u64 = 512 * 1024;

/// `2026-11-04T10:26:02Z`: Unix seconds as a time in UTC.
pub fn utc(secs: u64) -> String {
    let (days, rest) = (secs / 86_400, secs % 86_400);
    let (y, m, d) = civil(days);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rest / 3600, rest % 3600 / 60, rest % 60)
}

/// The calendar date `days` after 1970-01-01 (Howard Hinnant's
/// `civil_from_days`, for days on or after that date).
fn civil(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + u64::from(m <= 2), m, d)
}

/// One line as the file holds it.
pub fn stamp(secs: u64, pid: u32, line: &str) -> String {
    format!("{} [{pid}] {line}", utc(secs))
}

/// The count of a line that repeated, stamped with the last repeat's time.
pub fn repeated(times: u32) -> String {
    let s = if times == 1 { "" } else { "s" };
    format!("(the line before came {times} more time{s}, the last at this time)")
}

/// The log of one copy of the app.
#[derive(Debug)]
pub struct Log {
    dir: PathBuf,
    pid: u32,
    last: Option<String>,
    again: u32,
    again_at: u64,
}

impl Log {
    /// The log in `dir` of the process `pid`.
    pub fn new(dir: PathBuf, pid: u32) -> Log {
        Log { dir, pid, last: None, again: 0, again_at: 0 }
    }

    /// Writes `line` at `secs`, or counts it when it repeats the line before.
    pub fn write(&mut self, secs: u64, line: &str) {
        if self.last.as_deref() == Some(line) {
            self.again += 1;
            self.again_at = secs;
            return;
        }
        let mut text = self.pending();
        text.push_str(&stamp(secs, self.pid, line));
        text.push('\n');
        self.last = Some(line.to_string());
        append(&self.dir, &text);
    }

    /// Writes the count of a line that repeated, before the app exits.
    pub fn flush(&mut self) {
        let text = self.pending();
        if !text.is_empty() {
            append(&self.dir, &text);
        }
    }

    fn pending(&mut self) -> String {
        if self.again == 0 {
            return String::new();
        }
        let text = format!("{}\n", stamp(self.again_at, self.pid, &repeated(self.again)));
        self.again = 0;
        text
    }
}

/// Appends `text` to the log in `dir`, starting a new file past [`CAP`].
fn append(dir: &Path, text: &str) {
    let _ = std::fs::create_dir_all(dir);
    let path = dir.join(FILE);
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > CAP) {
        let _ = std::fs::rename(&path, dir.join(OLD_FILE));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(text.as_bytes());
    }
}

/// A command line as one line: each part in quotes when it holds a space
/// (`"C:\Program Files\6529 Validator\validator-app.exe" --background`).
pub fn command_line(program: &str, args: &[String]) -> String {
    std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .map(|a| {
            if a.is_empty() || a.contains(char::is_whitespace) || a.contains('"') {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                a.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The first line of a copy of the app: its release, its process, how it
/// was started, and the web view it has (`WebView2 142.0.3595.53`).
pub fn start_line(release: &str, pid: u32, program: &str, args: &[String], engine: &str) -> String {
    let how =
        if args.iter().any(|a| a == crate::autostart::BACKGROUND) { "the tray icon only" } else { "with its window" };
    format!("start: {release}, pid {pid}, {}: {how}; {engine}", command_line(program, args))
}

/// Why a window opened, came forward or closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The app started without `--background`.
    Start,
    /// A click on the tray icon (Windows).
    TrayIcon,
    /// Open 6529 Validator, in the menu.
    MenuOpen,
    /// Another start of the app asked this copy to show its window.
    AnotherStart,
    /// The app opened again from the Dock or Finder while it ran (macOS).
    Dock,
    /// Stop the validator, in the menu: the window asks first.
    MenuStop,
    /// Start the validator, from the menu or a screen.
    StartValidator,
    /// A Start, Stop, Pause or Resume that failed: the window says why.
    Failed,
    /// Reopen, after the page stopped.
    Reopen,
    /// The window's close button.
    CloseButton,
    /// Quit app.
    Quit,
    /// The page failed again after "The page stopped", or no new web view
    /// could be built.
    PageFailed,
    /// Show the log, in the menu.
    MenuLog,
    /// Report a problem, in the menu.
    MenuReport,
}

impl Why {
    /// The words the log uses.
    pub fn words(self) -> &'static str {
        match self {
            Why::Start => "the app started",
            Why::TrayIcon => "a click on the tray icon",
            Why::MenuOpen => "Open 6529 Validator in the menu",
            Why::AnotherStart => "another start of the app",
            Why::Dock => "the Dock or Finder",
            Why::MenuStop => "Stop the validator in the menu",
            Why::StartValidator => "Start the validator",
            Why::Failed => "a Start, Stop, Pause or Resume that failed",
            Why::Reopen => "Reopen, after the page stopped",
            Why::MenuLog => "Show the log in the menu",
            Why::MenuReport => "Report a problem in the menu",
            Why::CloseButton => "its close button",
            Why::Quit => "Quit app",
            Why::PageFailed => "the page failed again",
        }
    }
}

/// What happened to the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    /// A new window, shown once its web view was built.
    Opened,
    /// The open window, shown and focused again.
    Forward,
    /// Closed (the app keeps its tray icon).
    Closed,
}

/// macOS: what the menu bar holds and whether the app is the active one,
/// as the window opens or comes forward, and again two seconds on
/// (`later`). The menu bar's shortcuts reach only the active app, so this
/// says whether the keys go to another app.
pub fn menu_line(menus: i64, active: bool, later: bool) -> String {
    let state = match (active, later) {
        (true, _) => "active",
        (false, false) => "not active yet",
        (false, true) => "not active, so keys go to another app",
    };
    let when = if later { "2 seconds on, " } else { "" };
    format!("menu: {menus} menus in the menu bar (the app, Edit, Window); {when}the app is {state}")
}

/// A window's line: `window: opened (a click on the tray icon)`.
pub fn window_line(what: Window, why: Why) -> String {
    let what = match what {
        Window::Opened => "opened",
        Window::Forward => "brought forward",
        Window::Closed => "closed",
    };
    format!("window: {what} ({})", why.words())
}

/// A window that was asked for and not shown, with the reason.
pub fn window_not_opened(why: Why, reason: &str) -> String {
    format!("window: not opened ({}): {reason}", why.words())
}

/// The page's own report that its scripts did not start (node-ui
/// `boot.js`): one line, at most 300 characters of what the web view said.
pub fn page_failed_line(why: &str) -> String {
    let one: String = why.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(300).collect();
    format!("page: its scripts did not start in this web view ({one})")
}

/// The log's line when one of the page's screens could not be drawn
/// (node-ui app.js brokenView, B154: rc.8's Settings threw, and the click
/// seemed to do nothing): the screen's path and the error, on one line.
pub fn page_error_line(what: &str) -> String {
    let one: String = what.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(300).collect();
    format!("page: a screen could not be shown ({one})")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_menu_line_says_whether_the_keys_reach_the_app() {
        assert_eq!(
            menu_line(3, true, false),
            "menu: 3 menus in the menu bar (the app, Edit, Window); the app is active"
        );
        assert_eq!(
            menu_line(3, false, false),
            "menu: 3 menus in the menu bar (the app, Edit, Window); the app is not active yet"
        );
        assert_eq!(
            menu_line(3, false, true),
            "menu: 3 menus in the menu bar (the app, Edit, Window); 2 seconds on, the app is not active, so keys go to \
             another app"
        );
        assert_eq!(
            menu_line(3, true, true),
            "menu: 3 menus in the menu bar (the app, Edit, Window); 2 seconds on, the app is active"
        );
    }

    #[test]
    fn a_screen_that_could_not_be_shown_is_one_line() {
        assert_eq!(
            page_error_line("/settings ReferenceError: Can't find variable: MOAT_HOW"),
            "page: a screen could not be shown (/settings ReferenceError: Can't find variable: MOAT_HOW)"
        );
        let long = page_error_line(&"x\n".repeat(400));
        assert_eq!(long.len(), "page: a screen could not be shown ()".len() + 300);
    }

    #[test]
    fn the_pages_failure_is_one_line() {
        assert_eq!(
            page_failed_line("SyntaxError: Invalid regular expression: invalid group specifier name"),
            "page: its scripts did not start in this web view (SyntaxError: Invalid regular expression: invalid group specifier name)"
        );
        let long = page_failed_line(&format!("a\nb {}", "x".repeat(500)));
        assert!(long.starts_with("page: its scripts did not start in this web view (a b xxx"), "{long}");
        assert!(!long.contains('\n'));
        assert_eq!(long.chars().count(), "page: its scripts did not start in this web view ()".len() + 300);
    }

    #[test]
    fn times_are_utc() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(1_793_787_962), "2026-11-04T10:26:02Z");
        assert_eq!(utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc(1_709_251_199), "2024-02-29T23:59:59Z");
        assert_eq!(utc(4_102_444_799), "2099-12-31T23:59:59Z");
        assert_eq!(stamp(1_793_787_962, 4242, "x"), "2026-11-04T10:26:02Z [4242] x");
    }

    #[test]
    fn the_start_line_says_which_copy_and_how() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let program = r"C:\Program Files\6529 Validator\validator-app.exe";
        assert_eq!(
            start_line("0.1.0-rc.7", 4242, program, &args(&["--background"]), "WebView2 142.0.3595.53"),
            r#"start: 0.1.0-rc.7, pid 4242, "C:\Program Files\6529 Validator\validator-app.exe" --background: the tray icon only; WebView2 142.0.3595.53"#
        );
        assert_eq!(
            start_line("0.1.0-rc.7", 7, "/Applications/x", &args(&["--data-dir", r"D:\a b"]), "WebKit 621"),
            r#"start: 0.1.0-rc.7, pid 7, /Applications/x --data-dir "D:\a b": with its window; WebKit 621"#
        );
        assert_eq!(command_line("p", &args(&["", "a\"b"])), r#"p "" "a\"b""#);
    }

    #[test]
    fn window_lines_say_why() {
        assert_eq!(window_line(Window::Opened, Why::TrayIcon), "window: opened (a click on the tray icon)");
        assert_eq!(
            window_line(Window::Forward, Why::AnotherStart),
            "window: brought forward (another start of the app)"
        );
        assert_eq!(window_line(Window::Closed, Why::CloseButton), "window: closed (its close button)");
        assert_eq!(window_line(Window::Opened, Why::Start), "window: opened (the app started)");
        assert_eq!(
            window_not_opened(Why::MenuOpen, "WebView2 is missing"),
            "window: not opened (Open 6529 Validator in the menu): WebView2 is missing"
        );
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("validator-app-log-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn a_repeated_line_is_counted_not_written() {
        let d = dir("repeat");
        let mut log = Log::new(d.clone(), 9);
        log.write(100, "page: x");
        for t in 104..=140 {
            if t % 4 == 0 {
                log.write(t, "page: x");
            }
        }
        log.write(141, "window: closed (its close button)");
        log.write(142, "page: y");
        log.write(143, "page: y");
        log.flush();
        log.flush();
        let text = std::fs::read_to_string(d.join(FILE)).unwrap();
        assert_eq!(
            text,
            "1970-01-01T00:01:40Z [9] page: x\n\
             1970-01-01T00:02:20Z [9] (the line before came 10 more times, the last at this time)\n\
             1970-01-01T00:02:21Z [9] window: closed (its close button)\n\
             1970-01-01T00:02:22Z [9] page: y\n\
             1970-01-01T00:02:23Z [9] (the line before came 1 more time, the last at this time)\n"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn past_512_kb_a_new_file_starts() {
        let d = dir("cap");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(FILE), vec![b'a'; CAP as usize]).unwrap();
        let mut log = Log::new(d.clone(), 1);
        log.write(0, "one");
        assert_eq!(std::fs::metadata(d.join(FILE)).unwrap().len(), CAP + "1970-01-01T00:00:00Z [1] one\n".len() as u64);
        assert!(!d.join(OLD_FILE).exists(), "512 KB exactly is kept");
        log.write(1, "two");
        assert_eq!(std::fs::read_to_string(d.join(FILE)).unwrap(), "1970-01-01T00:00:01Z [1] two\n");
        assert!(std::fs::metadata(d.join(OLD_FILE)).unwrap().len() > CAP);
        let _ = std::fs::remove_dir_all(&d);
    }
}
