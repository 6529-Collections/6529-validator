//! What the window does when its web view fails, so that it never stays an
//! empty frame (B99).
//!
//! Up to rc.6, when WebView2's browser process ended (a crash, an update of
//! WebView2, another program ending it), the window kept its title and
//! went white (rc.5) or black (rc.6) for good, and opening the app again
//! only focused it. Every load then failed, and rc.6 logged the error every
//! 4 seconds. Now the app is told (WebView2's `ProcessFailed`, WKWebView's
//! `webViewWebContentProcessDidTerminate`), or finds out from a load that
//! fails, and:
//!
//! - when only the page's process ended, signs in again on the same page in
//!   the same web view;
//! - when the web view itself is gone (WebView2's browser process ended, a
//!   load failed, or the page stopped answering), builds a new web view in
//!   the same window and signs in again on the same page;
//! - after [`LIMIT`] of these in [`SPAN`], stops trying and shows the app's
//!   own screen, "The page stopped", with Reopen and Open in your browser;
//! - if even that screen fails, closes the window (the tray icon stays) and
//!   asks the same question in a system dialog (Windows).
//!
//! Each failure is one line in the log, with what the app did about it.

use std::time::{Duration, Instant};

/// How many failures in [`SPAN`] are mended before the app stops trying.
pub const LIMIT: usize = 3;
/// The span [`LIMIT`] counts over.
pub const SPAN: Duration = Duration::from_secs(120);

/// What failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// WebView2's browser process ended: every web view of it is gone.
    Browser,
    /// The page's own process ended (WebView2's renderer, WKWebView's web
    /// content process); the web view is still there.
    Page,
    /// The page's process stopped answering.
    Unresponsive,
    /// Another of WebView2's processes ended (`GPU process`, `utility
    /// process`): WebView2 starts it again by itself.
    Helper(&'static str),
    /// A load in the web view failed: the web view is taken to be gone.
    Load,
}

/// A failure, with the system's details (the reason and exit code).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// What failed.
    pub kind: Kind,
    /// The details, for the log.
    pub detail: String,
}

impl Failure {
    /// A load that failed, with the web view's error.
    pub fn load(error: &str) -> Failure {
        Failure { kind: Kind::Load, detail: error.to_string() }
    }
}

/// What the app does about a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mend {
    /// Nothing: the web view carries on.
    Nothing,
    /// Sign in again on the same page, in the same web view.
    Reload,
    /// A new web view in the same window, signed in again on the same page.
    Rebuild,
    /// Too many failures: a new web view with the app's "The page stopped"
    /// screen.
    Stopped,
    /// A failure after "The page stopped": close the window and ask.
    Close,
}

/// The failures of one window's web view.
#[derive(Debug, Default)]
pub struct Mender {
    recent: Vec<Instant>,
    stopped: bool,
}

impl Mender {
    /// What to do about a failure of `kind` at `now`.
    pub fn decide(&mut self, kind: &Kind, now: Instant) -> Mend {
        let mend = match kind {
            Kind::Helper(_) => return Mend::Nothing,
            Kind::Page => Mend::Reload,
            Kind::Browser | Kind::Unresponsive | Kind::Load => Mend::Rebuild,
        };
        if self.stopped {
            return Mend::Close;
        }
        self.recent.retain(|t| now.saturating_duration_since(*t) < SPAN);
        self.recent.push(now);
        if self.recent.len() > LIMIT {
            self.stopped = true;
            return Mend::Stopped;
        }
        mend
    }

    /// A fresh start: Reopen was pressed, or the window closed.
    pub fn reset(&mut self) {
        *self = Mender::default();
    }
}

/// A failure WebView2 reported (`ProcessFailed`): its kind, and its reason
/// and exit code when the runtime gives them (`ICoreWebView2ProcessFailedEventArgs2`).
pub fn webview2(kind: i32, reason: Option<i32>, exit_code: Option<i32>) -> Failure {
    let kind = match kind {
        0 => Kind::Browser,
        1 => Kind::Page,
        2 => Kind::Unresponsive,
        3 => Kind::Helper("renderer process of a frame"),
        4 => Kind::Helper("utility process"),
        5 => Kind::Helper("sandbox helper process"),
        6 => Kind::Helper("GPU process"),
        7 => Kind::Helper("plugin process"),
        8 => Kind::Helper("plugin broker process"),
        _ => Kind::Helper("other process"),
    };
    let reason = reason.map(|r| match r {
        0 => "unexpected".to_string(),
        1 => "not answering".to_string(),
        2 => "ended by another program".to_string(),
        3 => "crashed".to_string(),
        4 => "could not start".to_string(),
        5 => "out of memory".to_string(),
        6 => "its profile was deleted".to_string(),
        r => format!("reason {r}"),
    });
    let code = exit_code.map(|c| format!("exit code {c}"));
    let detail = [reason, code].into_iter().flatten().collect::<Vec<_>>().join(", ");
    Failure { kind, detail }
}

/// The log's line for a failure and what the app did.
pub fn line(f: &Failure, mend: Mend) -> String {
    let what = match &f.kind {
        Kind::Browser => "WebView2's browser process ended".to_string(),
        Kind::Page => "the page's process ended".to_string(),
        Kind::Unresponsive => "the page stopped answering".to_string(),
        Kind::Helper(name) => format!("WebView2's {name} ended"),
        Kind::Load => "a load in the web view failed".to_string(),
    };
    let detail = if f.detail.is_empty() { String::new() } else { format!(" ({})", f.detail) };
    let did = match mend {
        Mend::Nothing => "the web view carries on".to_string(),
        Mend::Reload => "signing in again on the same page".to_string(),
        Mend::Rebuild => "a new web view in the same window".to_string(),
        Mend::Stopped => format!(
            "{} failures in {} minutes, so the window shows \"The page stopped\"",
            LIMIT + 1,
            SPAN.as_secs() / 60
        ),
        Mend::Close => "again after \"The page stopped\", so the window closes".to_string(),
    };
    format!("page: {what}{detail}; {did}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_failure_has_its_mend() {
        let now = Instant::now();
        let mut m = Mender::default();
        assert_eq!(m.decide(&Kind::Helper("GPU process"), now), Mend::Nothing);
        assert_eq!(m.decide(&Kind::Page, now), Mend::Reload);
        m.reset();
        assert_eq!(m.decide(&Kind::Browser, now), Mend::Rebuild);
        m.reset();
        assert_eq!(m.decide(&Kind::Unresponsive, now), Mend::Rebuild);
        m.reset();
        // rc.6's 0x8007139F on every load: a new web view, once.
        assert_eq!(m.decide(&Kind::Load, now), Mend::Rebuild);
    }

    #[test]
    fn after_three_mends_in_two_minutes_the_page_stopped_screen() {
        let t = Instant::now();
        let s = |n: u64| t + Duration::from_secs(n);
        let mut m = Mender::default();
        assert_eq!(m.decide(&Kind::Browser, s(0)), Mend::Rebuild);
        assert_eq!(m.decide(&Kind::Page, s(10)), Mend::Reload);
        // A helper process doesn't count.
        assert_eq!(m.decide(&Kind::Helper("GPU process"), s(11)), Mend::Nothing);
        assert_eq!(m.decide(&Kind::Load, s(20)), Mend::Rebuild);
        assert_eq!(m.decide(&Kind::Browser, s(30)), Mend::Stopped);
        // On "The page stopped", one more failure closes the window.
        assert_eq!(m.decide(&Kind::Browser, s(40)), Mend::Close);
        assert_eq!(m.decide(&Kind::Page, s(500)), Mend::Close);
        assert_eq!(m.decide(&Kind::Helper("GPU process"), s(501)), Mend::Nothing);
        // Reopen, or a new window: mended again.
        m.reset();
        assert_eq!(m.decide(&Kind::Browser, s(600)), Mend::Rebuild);
    }

    #[test]
    fn failures_older_than_two_minutes_are_forgotten() {
        let t = Instant::now();
        let s = |n: u64| t + Duration::from_secs(n);
        let mut m = Mender::default();
        for n in 0..20 {
            // One every 50 seconds: never 4 in 2 minutes.
            assert_eq!(m.decide(&Kind::Browser, s(n * 50)), Mend::Rebuild, "{n}");
        }
        // 850, 900, 950 and now 951: four in two minutes.
        assert_eq!(m.decide(&Kind::Browser, s(19 * 50 + 1)), Mend::Stopped);
    }

    #[test]
    fn webview2s_kinds_and_reasons() {
        let f = webview2(0, Some(2), Some(1));
        assert_eq!(f, Failure { kind: Kind::Browser, detail: "ended by another program, exit code 1".into() });
        assert_eq!(webview2(1, Some(3), None).kind, Kind::Page);
        assert_eq!(webview2(1, Some(3), None).detail, "crashed");
        assert_eq!(webview2(2, None, None), Failure { kind: Kind::Unresponsive, detail: String::new() });
        assert_eq!(webview2(6, None, Some(-1)).kind, Kind::Helper("GPU process"));
        assert_eq!(webview2(3, None, None).kind, Kind::Helper("renderer process of a frame"));
        assert_eq!(
            webview2(42, Some(9), None),
            Failure { kind: Kind::Helper("other process"), detail: "reason 9".into() }
        );
    }

    #[test]
    fn each_failure_is_one_line_with_what_was_done() {
        assert_eq!(
            line(&webview2(0, Some(2), Some(1)), Mend::Rebuild),
            "page: WebView2's browser process ended (ended by another program, exit code 1); a new web view in the same window"
        );
        assert_eq!(
            line(&Failure { kind: Kind::Page, detail: "WKWebView's web content process".into() }, Mend::Reload),
            "page: the page's process ended (WKWebView's web content process); signing in again on the same page"
        );
        assert_eq!(
            line(&webview2(6, Some(3), Some(5)), Mend::Nothing),
            "page: WebView2's GPU process ended (crashed, exit code 5); the web view carries on"
        );
        assert_eq!(
            line(&Failure::load("WebView2 error: 0x8007139F"), Mend::Stopped),
            "page: a load in the web view failed (WebView2 error: 0x8007139F); 4 failures in 2 minutes, so the window shows \"The page stopped\""
        );
        assert_eq!(
            line(&webview2(0, None, None), Mend::Close),
            "page: WebView2's browser process ended; again after \"The page stopped\", so the window closes"
        );
    }
}
