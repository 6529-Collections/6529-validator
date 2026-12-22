//! The app's own screens: what the window shows when the validator's page
//! cannot, because the validator service is stopped, starting, not
//! installed, not answering, or belongs to another user, or because the
//! window's page stopped. The app serves them itself (the custom scheme
//! `validator-app:`), in the page's colours and type (node-ui `app.css`;
//! Montserrat, which the page also uses, served from the app).
//!
//! Names (owner, option b): "6529 Validator" is the app, this window and
//! the tray icon; "the validator service" is the part that signs, on every
//! button and line that starts, stops, restarts or reports on it.
//!
//! The Starting, stuck and not-answering screens show the service's start
//! live from `run/progress.json` (crate::progress, B117): what it does now
//! and for how long, a tick for each step done, a restart and why, and its
//! last events under Details. Their script asks the app for that part
//! again every 1.5 seconds (`/screen/live`) and counts the seconds itself,
//! so the screen never reloads while it waits.
//!
//! Buttons post one word to the app (`window.ipc.postMessage`): `start`,
//! `stop`, `restart`, `pause`, `cancel`, `releases`, `download`, `reopen`,
//! `browser`, `open-logs`. The app takes them only from these screens.
//!
//! Every screen has the page's bar and footer (owner, 9 Nov 2026: on the
//! Log screen "not clear how you get back to regular top menu"): the logo,
//! the name and the release, the page's ten tabs and ≡ (crate::nav, the
//! page's own list), and Show the log · Report a problem at the foot. A tab
//! opens its page in this window (`open` and the page, [`is_word`]) while
//! the validator's page answers; while it doesn't, a press says why on a
//! line under the bar ([`closed_line`]). The app tells the bar that line
//! again after each look at the validator (`window.appBar`, [`bar_state`]).

use crate::control::Action;
use crate::progress::{elapsed_words, ordinal, Progress, Step};

/// The custom scheme of the app's screens.
pub const SCHEME: &str = "validator-app";

/// Which screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Screen {
    /// The service is stopped (the app's Stop): Start.
    Stopped,
    /// Set to start by itself, but not running (or stopped with an error):
    /// Start.
    NotRunning,
    /// Starting: the page opens when it answers.
    Starting,
    /// A step of the start has run past its patience (the step's id):
    /// Restart.
    Stuck(String),
    /// Stop, confirmed here before anything happens.
    ConfirmStop,
    /// Stopping.
    Stopping,
    /// Restarting (Restart pressed; Windows' prompt may be up).
    Restarting,
    /// No validator service on this computer.
    Missing,
    /// This user may not read the validator's folder.
    Forbidden,
    /// Running, but its page has not answered for a while: Restart.
    NotAnswering,
    /// Another program answers at the address the validator service wrote
    /// down (B130): not opened; Restart.
    NotTheValidator,
    /// Start, Stop or Restart did not happen, with the reason.
    Failed(Action, String),
    /// Anything else, with the reason.
    Error(String),
    /// The web view's page failed again and again (crate::mend): Reopen,
    /// or open it in the browser.
    PageStopped,
    /// The validator service's log (crate::logview).
    Log,
    /// Report a problem, with the report as it goes out (crate::report).
    Report(String),
    /// A job got no answer in time (a permission prompt left open): the
    /// words say what to do.
    NoAnswer(String),
}

/// The platform the words are for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    /// Windows: UAC asks before Stop, Start and Restart.
    Windows,
    /// macOS: the user's own LaunchAgent.
    Mac,
    /// macOS with the system daemon (set up in Terminal).
    MacDaemon,
}

/// What the screens say beside the screen itself: where the log is, the
/// service's start, how long its page has not answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ctx {
    /// Whose words.
    pub os: Os,
    /// The service's log folder, as the holder may type it.
    pub logs: String,
    /// `run/progress.json`, when there is one.
    pub progress: Option<Progress>,
    /// Since when the page has not answered (Unix ms).
    pub silent_since_ms: Option<u64>,
    /// Whether the service answers now (Pause needs it).
    pub reachable: bool,
    /// Now (Unix ms).
    pub now_ms: u64,
    /// Windows: the Windows user the .msi let open the validator, as it
    /// recorded it (DOMAIN\name), for the screen of another user (B136).
    pub installed_for: Option<String>,
    /// The release the validator service runs, when it runs and says so
    /// (rc.10): under the name when it differs from the app's.
    pub service_release: Option<String>,
    /// What the app is still doing (crate::sm::window::Job::doing), while a
    /// job runs: a press of another button waits for it.
    pub busy: Option<&'static str>,
    /// The screen the window would show in place of the validator's page,
    /// while that page doesn't answer (crate::sm::window::View::page_down);
    /// none while it answers. The bar's tabs say why from it.
    pub page_down: Option<Screen>,
    /// The bar as the validator's page last drew it, for the screens' own.
    pub page_bar: Option<PageBar>,
    /// The holder's Light or Dark (the page's Settings), kept by the app;
    /// none to follow the system.
    pub theme: Option<Theme>,
    /// While the app reads the validator's state again after a job's answer
    /// didn't arrive (crate::sm::window::Job::checking): said instead of the
    /// busy note.
    pub checking: Option<&'static str>,
}

impl Ctx {
    /// The words for `os`, with nothing known yet.
    pub fn new(os: Os, logs: String) -> Ctx {
        Ctx {
            os,
            logs,
            progress: None,
            silent_since_ms: None,
            reachable: false,
            now_ms: 0,
            installed_for: None,
            service_release: None,
            busy: None,
            page_down: None,
            page_bar: None,
            theme: None,
            checking: None,
        }
    }
}

struct Words {
    pill: Option<(&'static str, &'static str)>,
    title: String,
    /// Each a paragraph of HTML (escaped by the builder).
    paras: Vec<String>,
    /// A How? after the paragraphs: (summary, text).
    how: Option<(&'static str, &'static str)>,
    buttons: Vec<(&'static str, &'static str, &'static str)>,
    notes: Vec<String>,
    /// The live part: the start's steps (true) or only its events.
    live: Live,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Live {
    None,
    Events,
    Steps,
}

/// The How?s, in the page's own words where it has them (node-ui
/// `explain.js`, "When Tor can't connect").
const HOW_TOR: &str = "Tor sends the validator's connections through relays around the world, so peers and Ethereum \
    servers can't see this computer's internet address. Some networks stop connections to Tor's relays.";
const HOW_TOR_TIPS: &str =
    "Tor needs this computer's clock and time zone to be right. A firewall, antivirus or VPN on \
    this computer can block Tor. Some networks block it: another network may work.";
const HOW_ETHEREUM: &str = "The validator reads Ethereum from public servers and checks every answer itself. It asks \
    them one after another, and over Tor one can take a minute to answer.";
const HOW_DATA: &str = "Its key, which signs each day's result, and the days it holds. Both stay on this computer.";
const HOW_PAGE: &str = "The page shows the day, the key and the settings. It opens in this window.";
/// macOS asks once whether the validator may find devices on the local
/// network: its location check asks the home router for this network's
/// public address (node `detect_location`, UPnP and NAT-PMP). Said where
/// the question comes, while it starts (testers asked why).
const HOW_LOCAL_NETWORK: &str = "The validator asks your router for this network's public address, to learn your \
    country (its daily reports name your continent). It asks nothing else on your network. It works either way: with \
    Don't Allow, pick your country in Settings › Privacy.";
const HOW_RESTART: &str = "Restart stops the validator service and starts it again from the first step. The key, \
    the settings and the history stay as they are.";
const HOW_RESTARTED_WINDOWS: &str = "When the validator service stops with an error, Windows starts it again: after \
    30 seconds the first time, 1 minute the next, then every 5 minutes.";

fn step_how(id: &str) -> Option<&'static str> {
    match id {
        "tor" => Some(HOW_TOR),
        "ethereum" => Some(HOW_ETHEREUM),
        "data" => Some(HOW_DATA),
        "page" => Some(HOW_PAGE),
        _ => None,
    }
}

/// "Connecting to Tor" as it reads inside a sentence.
fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().chain(c).collect(),
        None => String::new(),
    }
}

/// A time that the screen's script keeps counting: `since` in Unix ms.
fn ticking(since_ms: u64, now_ms: u64) -> String {
    format!("<span data-since=\"{since_ms}\">{}</span>", elapsed_words(now_ms.saturating_sub(since_ms)))
}

fn words(screen: &Screen, ctx: &Ctx) -> Words {
    let os = ctx.os;
    let permission = |when: &str| match os {
        Os::Windows => vec![format!("Windows asks for permission {when}.")],
        Os::MacDaemon => vec![format!("macOS asks for an administrator's password {when}.")],
        Os::Mac => vec![],
    };
    let log_note = format!("Its log is in {}.", esc(&ctx.logs));
    let w = |pill, title: &str, paras: &[&str], buttons, notes| Words {
        pill,
        title: title.to_string(),
        paras: paras.iter().map(|p| esc(p)).collect(),
        how: None,
        buttons,
        notes,
        live: Live::None,
    };
    let start = vec![("start", "Start the validator service", "btn-primary")];
    let restart = vec![
        ("restart", "Restart the validator service", "btn-primary"),
        ("show-log", "Show the log", "btn-ghost"),
        ("open-logs", "Open the log folder", "btn-ghost"),
    ];
    let progress = ctx.progress.as_ref();
    match screen {
        Screen::Stopped => w(
            Some(("off", "Stopped")),
            "The validator service is stopped.",
            &[
                "It stays stopped, even after the computer restarts, until you start it.",
                "Your key, your settings and the history are still here.",
            ],
            start,
            permission("first"),
        ),
        Screen::NotRunning => match progress.and_then(|p| p.failed.as_ref().map(|f| (p, f))) {
            Some((p, failed)) => {
                let again = if os == Os::Windows && p.under_service {
                    " Windows starts it again by itself within 5 minutes."
                } else {
                    ""
                };
                let mut notes = permission("first");
                notes.push(log_note);
                Words {
                    pill: Some(("needs", "Stopped")),
                    title: "The validator service stopped.".into(),
                    paras: vec![format!("{}{again}", esc(&failed.text))],
                    how: (os == Os::Windows && p.under_service).then_some(("How?", HOW_RESTARTED_WINDOWS)),
                    buttons: vec![
                        ("start", "Start the validator service", "btn-primary"),
                        ("show-log", "Show the log", "btn-ghost"),
                        ("open-logs", "Open the log folder", "btn-ghost"),
                    ],
                    notes,
                    live: Live::Events,
                }
            }
            None => w(
                Some(("needs", "Not running")),
                "The validator service is not running.",
                &["It is set to start by itself, but it is not running now."],
                start,
                permission("first"),
            ),
        },
        Screen::Starting => Words {
            live: Live::Steps,
            how: (os == Os::Mac).then_some(("If macOS asks about your local network", HOW_LOCAL_NETWORK)),
            ..w(
                Some(("wait", "Starting")),
                "Starting the validator service.",
                &["Its page opens here when it is ready."],
                vec![],
                vec![],
            )
        },
        Screen::Stuck(id) => {
            let step = progress.and_then(|p| p.step(id));
            let doing = step.map(|s| lower_first(&s.doing)).unwrap_or_else(|| "starting".into());
            let since = step.and_then(|s| s.since_unix_ms).unwrap_or(ctx.now_ms);
            let mut notes = permission("first");
            notes.push(log_note);
            Words {
                pill: Some(("needs", "Taking long")),
                title: "Starting is taking too long.".into(),
                // A restart doesn't get through a network that blocks Tor:
                // only the other steps say it helps.
                paras: vec![format!(
                    "It has been {} for {}.{}",
                    esc(&doing),
                    ticking(since, ctx.now_ms),
                    if id == "tor" { "" } else { " Restart it to try again." }
                )],
                how: Some(if id == "tor" { ("If Tor doesn't connect", HOW_TOR_TIPS) } else { ("What Restart does", HOW_RESTART) }),
                buttons: restart,
                notes,
                live: Live::Steps,
            }
        }
        Screen::ConfirmStop => {
            let mut paras = vec![esc("It stops signing and stays stopped, even after the computer restarts, until you start it again.")];
            let mut buttons = vec![("stop", "Stop the validator service", "btn-danger")];
            if ctx.reachable {
                paras.push(esc(
                    "To stop signing for a while, pause it instead. The validator service keeps running and checking, and signs again when you resume.",
                ));
                buttons.push(("pause", "Pause signing", "btn-ghost"));
            }
            buttons.push(("cancel", "Cancel", "btn-ghost"));
            Words {
                pill: None,
                title: "Stop the validator service?".into(),
                paras,
                how: None,
                buttons,
                notes: permission("next"),
                live: Live::None,
            }
        }
        Screen::Stopping => w(
            Some(("wait", "Stopping")),
            "Stopping the validator service.",
            &["This takes a few seconds."],
            vec![],
            vec![],
        ),
        Screen::Restarting => w(
            Some(("wait", "Restarting")),
            "Restarting the validator service.",
            &["It stops, then starts again from the first step."],
            vec![],
            permission("first"),
        ),
        // rc.10: on Windows an update that failed could leave no service
        // (validator.wxs ServiceBack); what to do, from the download page.
        Screen::Missing => match os {
            Os::Windows => w(
                Some(("needs", "Not installed")),
                "The validator service is not installed.",
                &["This computer has no validator service. Restart Windows, then run Setup.exe from 6529.io/validator again. Your key and data are kept."],
                vec![("download", "Open 6529.io/validator", "btn-ghost")],
                vec![],
            ),
            Os::Mac | Os::MacDaemon => w(
                Some(("needs", "Not installed")),
                "The validator service is not installed.",
                &["This computer has no validator service. Install 6529 Validator again from the release page."],
                vec![("releases", "Open the release page", "btn-ghost")],
                vec![],
            ),
        },
        Screen::Forbidden => match os {
            Os::MacDaemon => w(
                None,
                "Open it from Terminal.",
                &[
                    "This computer runs the validator service as a system service, set up in Terminal. Only its own account can read its folder, so this app cannot open its page.",
                    "In Terminal, validator open asks for your password and opens the page in your browser.",
                ],
                vec![],
                vec![],
            ),
            // B136: a Windows user, never an "account" (a tester read it
            // as their wallet); the user it was installed for, when the
            // .msi recorded one; and a way in for this user.
            _ => {
                let who = match &ctx.installed_for {
                    Some(name) => format!(
                        "It was installed for the Windows user {}, and only that user can open its page here so far.",
                        esc(name)
                    ),
                    None => esc(
                        "It was installed for another Windows user on this computer, and only that user can open its page here so far.",
                    ),
                };
                Words {
                    pill: None,
                    title: "This Windows user can't open the validator yet.".into(),
                    paras: vec![
                        who,
                        esc("Add this Windows user to open it too. Windows asks for an administrator's approval once."),
                        esc("It keeps signing either way."),
                    ],
                    how: None,
                    buttons: vec![("allow-user", "Add this Windows user", "btn-primary")],
                    notes: vec![],
                    live: Live::None,
                }
            }
        },
        Screen::NotAnswering => {
            let lede = match ctx.silent_since_ms {
                Some(since) => format!(
                    "It is running, but its page has not answered for {}. Restart it to try again.",
                    ticking(since, ctx.now_ms)
                ),
                None => esc("It is running, but its page does not answer. Restart it to try again."),
            };
            let mut notes = permission("first");
            notes.push(log_note);
            Words {
                pill: Some(("needs", "Not answering")),
                title: "The validator service is not answering.".into(),
                paras: vec![lede],
                how: Some(("What Restart does", HOW_RESTART)),
                buttons: restart,
                notes,
                live: if progress.is_some() { Live::Events } else { Live::None },
            }
        }
        Screen::NotTheValidator => {
            let mut notes = permission("first");
            notes.push(log_note);
            Words {
                pill: Some(("needs", "Not opened")),
                title: "Another program has the page's address.".into(),
                paras: vec![
                    esc("Something else on this computer answers where the validator service's page should be, so the app did not open it."),
                    esc("Restart the validator service to start its page again."),
                ],
                how: Some(("What Restart does", HOW_RESTART)),
                buttons: restart,
                notes,
                live: if progress.is_some() { Live::Events } else { Live::None },
            }
        }
        Screen::Failed(action, why) => Words {
            pill: None,
            title: match action {
                Action::Start => "The validator service did not start.".into(),
                Action::Stop => "The validator service did not stop.".into(),
                Action::Restart => "The validator service did not restart.".into(),
            },
            paras: vec![esc(why)],
            how: None,
            buttons: vec![("cancel", "OK", "btn-ghost")],
            notes: vec![],
            live: Live::None,
        },
        Screen::NoAnswer(why) => Words {
            pill: Some(("wait", "Waiting for you")),
            title: "No answer from the permission prompt.".into(),
            paras: vec![esc(why)],
            how: None,
            buttons: vec![("cancel", "OK", "btn-ghost")],
            notes: vec![],
            live: Live::None,
        },
        Screen::Error(why) => Words {
            pill: Some(("needs", "Needs a look")),
            title: "The app could not reach the validator service.".into(),
            paras: vec![esc(why)],
            how: None,
            buttons: vec![("cancel", "OK", "btn-ghost")],
            notes: vec![],
            live: Live::None,
        },
        Screen::PageStopped => w(
            None,
            "The page stopped.",
            &["Reopen it, or open it in your browser.", "The validator service keeps signing either way."],
            vec![("reopen", "Reopen", "btn-primary"), ("browser", "Open in your browser", "btn-ghost")],
            vec![],
        ),
        // Drawn by their own builders (render).
        Screen::Log | Screen::Report(_) => w(None, "Report a problem.", &[], vec![], vec![]),
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn how_box(summary: &str, text: &str, key: &str) -> String {
    format!(
        "<details class=\"how\" data-how=\"{}\"><summary>{}</summary><p>{}</p></details>",
        esc(key),
        esc(summary),
        esc(text)
    )
}

const ICON_DONE: &str = r#"<svg class="g" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="currentColor" opacity=".16"/><circle cx="12" cy="12" r="10" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M7.4 12.4l3.1 3.1 6.1-6.3" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>"#;
const ICON_NOW: &str = r#"<svg class="g spin" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5" fill="none" stroke="currentColor" stroke-width="1.8" opacity=".3"/><path d="M12 2.5a9.5 9.5 0 0 1 9.5 9.5" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg>"#;
const ICON_WAIT: &str = r#"<svg class="g" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-dasharray="3 3"/></svg>"#;
const ICON_FAILED: &str = r#"<svg class="g" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="currentColor" opacity=".16"/><circle cx="12" cy="12" r="10" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M12 7v6.2" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/><circle cx="12" cy="16.6" r="1.3" fill="currentColor"/></svg>"#;

/// The restart notice: "The validator service stopped and Windows
/// restarted it (2nd time). No Ethereum server answered through Tor."
/// B145: a stop on purpose (Stop, an update, the computer restarting) says
/// so too, and each says the work goes on: testers saw "3 of 8 steps done"
/// come back as a fresh start with nothing to say why.
fn restart_notice(p: &Progress, os: Os) -> Option<String> {
    let prev = p.previous.as_ref()?;
    if prev.ended == "stopped" {
        let by = if prev.text.is_empty() { String::new() } else { format!(" {}", prev.text) };
        return Some(format!(
            "The validator service was stopped at {}{by}, then started again. {CARRIES_ON}",
            utc_time(prev.unix_ms)
        ));
    }
    let why = if prev.text.is_empty() { String::new() } else { format!("{} ", prev.text) };
    if p.restarts == 0 {
        return None;
    }
    let who = match (os, p.under_service) {
        (Os::Windows, true) => "Windows restarted it",
        (Os::Mac | Os::MacDaemon, true) => "macOS restarted it",
        _ => "it was started again",
    };
    Some(format!(
        "The validator service stopped at {} and {who} ({} time). {why}{CARRIES_ON}",
        utc_time(prev.unix_ms),
        ordinal(p.restarts)
    ))
}

/// What a restart notice ends with (the page's views.js CARRIES_ON).
const CARRIES_ON: &str = "It keeps what it finished.";

/// "14:02 UTC" for a time in Unix ms.
fn utc_time(unix_ms: u64) -> String {
    let t = unix_ms / 1000 % 86_400;
    format!("{:02}:{:02} UTC", t / 3600, t % 3600 / 60)
}

/// The steps and the now line (`Live::Steps`).
fn steps_html(p: &Progress, ctx: &Ctx, stuck: Option<&str>) -> String {
    let now = ctx.now_ms;
    let mut out = String::new();
    if let Some(n) = restart_notice(p, ctx.os) {
        out.push_str(&format!("<p class=\"notice\">{}</p>", esc(&n)));
        if ctx.os == Os::Windows && p.under_service {
            out.push_str(&how_box("Why it restarted", HOW_RESTARTED_WINDOWS, "restarted"));
        }
    }
    if let Some(s) = p.now_step() {
        let since = s.since_unix_ms.unwrap_or(now);
        let detail = s.detail.as_deref().filter(|d| !d.is_empty()).map(|d| format!("{}, ", esc(d))).unwrap_or_default();
        out.push_str(&format!(
            "<p class=\"nowline\">{ICON_NOW}<span>{}: {detail}{}</span></p>",
            esc(&s.doing),
            ticking(since, now)
        ));
    }
    let done = p.steps.iter().filter(|s| s.state == "done").count();
    out.push_str(&format!(
        "<div class=\"card\"><p class=\"label\">{done} of {} steps done</p><ol class=\"checks\">",
        p.steps.len()
    ));
    for s in &p.steps {
        out.push_str(&step_row(s, now, stuck == Some(s.step.as_str())));
    }
    out.push_str("</ol></div>");
    out
}

fn step_row(s: &Step, now: u64, stuck: bool) -> String {
    let (class, icon, right) = match s.state.as_str() {
        "done" => ("done", ICON_DONE, s.took_ms.map(elapsed_words).unwrap_or_default()),
        "running" => (
            if stuck { "now stuck" } else { "now" },
            if stuck { ICON_FAILED } else { ICON_NOW },
            ticking(s.since_unix_ms.unwrap_or(now), now),
        ),
        "failed" => ("failed", ICON_FAILED, "Stopped".to_string()),
        _ => ("wait", ICON_WAIT, String::new()),
    };
    let label = if s.label.is_empty() { &s.step } else { &s.label };
    let sub = match (s.state.as_str(), s.detail.as_deref()) {
        ("running", Some(d)) if !d.is_empty() => format!("<span class=\"sub\">{}</span>", esc(d)),
        _ => String::new(),
    };
    let how = step_how(&s.step).map(|t| how_box("How?", t, &s.step)).unwrap_or_default();
    format!(
        "<li class=\"{class}\">{icon}<div><span class=\"stitle\">{}</span>{how}{sub}</div><span class=\"r\">{right}</span></li>",
        esc(label)
    )
}

/// The last 20 events, oldest first, each with its time (UTC here; the
/// screen's script writes it in the holder's time).
fn events_html(p: Option<&Progress>) -> String {
    let Some(p) = p else { return "<li class=\"none\">Nothing yet.</li>".into() };
    if p.events.is_empty() {
        return "<li class=\"none\">Nothing yet.</li>".into();
    }
    let skip = p.events.len().saturating_sub(20);
    let mut out = String::new();
    for e in &p.events[skip..] {
        let t = e.unix_ms / 1000 % 86_400;
        let level = match e.level.as_str() {
            "warn" => "warn",
            "error" => "error",
            _ => "info",
        };
        out.push_str(&format!(
            "<li class=\"{level}\"><time data-ms=\"{}\">{:02}:{:02}:{:02}</time><span>{}</span></li>",
            e.unix_ms,
            t / 3600,
            t % 3600 / 60,
            t % 60,
            esc(&e.text)
        ));
    }
    out
}

/// The part of the screen the script asks for again: a version line, the
/// live block, a NUL, and the events.
pub fn live(screen: &Screen, ctx: &Ctx) -> String {
    let (v, steps, events) = live_parts(screen, ctx);
    format!("{v}\n{steps}\u{0}{events}")
}

fn live_parts(screen: &Screen, ctx: &Ctx) -> (u64, String, String) {
    let p = ctx.progress.as_ref();
    let v = p.map_or(0, |p| p.written_unix_ms ^ u64::from(p.pid));
    let stuck = match screen {
        Screen::Stuck(id) => Some(id.as_str()),
        _ => None,
    };
    let steps = match (words(screen, ctx).live, p) {
        (Live::Steps, Some(p)) => steps_html(p, ctx, stuck),
        _ => String::new(),
    };
    (v, steps, events_html(p))
}

/// The screen's HTML, for `ctx` (its `now_ms` is the time it is asked).
pub fn render(screen: &Screen, ctx: &Ctx) -> String {
    match screen {
        Screen::Log => return crate::logview::page(&ctx.logs, ctx),
        Screen::Report(text) => return report_screen(text, ctx),
        _ => {}
    }
    let w = words(screen, ctx);
    let mut body = String::new();
    // The state, where the bar doesn't say it already (quiet_pill).
    if let (Some((kind, label)), None) = (w.pill, &ctx.page_down) {
        body.push_str(&format!("<p class=\"pill {kind}\"><span class=\"mark\"></span>{}</p>", esc(label)));
    }
    body.push_str(&format!("<h1>{}</h1>", esc(&w.title)));
    for p in &w.paras {
        body.push_str(&format!("<p class=\"lede\">{p}</p>"));
    }
    if let Some((summary, text)) = w.how {
        body.push_str(&how_box(summary, text, "screen"));
    }
    let (v, steps, events) = live_parts(screen, ctx);
    if w.live == Live::Steps {
        body.push_str(&format!("<div id=\"live\" data-v=\"{v}\">{steps}</div>"));
    }
    if !w.buttons.is_empty() {
        body.push_str("<div class=\"actions\">");
        for (word, label, class) in &w.buttons {
            let keep = if *word == "open-logs" { " data-keep=\"1\"" } else { "" };
            body.push_str(&format!(
                "<button type=\"button\" class=\"btn {class}\" data-say=\"{word}\"{keep}>{}</button>",
                esc(label)
            ));
        }
        body.push_str("</div>");
    }
    for n in &w.notes {
        body.push_str(&format!("<p class=\"note\">{n}</p>"));
    }
    // A job still runs (crate::sm::window): another press does nothing
    // until it ends, and the screen says so. Not on the job's own screens,
    // which say it already.
    if let Some(doing) =
        ctx.busy.filter(|_| !matches!(screen, Screen::Starting | Screen::Stopping | Screen::Restarting))
    {
        let note = ctx.checking.map_or_else(|| crate::sm::window::busy_note(doing), str::to_string);
        body.push_str(&format!("<p class=\"note\">{}</p>", esc(&note)));
    }
    if w.live != Live::None {
        if w.live == Live::Events {
            body.push_str(&format!("<div id=\"live\" data-v=\"{v}\" hidden></div>"));
        }
        body.push_str(&format!(
            "<details class=\"details\" data-how=\"details\"><summary>Details</summary><ol id=\"events\" class=\"events\">{events}</ol></details>"
        ));
    }
    document(&body, screen, ctx)
}

/// Report a problem (crate::report): a comment box, the report in full as
/// it goes out, and the two ways out: copy it and open Send feedback, which
/// links the Ministry of Validation wave, or save it as a file. Nothing is
/// sent by the app.
fn report_screen(text: &str, ctx: &Ctx) -> String {
    let here = Screen::Report(String::new());
    let body = format!(
        "<h1>Report a problem.</h1>\
<p class=\"lede\">Nothing leaves this computer until you post it. Copy the report, then post it in the {wave} wave from Send feedback on 6529.io.</p>\
<label class=\"field\" for=\"comment\">What happened? (optional)</label>\
<textarea id=\"comment\" rows=\"4\" spellcheck=\"true\"></textarea>\
<label class=\"field\" for=\"report\">The report</label>\
<pre id=\"report\" class=\"report\" tabindex=\"0\">{}</pre>\
<div class=\"actions\"><button type=\"button\" class=\"btn btn-primary\" id=\"report-copy\">Copy the report and open Send feedback</button>\
<button type=\"button\" class=\"btn btn-ghost\" id=\"report-save\">Save as a file</button>\
<button type=\"button\" class=\"btn btn-ghost\" data-say=\"back\">Back</button></div>\
<p class=\"note\" id=\"report-said\" role=\"status\" aria-live=\"polite\"></p>\
<p class=\"note\">It leaves out account, IP and onion addresses, peer IDs, this computer's name and your user name.</p>",
        esc(text),
        wave = crate::report::WAVE
    );
    // The screen's own script, after the bar's.
    let doc = document(&body, &here, ctx);
    let at = doc.rfind("</script>").unwrap_or(doc.len());
    format!("{}{REPORT_JS}{}", &doc[..at], doc[at..].trim_start_matches("</script>"))
}

const REPORT_JS: &str = r##"
const said = (t) => { document.getElementById("report-said").textContent = t; };
window.reportSaved = said;
const full = () => { const c = document.getElementById("comment").value.trim(), r = document.getElementById("report").textContent;
  return c ? c + "\n\n" + r : r; };
// The app copies the comment and the report, says so through
// reportSaved, and opens the wave in the browser.
document.getElementById("report-copy").addEventListener("click", () => {
  window.ipc.postMessage("copy-report\n" + document.getElementById("comment").value);
});
document.getElementById("report-save").addEventListener("click", () => {
  window.ipc.postMessage("save-report\n" + document.getElementById("comment").value);
});
</script>"##;

/// A whole document around `body`, the screen `here` (the bar, the
/// styles, the footer, the script).
fn document(body: &str, here: &Screen, ctx: &Ctx) -> String {
    format!(
        "{}<body>{}<main>{body}</main>{}<script>{JS}</script></body></html>",
        head(ctx, ""),
        header(here, ctx),
        footer(here)
    )
}

/// The start of every screen's document, up to `</head>`: the holder's
/// theme on `<html>` (or the system's, set by a script, while no choice is
/// known), and the styles: the screens' own, the page's bar's
/// ([`bar_css`]) and `own` (the Log's), each `prefers-color-scheme` turned
/// into that attribute ([`themed`]), so the screens follow the holder's
/// Light or Dark as the page does.
pub(crate) fn head(ctx: &Ctx, own: &str) -> String {
    let (attr, script) = match ctx.theme {
        Some(t) => (format!(" data-theme=\"{}\"", t.word()), ""),
        None => (
            String::new(),
            "<script>(() => { const m = matchMedia(\"(prefers-color-scheme: light)\"); const set = () => { document.documentElement.dataset.theme = m.matches ? \"light\" : \"dark\"; }; set(); m.addEventListener(\"change\", set); })();</script>",
        ),
    };
    format!(
        "<!doctype html><html lang=\"en\"{attr}><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>6529 Validator</title><style>{}{}{BAR_EXTRA}{}</style>{script}</head>",
        themed(CSS),
        bar_css(),
        themed(own)
    )
}

/// A stylesheet's blocks at one level: (what comes before `{`, what is
/// inside it), comments dropped.
fn css_blocks(css: &str) -> Vec<(String, String)> {
    let mut s = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(at) = rest.find("/*") {
        s.push_str(&rest[..at]);
        rest = rest[at + 2..].find("*/").map_or("", |end| &rest[at + 2 + end + 2..]);
    }
    s.push_str(rest);
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(open) = s[i..].find('{').map(|o| i + o) {
        let mut depth = 0usize;
        let mut j = open;
        while j < b.len() {
            match b[j] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            j += 1;
        }
        out.push((s[i..open].trim().to_string(), s[open + 1..j.min(b.len())].to_string()));
        i = (j + 1).min(b.len());
    }
    out
}

/// The classes a part of the page's top bar goes by (node-ui app.css, "the
/// top bar"): a rule whose selector starts with one of them, or names
/// `.topbar`, is the bar's.
const BAR_CLASSES: [&str; 22] = [
    "brand",
    "topmid",
    "topend",
    "nav",
    "clock",
    "status",
    "machine",
    "mname",
    "mdot",
    "menu",
    "menuwrap",
    "menubtn",
    "menuitem",
    "menupages",
    "menusep",
    "menuclock",
    "menuver",
    "iconbtn",
    "updot",
    "updnote",
    "crumb",
    "wrap",
];

fn is_bar_selector(sel: &str) -> bool {
    let sel = sel.trim();
    let sel = sel.strip_prefix(":root[data-theme=\"light\"]").map_or(sel, str::trim);
    if sel.contains(".topbar") {
        return true;
    }
    let first = sel.split([' ', '>', '+', '~']).next().unwrap_or("");
    first.split('.').skip(1).map(|c| c.split([':', '[']).next().unwrap_or("")).any(|c| BAR_CLASSES.contains(&c))
}

fn bar_rules(css: &str) -> String {
    let mut out = String::new();
    for (pre, body) in css_blocks(css) {
        if pre.starts_with("@media") {
            let inner = bar_rules(&body);
            if !inner.is_empty() {
                out.push_str(&format!("{pre} {{\n{inner}}}\n"));
            }
        } else if pre.starts_with('@') {
            continue;
        } else if pre == ":root" {
            // the page's tokens, the bar's alone
            out.push_str(&format!(".topbar {{{body}}}\n"));
        } else if pre == ":root[data-theme=\"light\"]" {
            out.push_str(&format!(":root[data-theme=\"light\"] .topbar {{{body}}}\n"));
        } else if pre.split(',').any(is_bar_selector) {
            out.push_str(&format!("{pre} {{{body}}}\n"));
        }
    }
    out
}

/// The page's own top-bar CSS (node-ui app.css), for the app's screens:
/// every rule of the bar, in its `@media` where it has one and in the
/// page's order, and the page's tokens, given to the bar alone. The bar is
/// then the page's to the pixel: the same width, the same tabs-or-≡ at the
/// same window width (owner, 9 Nov 2026: "the header still changes").
pub fn bar_css() -> &'static str {
    static CSS_OF_BAR: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CSS_OF_BAR.get_or_init(|| bar_rules(include_str!("../../node-ui/assets/app.css")))
}

/// `css` with each `@media (prefers-color-scheme: light)` turned into
/// `:root[data-theme="light"]`, so a screen follows the theme on `<html>`
/// ([`head`]) as the page follows its own.
pub(crate) fn themed(css: &str) -> String {
    let mut out = String::new();
    for (pre, body) in css_blocks(css) {
        if pre == "@media (prefers-color-scheme: light)" {
            for (sel, rule) in css_blocks(&body) {
                let sel: Vec<String> = sel
                    .split(',')
                    .map(|s| match s.trim() {
                        ":root" => ":root[data-theme=\"light\"]".to_string(),
                        s => format!(":root[data-theme=\"light\"] {s}"),
                    })
                    .collect();
                out.push_str(&format!("{} {{{rule}}}\n", sel.join(", ")));
            }
        } else if pre.starts_with("@media") {
            out.push_str(&format!("{pre} {{\n{}}}\n", themed(&body)));
        } else {
            out.push_str(&format!("{pre} {{{body}}}\n"));
        }
    }
    out
}

/// What the page's bar takes from the page's own sheet beside its rules: a
/// link's and a button's defaults (node-ui app.css `a`, `button`, at the
/// same weight), the logo drawn inline, the quiet bar, and the line under
/// it.
const BAR_EXTRA: &str = r#"
:where(.topbar) { font-family: var(--sans); font-size: 16px; line-height: 26px; font-weight: 400; color: var(--ink-2); -webkit-font-smoothing: antialiased; font-variant-numeric: tabular-nums; text-rendering: optimizeLegibility; }
:where(.topbar) a { color: var(--you-ink); text-decoration: none; }
:where(.topbar) button { font: inherit; color: inherit; background: none; border: 0; padding: 0; margin: 0; cursor: pointer; text-align: inherit; }
.topbar .logo { color: var(--ink-1); }
.topbar .logo svg { width: 26px; height: 26px; display: block; }
.topbar.quiet .nav a, .topbar.quiet .menu [aria-disabled], .topbar.quiet .brand[aria-disabled] .wname { color: var(--ink-4); }
.topbar :focus-visible { outline: 2px solid var(--you); outline-offset: 2px; }
.topbar .vh { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
.closed { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; margin: 0; padding: 10px max(48px, calc((100% - 1104px) / 2));
  border-top: 1px solid var(--raised); background: var(--panel); color: var(--ink-1); font-size: 14px; line-height: 21px; }
.closed[hidden], .closed .linebtn[hidden] { display: none; }
.closed .linebtn { flex: none; height: 34px; padding: 0 16px; border-radius: 999px; background: var(--cta); color: var(--cta-ink); font-size: 14px; font-weight: 600; }
.closed .linebtn:hover { background: var(--cta-hover); }
@media (max-width: 760px) { .closed { padding: 10px 20px; } }
"#;

/// The bar as the validator's page last drew it (node-ui app.js tellBar):
/// its state pill, this computer, the time's kind and the holder's theme.
/// The app's own screens draw the same bar from it, so it doesn't change
/// between the page and the Log (owner, 9 Nov 2026).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PageBar {
    /// The state pill, as the page shows it.
    pub pill: Option<BarPill>,
    /// This computer's chip.
    pub machine: Option<BarMachine>,
    /// The page shows this computer's time beside UTC.
    pub local: bool,
    /// The holder's Light or Dark; none to follow the system.
    pub theme: Option<Theme>,
    /// What needs the holder: the count on History's tab.
    pub need: u32,
    /// A newer release, by its version: a dot on Settings' tab, and the
    /// notice where the tabs give way.
    pub update: Option<String>,
}

/// The page's state pill.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BarPill {
    /// Its kind (node-ui app.js PILL): ok, busy, need or calm.
    pub kind: &'static str,
    /// Its icon (node-ui icons.js).
    pub icon: &'static str,
    /// Its word.
    pub word: String,
    /// Its whole word, on hover.
    pub title: String,
    /// The page it opens.
    pub href: &'static str,
}

/// The page's chip for this computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BarMachine {
    /// Its name.
    pub name: String,
    /// Its icon (node-ui icons.js).
    pub icon: &'static str,
    /// The state's dot, in the pill's kind.
    pub dot: Option<&'static str>,
}

/// Light or Dark, as the holder chose it in the page's Settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Theme {
    /// Light.
    Light,
    /// Dark.
    Dark,
}

impl Theme {
    /// Its word, as the page and the app's settings write it.
    pub fn word(self) -> &'static str {
        match self {
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }

    /// The theme a word names.
    pub fn parse(w: &str) -> Option<Theme> {
        match w {
            "light" => Some(Theme::Light),
            "dark" => Some(Theme::Dark),
            _ => None,
        }
    }
}

const PILL_KINDS: [&str; 4] = ["ok", "busy", "need", "calm"];
const PILL_ICONS: [&str; 8] = ["checkc", "busy", "alert", "ring", "info", "pause", "stop", "down"];
const MACHINE_ICONS: [&str; 3] = ["computer", "board", "rack"];
const PILL_PAGES: [&str; 2] = ["/history", "/update"];

/// The page's word `bar` (node-ui app.js tellBar), checked: only the page's
/// own kinds, icons and pages, words of at most 40 characters and a name of
/// at most 60, with no control characters, a count up to 999 and a version
/// of letters, digits, dots, dashes and pluses. Anything else is no bar.
pub fn parse_bar(json: &str) -> Option<PageBar> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let pick = |set: &[&'static str], w: Option<&str>| w.and_then(|w| set.iter().copied().find(|x| *x == w));
    let text = |w: Option<&str>, max: usize| {
        w.filter(|s| !s.is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)).map(str::to_string)
    };
    let pill = match v.get("pill") {
        None | Some(serde_json::Value::Null) => None,
        Some(p) => Some(BarPill {
            kind: pick(&PILL_KINDS, p.get("kind")?.as_str())?,
            icon: pick(&PILL_ICONS, p.get("icon")?.as_str())?,
            word: text(p.get("word")?.as_str(), 40)?,
            title: text(p.get("title")?.as_str(), 40)?,
            href: pick(&PILL_PAGES, p.get("href")?.as_str())?,
        }),
    };
    let machine = match v.get("machine") {
        None | Some(serde_json::Value::Null) => None,
        Some(m) => Some(BarMachine {
            name: text(m.get("name")?.as_str(), 60)?,
            icon: pick(&MACHINE_ICONS, m.get("icon")?.as_str())?,
            dot: match m.get("dot") {
                None | Some(serde_json::Value::Null) => None,
                Some(d) => Some(pick(&PILL_KINDS, d.as_str())?),
            },
        }),
    };
    let theme = match v.get("theme") {
        None | Some(serde_json::Value::Null) => None,
        Some(t) => Some(Theme::parse(t.as_str()?)?),
    };
    let need = match v.get("need") {
        None | Some(serde_json::Value::Null) => 0,
        Some(n) => u32::try_from(n.as_u64().filter(|n| *n <= 999)?).ok()?,
    };
    let update = match v.get("update") {
        None | Some(serde_json::Value::Null) => None,
        Some(u) => Some(
            u.as_str()
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 40
                        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
                })?
                .to_string(),
        ),
    };
    Some(PageBar {
        pill,
        machine,
        local: v.get("local").and_then(serde_json::Value::as_bool).unwrap_or(false),
        theme,
        need,
        update,
    })
}

/// The page's icons (node-ui icons.js), drawn as its lib.js icon() draws
/// them.
const ICONS_JS: &str = include_str!("../../node-ui/assets/icons.js");

/// One of the page's icons, with the class `cls`; nothing for a name it
/// doesn't have.
fn icon(name: &str, cls: &str) -> String {
    fn draw(items: &serde_json::Value, out: &mut String) {
        for it in items.as_array().into_iter().flatten() {
            let Some(tag) =
                it.get(0).and_then(serde_json::Value::as_str).filter(|t| t.bytes().all(|b| b.is_ascii_alphabetic()))
            else {
                continue;
            };
            out.push('<');
            out.push_str(tag);
            for (k, v) in it.get(1).and_then(serde_json::Value::as_object).into_iter().flatten() {
                if !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    continue;
                }
                let v = match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                out.push_str(&format!(" {k}=\"{}\"", esc(&v)));
            }
            match it.get(2) {
                Some(kids) => {
                    out.push('>');
                    draw(kids, out);
                    out.push_str(&format!("</{tag}>"));
                }
                None => out.push_str("/>"),
            }
        }
    }
    let key = format!("{name}: ");
    let Some(data) = ICONS_JS.lines().find_map(|l| l.trim_start().strip_prefix(&key)) else { return String::new() };
    let Ok(items) = serde_json::from_str::<serde_json::Value>(data.trim_end().trim_end_matches(',')) else {
        return String::new();
    };
    let mut inner = String::new();
    draw(&items, &mut inner);
    // as lib.js icon() names it: "gi" where no class is given
    let cls = if cls.is_empty() { "gi" } else { cls };
    format!("<svg class=\"{cls}\" viewBox=\"0 0 24 24\" aria-hidden=\"true\" focusable=\"false\">{inner}</svg>")
}

/// Which of the list's actions `here` is: Show the log on the Log screen,
/// Report a problem on its own.
fn here_key(here: &Screen) -> Option<&'static str> {
    match here {
        Screen::Log => Some("log"),
        Screen::Report(_) => Some("report"),
        _ => None,
    }
}

/// The pill while the validator's page doesn't answer: the state of the
/// screen the window would show for it, in that screen's words and kind
/// (its kind, icon and words), so the screen itself doesn't say it again
/// (judges, 10 Nov: "Not running" twice, with two icons).
fn quiet_pill(down: &Screen, ctx: &Ctx) -> (&'static str, &'static str, &'static str) {
    match (words(down, ctx).pill, down) {
        (Some(("needs", w)), _) => ("need", "alert", w),
        (Some(("off", w)), _) => ("calm", "stop", w),
        (Some((_, w)), _) => ("calm", "ring", w),
        (None, Screen::Forbidden) => ("need", "alert", "Can't open"),
        (None, _) => ("calm", "ring", "Not answering"),
    }
}

/// The screens' bar: the page's own top bar (node-ui app.js topbar), its
/// markup and its CSS ([`bar_css`]), so it is the same bar on every
/// screen, the page's and the app's. The logo, the name and under it the
/// release (a [`release_line`]); the page's ten tabs; the time, the state
/// pill and this computer as the page last showed them ([`PageBar`]), or
/// quiet while it doesn't answer; ≡ and its list (crate::nav). What fits is
/// measured as the page measures it ([`BAR_JS`]). A tab, a page of the
/// list, the pill or the chip carries `data-open`, an action `data-bar`;
/// the bar's script posts them. While the page doesn't answer, the bar is
/// quiet and holds [`closed_line`] for a press, and the line under it shows
/// it.
pub(crate) fn header(here: &Screen, ctx: &Ctx) -> String {
    use crate::nav::{Does, ACTIONS, QUIT, QUIT_TITLE, TABS};
    let (why, button) = closed(here, ctx).unwrap_or_default();
    let quiet = !why.is_empty();
    let off = if quiet { " aria-disabled=\"true\"" } else { "" };
    let link = |route: &str, attrs: &str, inner: &str| {
        format!("<a href=\"{r}\" data-open=\"{r}\"{attrs}{off}>{inner}</a>", r = esc(route))
    };
    let bar = ctx.page_bar.clone().unwrap_or_default();
    // The tabs as the page's: History's count, Settings' dot.
    let mut tabs = String::new();
    for t in TABS {
        let mut inner = esc(t.label);
        if t.key == "history" && bar.need > 0 {
            inner.push_str(&format!(
                "<span class=\"count\">{n}<span class=\"cwords\"> {} you</span></span>",
                if bar.need == 1 { "needs" } else { "need" },
                n = bar.need
            ));
        }
        if let (Some(v), "settings") = (&bar.update, t.key) {
            inner.push_str(&format!(
                "<span class=\"updot\" title=\"{v} is available\"><span class=\"vh\"> · {v} is available</span></span>",
                v = esc(v)
            ));
        }
        tabs.push_str(&link(t.route, &format!(" data-tab=\"{}\"", esc(t.key)), &inner));
    }
    // and where they give way, the newer release
    let note = bar.update.as_ref().map_or(String::new(), |v| {
        link("/update", " class=\"updnote\"", &format!("{}<span>{} is available</span>", icon("down", ""), esc(v)))
    });
    let mut acts = String::new();
    for a in &ACTIONS {
        let label = esc(a.label);
        acts.push_str(&match a.does {
            Does::Page(p) => link(p, "", &label),
            // Open in your browser needs the page's one-time link too.
            Does::App(w) if w == "browser" => {
                format!("<button type=\"button\" class=\"menuitem\" data-bar=\"{w}\"{off}>{label}</button>")
            }
            Does::App(_) if here_key(here) == Some(a.key) => {
                format!("<a class=\"on\" aria-current=\"page\">{label}</a>")
            }
            Does::App(w) => format!("<button type=\"button\" class=\"menuitem\" data-bar=\"{w}\">{label}</button>"),
        });
    }
    let quit = match QUIT.does {
        Does::App(w) | Does::Page(w) => format!(
            "<button type=\"button\" class=\"menuitem\" data-bar=\"{w}\" title=\"{}\">{}</button>",
            esc(QUIT_TITLE),
            esc(QUIT.label)
        ),
    };
    // The pill and the chip: the page's while it answers, quiet while not.
    let pill = match (&ctx.page_down, &bar.pill) {
        (Some(down), _) => {
            let (kind, ic, word) = quiet_pill(down, ctx);
            format!(
                "<span class=\"status {kind}\" title=\"{word}\">{}<span class=\"sword\">{word}</span></span>",
                icon(ic, "g")
            )
        }
        (None, Some(p)) => format!(
            "<a class=\"status {}{}\" href=\"{h}\" data-open=\"{h}\" title=\"{t}\" aria-label=\"{t}\">{}<span class=\"sword\">{}</span></a>",
            p.kind,
            if p.href == "/update" { " updpill" } else { "" },
            icon(p.icon, "g"),
            esc(&p.word),
            h = p.href,
            t = esc(&p.title)
        ),
        (None, None) => String::new(),
    };
    let default_name = match ctx.os {
        Os::Windows => "PC",
        Os::Mac | Os::MacDaemon => "Mac",
    };
    // the chip's dot in the pill's kind, as the page's
    let down_kind = ctx.page_down.as_ref().map(|d| quiet_pill(d, ctx).0);
    let (name, mic, dot) = match &bar.machine {
        Some(m) => (m.name.as_str(), m.icon, down_kind.or(m.dot)),
        None => (default_name, "computer", down_kind),
    };
    let chip_inner = format!(
        "{}{}<span class=\"mname\">{}</span>",
        dot.map(|d| format!("<i class=\"mdot {d}\" aria-hidden=\"true\"></i>")).unwrap_or_default(),
        icon(mic, ""),
        esc(name)
    );
    let chip = if ctx.page_down.is_some() {
        format!("<span class=\"machine\" title=\"{n}\" aria-label=\"{n}\">{chip_inner}</span>", n = esc(name))
    } else {
        format!(
            "<a class=\"machine\" href=\"/this\" data-open=\"/this\" title=\"{n}\" aria-label=\"{n}: status\">{chip_inner}</a>",
            n = esc(name)
        )
    };
    let svc = ctx.service_release.as_deref().filter(|s| !s.is_empty() && *s != crate::RELEASE);
    let release = release_line(crate::RELEASE, svc);
    let one = match svc {
        Some(s) => format!("App {} · Service {}", esc(crate::RELEASE), esc(s)),
        None => format!("Version {}", esc(crate::RELEASE)),
    };
    format!(
        "<header class=\"topbar{q}\" id=\"bar\" data-why=\"{why}\" data-local=\"{local}\"><div class=\"wrap\">\
<a class=\"brand\" href=\"/\" data-open=\"/\"{off}><span class=\"logo\">{logo}</span><span class=\"word\"><span class=\"wname\">6529 Validator</span>{release}</span></a>\
<div class=\"topmid\"><nav class=\"nav\" aria-label=\"Screens\">{tabs}</nav>{note}</div>\
<div class=\"topend\"><div class=\"clock\"><b></b> <span></span></div>{pill}{chip}\
<div class=\"menuwrap\"><button type=\"button\" class=\"iconbtn menubtn\" aria-label=\"Menu\" aria-controls=\"topmenu\" aria-expanded=\"false\">{menu}</button>\
<div class=\"menu\" id=\"topmenu\"><div class=\"menuclock\"><span><b></b> <span></span></span></div><div class=\"menuver\">{one}</div><hr class=\"menusep headsep\">\
<nav class=\"menupages\" aria-label=\"Screens\">{tabs}</nav><hr class=\"menusep pagesep\">{acts}<hr class=\"menusep\">{quit}</div></div></div>\
</div><p class=\"closed\" id=\"closed\" role=\"status\" hidden><span class=\"why\"></span>{button}</p></header><script>{BAR_JS}</script>",
        q = if quiet { " quiet" } else { "" },
        button = match button {
            Some((w, label)) => format!("<button type=\"button\" class=\"linebtn\" data-bar=\"{w}\">{label}</button>"),
            None => "<button type=\"button\" class=\"linebtn\" hidden></button>".to_string(),
        },
        why = esc(&why),
        local = if bar.local { 1 } else { 0 },
        logo = logo(),
        menu = icon("menu", "")
    )
}

/// The screens' footer, as the page's in the app's window: Show the log and
/// Report a problem (crate::nav), the screen shown marked and not a button.
pub(crate) fn footer(here: &Screen) -> String {
    use crate::nav::{Does, ACTIONS};
    let links: Vec<String> = ACTIONS
        .iter()
        .filter(|a| a.key == "log" || a.key == "report")
        .map(|a| match a.does {
            _ if here_key(here) == Some(a.key) => format!("<span aria-current=\"page\">{}</span>", esc(a.label)),
            Does::App(w) | Does::Page(w) => {
                format!("<button type=\"button\" class=\"linkbtn\" data-bar=\"{w}\">{}</button>", esc(a.label))
            }
        })
        .collect();
    format!("<footer class=\"foot\"><p>{}</p></footer>", links.join("<span aria-hidden=\"true\"> · </span>"))
}

/// What a press on a tab says while the validator's page doesn't answer
/// (owner, 9 Nov 2026), on one line under the bar: why, from the screen
/// the window would show for it (`ctx.page_down`), and, where `here` is
/// another screen, how to get there. None while the page answers. The
/// screens never send the holder to the tray icon's menu, which Windows
/// can hide (B116).
pub fn closed_line(here: &Screen, ctx: &Ctx) -> Option<String> {
    closed(here, ctx).map(|c| c.0)
}

/// The way on, as a button in the line under the bar: its word and label.
type LineButton = Option<(&'static str, &'static str)>;

/// The [`closed_line`] and the button in it (judges, 10 Nov: "Press Back,
/// then Start" asked for two steps, and a report's Back was below the
/// fold): Start or Restart the validator service, or the button on `here`
/// that leads to the screen that says what to do. None on the screen that
/// is itself the reason, whose own button is right there.
fn closed(here: &Screen, ctx: &Ctx) -> Option<(String, LineButton)> {
    let why = ctx.page_down.as_ref()?;
    enum Then {
        Start,
        Wait,
        Restart,
        Look,
        Nothing,
    }
    let starting = |s: &Screen| matches!(s, Screen::Starting | Screen::Stuck(_) | Screen::Restarting);
    let (lead, then) = match why {
        Screen::Stopped | Screen::NotRunning => {
            ("The validator's page isn't answering: the validator service isn't running.".to_string(), Then::Start)
        }
        s if starting(s) => {
            ("The validator's page isn't answering yet: the validator service is starting.".to_string(), Then::Wait)
        }
        Screen::Stopping => {
            ("The validator's page isn't answering: the validator service is stopping.".to_string(), Then::Nothing)
        }
        Screen::NotAnswering => (
            "The validator's page isn't answering, though the validator service is running.".to_string(),
            Then::Restart,
        ),
        Screen::NotTheValidator => {
            ("The validator's page isn't answering: another program has its address.".to_string(), Then::Restart)
        }
        Screen::Missing => {
            ("The validator's page isn't answering: the validator service isn't installed.".to_string(), Then::Look)
        }
        Screen::Forbidden => (
            match ctx.os {
                Os::Windows => "This Windows user can't open the validator's page yet.".to_string(),
                Os::MacDaemon => "This app can't open the validator's page: only Terminal can.".to_string(),
                Os::Mac => "This user can't open the validator's page yet.".to_string(),
            },
            Then::Look,
        ),
        _ => ("The validator's page isn't answering.".to_string(), Then::Nothing),
    };
    // The screen itself is the reason, its headline says it: the line
    // says only why the tabs are quiet.
    let same = std::mem::discriminant(here) == std::mem::discriminant(why) || (starting(here) && starting(why));
    if same {
        return Some((
            match why {
                Screen::Stopped | Screen::NotRunning => "The tabs work once the validator service runs.",
                s if starting(s) => "The tabs work once its page is ready.",
                Screen::Stopping => "The tabs work again once the validator service runs.",
                Screen::Missing => "The tabs work once the validator service is installed.",
                Screen::Forbidden => "The tabs work once this user can open the validator.",
                _ => "The tabs work once its page answers.",
            }
            .to_string(),
            None,
        ));
    }
    // The button on `here` that leads to the screen with the way.
    let back = match here {
        Screen::Log | Screen::Report(_) => Some(("back", "Back")),
        Screen::Failed(..) | Screen::Error(_) | Screen::NoAnswer(_) => Some(("cancel", "OK")),
        Screen::ConfirmStop => Some(("cancel", "Cancel")),
        Screen::PageStopped => Some(("reopen", "Reopen")),
        _ => None,
    };
    Some(match (then, back) {
        (Then::Start, _) => (lead, Some(("start", "Start the validator service"))),
        (Then::Restart, _) => (lead, Some(("restart", "Restart the validator service"))),
        (Then::Wait, Some(b)) => (format!("{lead} Press {}, and its page opens when it is ready.", b.1), Some(b)),
        (Then::Look, Some(b)) => (format!("{lead} Press {} for what to do.", b.1), Some(b)),
        _ => (lead, None),
    })
}

/// What the app tells the bar of the screen shown after each look at the
/// validator: a call of `window.appBar` with the [`closed_line`] and its
/// button's word and label, or with nothing while the page answers.
pub fn bar_state(here: &Screen, ctx: &Ctx) -> String {
    let (why, button) = closed(here, ctx).unwrap_or_default();
    let button = button.map_or(serde_json::Value::Null, |(w, l)| serde_json::json!([w, l]));
    format!("window.appBar && window.appBar({}, {button});", serde_json::Value::String(why))
}

/// The bar's script, the page's bar's (node-ui app.js): which of its parts
/// fit, measured in the bar in the page's steps (everything; without the
/// time; this computer as its glyph; the release lines in ≡'s list; the
/// mark without its words; the state as its glyph; then the tabs folded
/// into ≡'s list, the mark's and the state's words back while they fit),
/// every tab as wide as the page's current one, so the page and these
/// screens decide the same at a width; ≡ and its list; the time as the
/// page's bar says it; and a press on a tab, a page of the list, the pill,
/// the chip or an action. A press posts `open` and the page, or the
/// action's word; while the page doesn't answer, a press on anything that
/// needs it shows the line under the bar instead. The app tells it whether
/// the page answers ([`bar_state`]).
const BAR_JS: &str = r##"
(() => {
  const bar = document.getElementById("bar"), wrap = bar.firstElementChild, nav = bar.querySelector(".topmid .nav"), end = bar.querySelector(".topend");
  const btn = bar.querySelector(".menubtn"), menu = document.getElementById("topmenu"), line = document.getElementById("closed");
  const why = line.querySelector(".why"), act = line.querySelector(".linebtn");
  const FITS = ["", "noclock", "noclock noname", "noclock noname norel", "noclock noname norel nobrand", "noclock noname norel nobrand noword", "fold noclock noname norel", "fold noclock noname norel nobrand", "fold noclock noname norel nobrand noword"];
  const FIT_CLASSES = ["noclock", "noname", "norel", "nobrand", "noword", "fold"];
  const set = (f) => { const on = f.split(" "); for (const x of FIT_CLASSES) bar.classList.toggle(x, on.includes(x)); };
  const fit = () => {
    const edge = () => wrap.getBoundingClientRect().right - (parseFloat(getComputedStyle(wrap).paddingRight) || 0);
    const fits = (f) => (f.startsWith("fold") || nav.getClientRects().length > 0) && end.getBoundingClientRect().right <= edge() + 0.5;
    let at = FITS[FITS.length - 1];
    bar.classList.add("measure");
    for (const f of FITS) { set(f); if (f === at || fits(f)) { at = f; break; } }
    bar.classList.remove("measure");
    set(at);
  };
  let frame = 0;
  const soon = () => { if (!frame) frame = requestAnimationFrame(() => { frame = 0; fit(); }); };
  // The time as the page's bar says it (node-ui lib.js clockText,
  // localDate): UTC, or this computer's time beside it.
  const DOW = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"], MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const two = (n) => (n < 10 ? "0" : "") + n;
  const tick = () => {
    const d = new Date(), local = bar.dataset.local === "1" && d.getTimezoneOffset() !== 0;
    const date = local ? `${DOW[d.getDay()]} ${d.getDate()} ${MON[d.getMonth()]}` : `${DOW[d.getUTCDay()]} ${d.getUTCDate()} ${MON[d.getUTCMonth()]}`;
    const utc = `${two(d.getUTCHours())}:${two(d.getUTCMinutes())} UTC`;
    const time = local ? `${two(d.getHours())}:${two(d.getMinutes())} your time (${utc})` : utc;
    for (const c of [bar.querySelector(".clock"), bar.querySelector(".menuclock > span")]) { c.children[0].textContent = date; c.children[1].textContent = time; }
    // as wide as its widest words, as the page's (app.css .clock.local)
    const c = bar.querySelector(".clock");
    if (c.classList.contains("local") !== local) { c.classList.toggle("local", local); soon(); }
  };
  tick();
  setInterval(tick, 1000);
  fit();
  addEventListener("resize", soon);
  if (document.fonts && document.fonts.addEventListener) document.fonts.addEventListener("loadingdone", soon);
  if (window.MutationObserver) for (const x of bar.querySelectorAll(".brand, .topmid")) new MutationObserver(soon).observe(x, { childList: true, characterData: true, subtree: true });
  const show = (on) => { menu.classList.toggle("open", on); btn.setAttribute("aria-expanded", on ? "true" : "false"); };
  btn.addEventListener("click", () => show(!menu.classList.contains("open")));
  const inMenu = (el) => !!(el && el.closest && el.closest(".menuwrap"));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && menu.classList.contains("open")) { show(false); if (inMenu(document.activeElement)) btn.focus(); } });
  document.addEventListener("pointerdown", (e) => { if (!inMenu(e.target)) show(false); });
  document.addEventListener("focusin", (e) => { if (!inMenu(e.target)) show(false); });
  const needs = (b) => !!b.dataset.open || b.dataset.bar === "browser";
  document.addEventListener("click", (e) => {
    const b = e.target.closest && e.target.closest("#bar [data-open], [data-bar], #topmenu a, #topmenu button");
    if (!b) return;
    if (b.tagName === "A") e.preventDefault();
    show(false);
    if (!b.dataset.open && !b.dataset.bar) return;
    if (needs(b) && bar.dataset.why) { why.textContent = bar.dataset.why; line.hidden = false; return; }
    if (window.ipc) window.ipc.postMessage(b.dataset.open ? "open\n" + b.dataset.open : b.dataset.bar);
  });
  // the line's words and its button (crates/app pages.rs closed)
  const quietly = (said, button) => {
    const was = act.hidden ? "" : `${act.dataset.bar}\n${act.textContent}`;
    if (said === bar.dataset.why && was === (button ? `${button[0]}\n${button[1]}` : "")) return;
    bar.dataset.why = said;
    bar.classList.toggle("quiet", !!said);
    for (const b of bar.querySelectorAll("[data-open], [data-bar=browser]")) { if (said) b.setAttribute("aria-disabled", "true"); else b.removeAttribute("aria-disabled"); }
    if (button) { act.dataset.bar = button[0]; act.textContent = button[1]; act.hidden = false; }
    else { act.removeAttribute("data-bar"); act.textContent = ""; act.hidden = true; }
    if (!said) line.hidden = true;
    else if (!line.hidden) why.textContent = said;
  };
  window.appBar = quietly;
})();
"##;

/// The release the validator service runs, for [`release_line`]: what its
/// status says, or, while its page doesn't answer, what the running
/// service's `run/progress.json` says. Nothing while it isn't running: the
/// file then names the last run's release, which an update has replaced.
pub fn service_release(
    service: crate::state::Service,
    status: Option<&serde_json::Value>,
    progress: Option<&Progress>,
) -> Option<String> {
    use crate::state::Service;
    let said = status.and_then(|v| v.get("release")).and_then(serde_json::Value::as_str);
    let running = matches!(service, Service::Running | Service::Changing);
    said.or_else(|| progress.filter(|_| running).map(|p| p.release.as_str()))
        .filter(|r| !r.is_empty())
        .map(str::to_string)
}

/// The release under the name, as the page's top bar says it (node-ui
/// views.js releaseShown, rc.10): the app's alone, or, when the service
/// runs another, both on two lines. Testers asked which one they run.
pub fn release_line(app: &str, service: Option<&str>) -> String {
    match service.filter(|s| !s.is_empty() && *s != app) {
        Some(s) => format!(
            "<span class=\"ver differs\" title=\"The app is {a}. The validator service runs {s}.\"><span>App {a}</span><span>Service {s}</span></span>",
            a = esc(app),
            s = esc(s)
        ),
        None => format!("<span class=\"ver\" title=\"Version {a}\"><span>{a}</span></span>", a = esc(app)),
    }
}

/// The page's own glyph (node-ui `assets/glyph-6529.svg`, the top bar's),
/// drawn in the header's ink: dark on the light theme, light on the dark
/// one. The app icon's black tile drew as a grey square on the dark
/// theme's near-black (B122).
const GLYPH: &str = include_str!("../../node-ui/assets/glyph-6529.svg");

/// The header's logo.
pub(crate) fn logo() -> String {
    GLYPH.replace("fill=\"#fff\"", "fill=\"currentColor\"").replacen(
        "<svg ",
        "<svg aria-hidden=\"true\" focusable=\"false\" ",
        1,
    )
}

pub(crate) const CSS: &str = r#"
@font-face { font-family: "Montserrat"; src: url("/fonts/Montserrat-Variable.woff2") format("woff2"); font-weight: 100 900; font-display: block; }
:root { color-scheme: dark; --surface: #0d0d0f; --panel: #151518; --raised: #1c1c21; --line-2: #37373e; --ink-1: #f5f5f5; --ink-2: #cecfd4; --ink-3: #93939f; --ink-4: #60606c;
  --holds: #3ccb7f; --fails: #f97066; --fails-edge: rgba(249, 112, 102, 0.45); --warn: #f5b546; --cta: #ececee; --cta-ink: #131316; --cta-hover: #fff; --you: #528bff;
  --ease: cubic-bezier(0.22, 1, 0.36, 1); }
@media (prefers-color-scheme: light) { :root { color-scheme: light; --surface: #f6f6f7; --panel: #ffffff; --raised: #f0f0f2; --line-2: #cfcfd6; --ink-1: #0d0d0f;
  --ink-2: #37373e; --ink-3: #5a5a66; --ink-4: #93939f; --holds: #0f8a4f; --fails: #c8382e; --fails-edge: rgba(200, 56, 46, 0.4); --warn: #9a5b00; --cta: #131316; --cta-ink: #f5f5f5;
  --cta-hover: #000; --you: #2563eb; } }
* { box-sizing: border-box; }
html, body { margin: 0; background: var(--surface); }
body { font-family: "Montserrat", system-ui, sans-serif; color: var(--ink-2); font-size: 16px; line-height: 26px; -webkit-font-smoothing: antialiased;
  min-height: 100vh; display: flex; flex-direction: column; }
.foot { border-top: 1px solid var(--raised); }
.foot p { max-width: 1200px; margin: 0 auto; padding: 18px 48px 22px; color: var(--ink-3); font-size: 14px; line-height: 21px; }
.foot .linkbtn { color: var(--ink-2); }
.foot .linkbtn:focus-visible { outline: 2px solid var(--you); outline-offset: 2px; }
.foot [aria-current] { color: var(--ink-1); font-weight: 600; }
@media (max-width: 760px) { .foot p { padding: 16px 20px 20px; } }
main { flex: 1; width: 100%; max-width: 1200px; margin: 0 auto; padding: 56px 48px 48px; animation: rise 600ms var(--ease) both; }
/* the page's column, from the bar's left edge, its lines no longer than 640 px */
main > * { max-width: 640px; }
@media (max-width: 760px) { main { padding: 40px 20px 40px; } }
@keyframes rise { from { opacity: 0; transform: translateY(10px); } }
@media (prefers-reduced-motion: reduce) { main { animation: none; } }
h1 { margin: 0 0 16px; color: var(--ink-1); font-size: 32px; line-height: 40px; font-weight: 600; letter-spacing: -0.01em; }
.lede { margin: 0 0 12px; font-size: 17px; line-height: 28px; }
.note { margin: 20px 0 0; color: var(--ink-3); font-size: 14px; line-height: 22px; overflow-wrap: anywhere; }
.note + .note { margin-top: 4px; }
.pill { display: inline-flex; align-items: center; gap: 8px; margin: 0 0 20px; padding: 4px 12px 4px 10px; border: 1px solid var(--line-2);
  border-radius: 999px; font-size: 13px; line-height: 20px; font-weight: 600; color: var(--ink-1); }
.mark { width: 10px; height: 10px; border-radius: 50%; background: var(--ink-3); }
.pill.off .mark { background: transparent; border: 2px solid var(--ink-2); }
.pill.needs .mark { background: var(--fails); }
.pill.wait .mark { background: var(--ink-3); }
.actions { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 28px; }
.btn { display: inline-flex; align-items: center; justify-content: center; height: 48px; padding: 0 24px; border-radius: 999px; font: inherit;
  font-size: 16px; font-weight: 600; cursor: pointer; border: 1px solid transparent; background: none; color: var(--ink-1);
  transition: background 160ms var(--ease), transform 160ms var(--ease); }
.btn:active { transform: translateY(1px); }
.btn:focus-visible, summary:focus-visible { outline: 2px solid var(--you); outline-offset: 2px; }
.btn[disabled] { opacity: 0.5; cursor: default; }
.btn-primary { background: var(--cta); color: var(--cta-ink); }
.btn-primary:hover { background: var(--cta-hover); }
.btn-ghost { border-color: var(--line-2); }
.btn-ghost:hover { background: var(--raised); }
.btn-danger { border-color: var(--fails-edge); color: var(--fails); }
.btn-danger:hover { background: var(--raised); }
details.how { margin: 4px 0 12px; font-size: 14px; line-height: 21px; }
details.how > summary { display: inline; cursor: pointer; color: var(--ink-3); font-weight: 600; text-decoration: underline dotted; text-underline-offset: 3px; list-style: none; }
details.how > summary::-webkit-details-marker { display: none; }
details.how[open] > summary { color: var(--ink-1); }
details.how > p { margin: 6px 0 0; color: var(--ink-2); max-width: 520px; }
.checks details.how { display: inline; margin: 0 0 0 8px; }
.checks details.how > p { display: block; }
.notice { margin: 20px 0 4px; padding: 12px 16px; border-left: 3px solid var(--warn); background: var(--panel); color: var(--ink-1); font-size: 15px; line-height: 23px; border-radius: 0 8px 8px 0; }
.nowline { display: flex; align-items: center; gap: 10px; margin: 20px 0 0; color: var(--ink-1); font-weight: 600; font-size: 15px; line-height: 22px; }
.nowline .g { width: 18px; height: 18px; color: var(--you); flex: none; }
.card { margin-top: 16px; padding: 18px 20px; border: 1px solid var(--line-2); border-radius: 14px; background: var(--panel); }
.card .label { margin: 0 0 14px; color: var(--ink-3); font-size: 13px; line-height: 18px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; }
.checks { list-style: none; margin: 0; padding: 0; }
.checks > li { display: grid; grid-template-columns: 22px minmax(0, 1fr) auto; gap: 12px; align-items: start; padding: 11px 0; border-top: 1px solid var(--raised); font-size: 15px; line-height: 22px; color: var(--ink-1); }
.checks > li:first-child { border-top: 0; padding-top: 0; }
.checks > li:last-child { padding-bottom: 0; }
.checks > li > .g { width: 20px; height: 20px; margin-top: 1px; }
.checks > li > .r { color: var(--ink-3); font-size: 14px; white-space: nowrap; font-variant-numeric: tabular-nums; }
.checks .sub { display: block; color: var(--ink-3); font-size: 14px; line-height: 21px; margin-top: 2px; }
.checks > li.done > .g { color: var(--holds); }
.checks > li.now > .g { color: var(--you); }
.checks > li.stuck > .g, .checks > li.failed > .g { color: var(--fails); }
.checks > li.wait { color: var(--ink-3); }
.checks > li.wait > .g { color: var(--ink-4); }
.g.spin { animation: spin 1.2s linear infinite; transform-origin: 50% 50%; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .g.spin { animation: none; } }
details.details { margin-top: 28px; border-top: 1px solid var(--line-2); padding-top: 16px; }
details.details > summary { cursor: pointer; color: var(--ink-1); font-weight: 600; font-size: 15px; }
.events { list-style: none; margin: 12px 0 0; padding: 0; font-size: 14px; line-height: 21px; }
.events li { display: grid; grid-template-columns: 76px minmax(0, 1fr); gap: 10px; padding: 3px 0; overflow-wrap: anywhere; }
.events time { color: var(--ink-3); font-variant-numeric: tabular-nums; }
.events li.warn span { color: var(--warn); }
.events li.error span { color: var(--fails); }
.events li.none { display: block; color: var(--ink-3); }
.linkbtn { font: inherit; color: var(--ink-2); background: none; border: 0; padding: 0; cursor: pointer; text-decoration: underline; text-underline-offset: 3px; }
.linkbtn:hover { color: var(--ink-1); }
.linkbtn:focus-visible { outline: 2px solid var(--you); outline-offset: 2px; }
label.field { display: block; margin: 24px 0 8px; color: var(--ink-1); font-weight: 600; font-size: 15px; }
textarea { width: 100%; box-sizing: border-box; font: inherit; font-size: 15px; line-height: 23px; color: var(--ink-1); background: var(--panel);
  border: 1px solid var(--line-2); border-radius: 10px; padding: 10px 12px; resize: vertical; }
textarea:focus-visible { outline: 2px solid var(--you); outline-offset: 1px; }
pre.report { margin: 0; max-height: 320px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; font-size: 13px; line-height: 20px;
  color: var(--ink-2); background: var(--panel); border: 1px solid var(--line-2); border-radius: 10px; padding: 12px 14px;
  font-family: ui-monospace, "Cascadia Mono", Menlo, Consolas, monospace; }
"#;

const JS: &str = r##"
for (const b of document.querySelectorAll("[data-say]")) {
  b.addEventListener("click", () => {
    if (!b.dataset.keep) for (const x of document.querySelectorAll("[data-say]")) x.disabled = true;
    window.ipc.postMessage(b.dataset.say);
  });
}
const words = (ms) => { const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return s + " s"; if (s < 3600) return Math.floor(s / 60) + " min";
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60); return m ? h + " h " + m + " min" : h + " h"; };
const tick = () => { for (const e of document.querySelectorAll("[data-since]")) e.textContent = words(Date.now() - Number(e.dataset.since)); };
const local = () => { for (const t of document.querySelectorAll("time[data-ms]")) {
  t.textContent = new Date(Number(t.dataset.ms)).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }); } };
tick(); local(); setInterval(tick, 1000);
const live = document.getElementById("live"), events = document.getElementById("events");
if (live) {
  let v = live.dataset.v;
  setInterval(async () => {
    try {
      const r = await fetch("/screen/live", { cache: "no-store" });
      if (!r.ok) return;
      const t = await r.text(), nl = t.indexOf("\n"), nul = t.indexOf("\u0000");
      if (nl < 0 || nul < 0 || t.slice(0, nl) === v) return;
      v = t.slice(0, nl);
      const open = new Set([...document.querySelectorAll("#live details[open]")].map((d) => d.dataset.how));
      if (!live.hidden) live.innerHTML = t.slice(nl + 1, nul);
      for (const d of live.querySelectorAll("details[data-how]")) if (open.has(d.dataset.how)) d.open = true;
      if (events) events.innerHTML = t.slice(nul + 1);
      tick(); local();
    } catch (e) {}
  }, 1500);
}
"##;

/// The app's other files on its scheme: the page's font.
pub fn asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    match path {
        "/fonts/Montserrat-Variable.woff2" => {
            Some(("font/woff2", include_bytes!("../../node-ui/assets/fonts/Montserrat-Variable.woff2")))
        }
        _ => None,
    }
}

/// The address of the current screen. WebView2 serves a custom scheme
/// under `http://<scheme>.localhost/` (wry maps the builder's first
/// address, not later ones), WKWebView under `<scheme>://localhost/`; `n`
/// makes each a new address, so the web view loads it again.
pub fn screen_url(n: u64) -> String {
    if cfg!(windows) {
        format!("http://{SCHEME}.localhost/screen?n={n}")
    } else {
        format!("{SCHEME}://localhost/screen?n={n}")
    }
}

/// Whether `url` is one of the app's own screens: `validator-app://…` on
/// macOS, `http://validator-app.localhost/…` where WebView2 maps the scheme.
pub fn is_app_url(url: &str) -> bool {
    url.starts_with(&format!("{SCHEME}://")) || url.starts_with(&format!("http://{SCHEME}.localhost/"))
}

/// The words a screen's button may post: its own, the bar's (`quit`), and
/// `open` and a page of the bar's list (crate::nav::is_route).
pub fn is_word(w: &str) -> bool {
    if let Some(path) = w.strip_prefix("open\n") {
        return crate::nav::is_route(path);
    }
    matches!(
        w,
        "start"
            | "stop"
            | "restart"
            | "pause"
            | "cancel"
            | "releases"
            // rc.10: Windows' Not installed, the download page.
            | "download"
            | "reopen"
            | "browser"
            | "open-logs"
            | "show-log"
            | "report-problem"
            | "back"
            // B136: the screen of another Windows user.
            | "allow-user"
            // The bar's list (owner, 9 Nov 2026), as the page's.
            | "quit"
    )
}

/// For the screens' shots: `ctx` with the bar the page would have told,
/// `$APP_RENDERS_BAR` (the page's `bar` word) or else node-ui's fake
/// node's day with "Held back today" (alerts:win), and its Light or Dark.
#[cfg(test)]
pub(crate) fn with_sample_bar(ctx: Ctx) -> Ctx {
    let bar = std::env::var("APP_RENDERS_BAR").ok().and_then(|j| parse_bar(&j)).unwrap_or_else(|| PageBar {
        pill: Some(BarPill {
            kind: "calm",
            icon: "ring",
            word: "Held back today".into(),
            title: "Held back today".into(),
            href: "/history",
        }),
        machine: Some(BarMachine { name: "Desktop PC".into(), icon: "computer", dot: Some("calm") }),
        local: false,
        theme: None,
        need: 0,
        update: None,
    });
    Ctx { theme: bar.theme, page_bar: Some(bar), ..ctx }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Service;

    const ALL: [Screen; 16] = [
        Screen::Stopped,
        Screen::NotRunning,
        Screen::Starting,
        Screen::Stuck(String::new()),
        Screen::ConfirmStop,
        Screen::Stopping,
        Screen::Restarting,
        Screen::Missing,
        Screen::Forbidden,
        Screen::NotAnswering,
        Screen::NotTheValidator,
        Screen::Failed(Action::Stop, String::new()),
        Screen::Failed(Action::Restart, String::new()),
        Screen::Error(String::new()),
        Screen::NoAnswer(String::new()),
        Screen::PageStopped,
    ];

    fn ctx(os: Os) -> Ctx {
        Ctx::new(os, r"C:\ProgramData\6529-validator\logs".into())
    }

    /// A job still runs (crate::sm::window): the app's screens say so, but
    /// not the job's own screens, which say it already.
    #[test]
    fn a_running_job_is_said_on_the_other_screens() {
        let busy = Ctx { busy: Some("pausing signing"), ..ctx(Os::Windows) };
        let note = "The app is still pausing signing.";
        assert!(render(&Screen::Stopped, &busy).contains(note));
        for s in [Screen::Starting, Screen::Stopping, Screen::Restarting] {
            assert!(!render(&s, &busy).contains(note), "{s:?}");
        }
        assert!(!render(&Screen::Stopped, &ctx(Os::Windows)).contains(note));
        // Its answer didn't arrive: the check's words instead.
        let check = "The validator's answer to Pause signing didn't arrive. It may have gone through; checking.";
        let checking = Ctx { checking: Some(crate::sm::window::Job::Pause.checking()), ..busy };
        let page = render(&Screen::Stopped, &checking);
        assert!(page.contains(check) && !page.contains(note), "{page}");
    }

    fn step(id: &str, label: &str, doing: &str, state: &str, since: Option<u64>) -> Step {
        Step {
            step: id.into(),
            label: label.into(),
            doing: doing.into(),
            state: state.into(),
            since_unix_ms: since,
            ..Step::default()
        }
    }

    /// The owner's laptop: Tor connecting, the servers asked through it,
    /// after Windows restarted the service twice.
    fn looping() -> Progress {
        let mut data = step("data", "Read its key and history", "Reading its key and history", "done", Some(1_000_000));
        data.took_ms = Some(1_800);
        let mut tor = step("tor", "Connect to Tor", "Connecting to Tor", "running", Some(1_001_000));
        tor.detail = Some("40%".into());
        let mut eth = step(
            "ethereum",
            "Reach Ethereum servers",
            "Asking Ethereum servers through Tor",
            "running",
            Some(1_003_000),
        );
        eth.detail = Some("2 of 4 tried".into());
        Progress {
            pid: 7,
            release: "0.1.0-rc.7".into(),
            software_id: None,
            development: None,
            started_unix_ms: 1_000_000,
            written_unix_ms: 1_100_000,
            under_service: true,
            steps: vec![data, tor, eth, step("page", "Open its page", "Opening its page", "waiting", None)],
            restarts: 2,
            previous: Some(crate::progress::Ending {
                ended: "failed".into(),
                unix_ms: 900_000,
                step: Some("ethereum".into()),
                text: "No Ethereum server answered through Tor.".into(),
            }),
            failed: None,
            events: vec![crate::progress::Event {
                unix_ms: 1_063_000,
                part: "ethereum".into(),
                level: "warn".into(),
                text: "Server 1 of 4 did not answer through Tor within 60 s.".into(),
            }],
        }
    }

    /// B136: the screen of another Windows user says "Windows user", never
    /// "account" (a tester read it as their wallet), names the user it was
    /// installed for when the .msi recorded one, and has the way in.
    #[test]
    fn another_windows_user_is_told_who_and_given_a_way_in() {
        let html = render(&Screen::Forbidden, &ctx(Os::Windows));
        assert!(
            html.contains("This Windows user can&#39;t open the validator yet.")
                || html.contains("This Windows user can't open the validator yet.")
        );
        assert!(html.contains("another Windows user on this computer"));
        assert!(html.contains("data-say=\"allow-user\">Add this Windows user<"));
        assert!(html.contains("administrator&#39;s approval") || html.contains("administrator's approval"));
        for word in ["account that installed", "another account", "that account"] {
            assert!(!html.contains(word), "{word}");
        }
        let named = Ctx { installed_for: Some(r"DESKTOP-1\alice <b>".into()), ..ctx(Os::Windows) };
        let html = render(&Screen::Forbidden, &named);
        assert!(html.contains(r"the Windows user DESKTOP-1\alice &lt;b&gt;, and only that user"), "{html}");
        let mac = render(&Screen::Forbidden, &ctx(Os::MacDaemon));
        assert!(!mac.contains("allow-user"));
    }

    #[test]
    fn every_screen_renders_with_its_words() {
        for os in [Os::Windows, Os::Mac, Os::MacDaemon] {
            for with in [None, Some(looping())] {
                let c = Ctx { progress: with.clone(), now_ms: 1_200_000, ..ctx(os) };
                for s in ALL.iter().cloned().chain([Screen::Error("<b>x</b> & y".into())]) {
                    let html = render(&s, &c);
                    assert!(html.starts_with("<!doctype html>"), "{s:?}");
                    assert!(html.contains("<h1>"), "{s:?}");
                    assert!(!html.contains("<b>x</b>"), "escaped: {s:?}");
                    for word in html.split("data-say=\"").skip(1) {
                        assert!(is_word(word.split('"').next().unwrap()), "{s:?}");
                    }
                    // No terminal commands with a prompt on these screens,
                    // and never a menu the holder can't see (B116): the
                    // screen's words and the bar's line name none.
                    assert!(!html.contains("$ "), "{s:?}");
                    let main = html.split("<main>").nth(1).unwrap().split("</main>").next().unwrap().to_lowercase();
                    let why = html.split("data-why=\"").nth(1).unwrap().split('"').next().unwrap().to_lowercase();
                    for text in [main, why] {
                        assert!(!text.contains("menu"), "{s:?} points to a menu");
                        assert!(!text.contains("try again in a minute"), "{s:?}");
                    }
                    // A headline is a sentence (docs/ui-words.md), at most 8 words.
                    let h1 = html.split("<h1>").nth(1).unwrap().split("</h1>").next().unwrap();
                    assert!(h1.ends_with('.') || h1.ends_with('?'), "{h1}");
                    assert!(h1.split_whitespace().count() <= 8, "{h1}");
                    for b in html.split("class=\"btn ").skip(1) {
                        let label = b.split('>').nth(1).unwrap().split('<').next().unwrap();
                        assert!(label.split_whitespace().count() <= 4, "{label}");
                    }
                }
            }
        }
        // rc.10: Windows' Not installed says what to do after a failed
        // update, and that nothing of the holder's is lost.
        let missing = render(&Screen::Missing, &ctx(Os::Windows));
        assert!(missing
            .contains("Restart Windows, then run Setup.exe from 6529.io/validator again. Your key and data are kept."));
        assert!(missing.contains("data-say=\"download\">Open 6529.io/validator<"));
        assert!(render(&Screen::Missing, &ctx(Os::Mac)).contains("data-say=\"releases\""));
        let stopped = render(&Screen::Stopped, &ctx(Os::Windows));
        assert!(stopped.contains("The validator service is stopped."));
        assert!(stopped.contains("data-say=\"start\">Start the validator service<"));
        assert!(stopped.contains("Windows asks for permission first."));
        assert!(!render(&Screen::Stopped, &ctx(Os::Mac)).contains("permission"));
        // B99: the owner's words, and both ways on.
        let page = render(&Screen::PageStopped, &ctx(Os::Windows));
        assert!(page.contains("<h1>The page stopped.</h1>"));
        assert!(
            page.contains("data-say=\"reopen\">Reopen<") && page.contains("data-say=\"browser\">Open in your browser<")
        );
    }

    /// B116: plain words, Restart on the screen itself, the log's place and
    /// a button that opens it; no Try again that only redraws.
    #[test]
    fn not_answering_restarts_and_shows_the_log() {
        let c = Ctx { silent_since_ms: Some(1_000_000), now_ms: 1_180_000, ..ctx(Os::Windows) };
        let html = render(&Screen::NotAnswering, &c);
        assert!(html.contains("<h1>The validator service is not answering.</h1>"));
        assert!(html.contains(
            "its page has not answered for <span data-since=\"1000000\">3 min</span>. Restart it to try again."
        ));
        assert!(html.contains("data-say=\"restart\">Restart the validator service<"));
        assert!(html.contains("data-say=\"open-logs\" data-keep=\"1\">Open the log folder<"));
        assert!(html.contains(r"Its log is in C:\ProgramData\6529-validator\logs."));
        assert!(html.contains("Windows asks for permission first."));
        assert!(!html.contains("retry") && !html.contains("Try again<"));
        let mac = render(&Screen::NotAnswering, &ctx(Os::MacDaemon));
        assert!(mac.contains("macOS asks for an administrator's password first."));
    }

    /// B130: another program at the page's address is not opened, and the
    /// screen says so without naming or guessing the program.
    #[test]
    fn another_program_at_the_address_is_not_opened() {
        let html = render(&Screen::NotTheValidator, &ctx(Os::Windows));
        assert!(html.contains("<h1>Another program has the page's address.</h1>"), "{html}");
        assert!(html.contains("so the app did not open it."));
        assert!(html.contains("data-say=\"restart\">Restart the validator service<"));
        assert!(html.contains("Windows asks for permission first."));
        let low = html.to_lowercase();
        assert!(!low.contains("desktop") && !low.contains("6529:"), "no program named");
    }

    /// B117: the steps with a tick for each done, the one under way with
    /// its time, the now line, the restart and why, the events.
    #[test]
    fn starting_shows_the_start_live() {
        let c = Ctx { progress: Some(looping()), now_ms: 1_183_000, ..ctx(Os::Windows) };
        let html = render(&Screen::Starting, &c);
        assert!(html.contains("<h1>Starting the validator service.</h1>"));
        let at = utc_time(c.progress.as_ref().unwrap().previous.as_ref().unwrap().unix_ms);
        assert!(html.contains(&format!("The validator service stopped at {at} and Windows restarted it (2nd time).")));
        assert!(html.contains("No Ethereum server answered through Tor. It keeps what it finished."));
        assert!(html
            .contains("Asking Ethereum servers through Tor: 2 of 4 tried, <span data-since=\"1003000\">3 min</span>"));
        assert!(html.contains("1 of 4 steps done"));
        assert!(html.contains("<li class=\"done\">") && html.contains("Read its key and history</span>"));
        assert!(html.contains("<span class=\"r\">1 s</span>"));
        assert!(html.contains("<span class=\"sub\">40%</span>"));
        assert!(html.contains("<li class=\"wait\">") && html.contains("Open its page</span>"));
        assert!(html.contains("Server 1 of 4 did not answer through Tor within 60 s."));
        assert!(html.contains("<summary>Details</summary>"));
        assert!(html.contains(HOW_TOR) && html.contains(HOW_RESTARTED_WINDOWS));
        // The same block comes back for the script, with a version.
        let l = live(&Screen::Starting, &c);
        let (v, rest) = l.split_once('\n').unwrap();
        assert_eq!(v, (1_100_000u64 ^ 7).to_string());
        assert!(rest.contains("2 of 4 tried") && rest.contains('\u{0}'));
        // Without the file (an older service), still a calm screen.
        let bare = render(&Screen::Starting, &ctx(Os::Windows));
        assert!(bare.contains("Its page opens here when it is ready.") && bare.contains("id=\"live\""));
        // macOS asks once about the local network while the validator
        // starts (its location check asks the router): a Mac says why.
        assert!(!bare.contains("local network"));
        let mac = render(&Screen::Starting, &ctx(Os::Mac));
        assert!(mac.contains("If macOS asks about your local network"), "{mac}");
        assert!(mac.contains("asks your router for this network's public address"));
        assert!(!render(&Screen::Starting, &ctx(Os::MacDaemon)).contains("local network"));
    }

    #[test]
    fn a_stuck_step_names_itself_and_offers_restart() {
        let c = Ctx { progress: Some(looping()), now_ms: 1_400_000, ..ctx(Os::Windows) };
        let html = render(&Screen::Stuck("tor".into()), &c);
        assert!(html.contains("<h1>Starting is taking too long.</h1>"));
        assert!(html.contains("It has been connecting to Tor for <span data-since=\"1001000\">6 min</span>.</p>"));
        assert!(!html.contains("Restart it to try again"), "a restart doesn't get through a network that blocks Tor");
        assert!(
            html.contains("<summary>If Tor doesn&#39;t connect</summary>")
                || html.contains("<summary>If Tor doesn't connect</summary>")
        );
        assert!(html.contains(HOW_TOR_TIPS));
        assert!(html.contains("<li class=\"now stuck\">"));
        assert!(html.contains("data-say=\"restart\"") && html.contains("data-say=\"open-logs\""));
        let eth = render(&Screen::Stuck("ethereum".into()), &c);
        assert!(eth.contains("It has been asking Ethereum servers through Tor for"));
        assert!(eth.contains("Restart it to try again."));
        assert!(eth.contains("<summary>What Restart does</summary>"));
    }

    #[test]
    fn a_run_that_failed_says_why_and_when_windows_starts_it() {
        let mut p = looping();
        p.failed = Some(crate::progress::Ending {
            ended: "failed".into(),
            unix_ms: 1_200_000,
            step: Some("ethereum".into()),
            text: "No Ethereum server answered through Tor.".into(),
        });
        let html = render(&Screen::NotRunning, &Ctx { progress: Some(p.clone()), ..ctx(Os::Windows) });
        assert!(html.contains("<h1>The validator service stopped.</h1>"));
        assert!(html
            .contains("No Ethereum server answered through Tor. Windows starts it again by itself within 5 minutes."));
        assert!(html.contains("data-say=\"start\"") && html.contains("data-say=\"open-logs\""));
        p.under_service = false;
        let by_hand = render(&Screen::NotRunning, &Ctx { progress: Some(p), ..ctx(Os::Windows) });
        assert!(!by_hand.contains("Windows starts it again"));
        let plain = render(&Screen::NotRunning, &ctx(Os::Windows));
        assert!(plain.contains("The validator service is not running."));
    }

    /// Pause is offered on the screen itself, only when the service
    /// answers: the menu is out of sight under Windows' ^ arrow.
    #[test]
    fn stop_offers_pause_on_the_screen() {
        let up = render(&Screen::ConfirmStop, &Ctx { reachable: true, ..ctx(Os::Windows) });
        assert!(
            up.contains("data-say=\"stop\"")
                && up.contains("data-say=\"pause\">Pause signing<")
                && up.contains("data-say=\"cancel\"")
        );
        assert!(up.contains("Windows asks for permission next."));
        let down = render(&Screen::ConfirmStop, &ctx(Os::Windows));
        assert!(!down.contains("data-say=\"pause\""));
    }

    /// A report as Report a problem builds it, from the owner's loop.
    fn sample_report(now: u64) -> String {
        let mut p = looping();
        let d = now - 100_000 - 1_000_000;
        for s in &mut p.steps {
            s.since_unix_ms = s.since_unix_ms.map(|t| t + d);
        }
        for e in &mut p.events {
            e.unix_ms += d;
        }
        p.software_id = Some("0x00b96cbc4f1e0d8a3c2b7e9f6a5d4c3b2a1908f7e6d5c4b3a2918f7e6d5e9545".into());
        let status = serde_json::json!({
            "release": crate::RELEASE, "mode": "home", "role": "SIGNER",
            "tor": { "state": "BOOTSTRAPPING", "progress": "40%: handshaking with Tor relays" },
            "net": { "peers": 0, "mesh_peers": 0 },
            "data": { "servers": [
                { "name": "6529-beacon", "role": "beacon", "healthy": false, "via_tor": true, "state": "FAILING", "last_error": "no stream within 60 s" },
                { "name": "lodestar", "role": "beacon", "healthy": false, "via_tor": true, "state": "NOT_ASKED" } ] }
        });
        // this build's release, as the bar above it says
        let f = crate::report::Facts {
            app_release: crate::RELEASE.into(),
            os: "Windows 10.0 build 26100.2894 (24H2)".into(),
            service: Some(crate::state::Service::Running),
            status_line: "Getting ready".into(),
            status: Some(status),
            progress: Some(p),
            now_ms: now,
            agent_at_open: None,
        };
        crate::report::problem(&f, &[], &crate::report::Who::default())
    }

    /// The screens for the owner's review: each as an HTML file beside the
    /// page's font, timed from now, which headless Chrome draws
    /// (`APP_RENDERS=DIR cargo test -p validator-app --lib renders -- --ignored`).
    #[test]
    #[ignore = "writes the screens' HTML: APP_RENDERS=DIR"]
    fn renders() {
        let Some(dir) = std::env::var_os("APP_RENDERS").map(std::path::PathBuf::from) else { return };
        std::fs::create_dir_all(dir.join("fonts")).unwrap();
        std::fs::write(
            dir.join("fonts").join("Montserrat-Variable.woff2"),
            asset("/fonts/Montserrat-Variable.woff2").unwrap().1,
        )
        .unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        // looping() is timed from 1_000_000 ms: move it to now.
        let shift = |mut p: Progress, ago_ms: u64| {
            let d = now - ago_ms - 1_000_000;
            for s in &mut p.steps {
                s.since_unix_ms = s.since_unix_ms.map(|t| t + d);
            }
            for e in &mut p.events {
                e.unix_ms += d;
            }
            p
        };
        let fresh = {
            let mut p = shift(looping(), 100_000);
            p.restarts = 0;
            p.previous = None;
            p
        };
        let failed = {
            let mut p = shift(looping(), 400_000);
            p.failed = Some(crate::progress::Ending {
                ended: "failed".into(),
                unix_ms: now - 60_000,
                step: Some("ethereum".into()),
                text: "No Ethereum server answered through Tor.".into(),
            });
            p
        };
        let page_up = Progress {
            steps: vec![
                Step {
                    took_ms: Some(1_800),
                    ..step(
                        "data",
                        "Read its key and history",
                        "Reading its key and history",
                        "done",
                        Some(now - 600_000),
                    )
                },
                Step {
                    took_ms: Some(400),
                    ..step("page", "Open its page", "Opening its page", "done", Some(now - 598_000))
                },
            ],
            ..Progress::default()
        };
        let fresh_differs = fresh.clone();
        let fresh_down = fresh.clone();
        // The bar as the page draws it, so the shots compare with the page's.
        let base = with_sample_bar(ctx(Os::Windows));
        let with = |p: Option<Progress>| Ctx { progress: p, now_ms: now, ..base.clone() };
        let shots: Vec<(&str, Screen, Ctx)> = vec![
            ("starting", Screen::Starting, with(Some(fresh))),
            ("starting-restarted", Screen::Starting, with(Some(shift(looping(), 100_000)))),
            ("starting-older-service", Screen::Starting, with(None)),
            ("stuck-tor", Screen::Stuck("tor".into()), with(Some(shift(looping(), 400_000)))),
            ("stuck-ethereum", Screen::Stuck("ethereum".into()), with(Some(shift(looping(), 400_000)))),
            (
                "not-answering",
                Screen::NotAnswering,
                Ctx { silent_since_ms: Some(now - 190_000), ..with(Some(page_up)) },
            ),
            ("stopped-with-reason", Screen::NotRunning, with(Some(failed))),
            ("not-running", Screen::NotRunning, with(None)),
            ("stopped", Screen::Stopped, with(None)),
            ("confirm-stop", Screen::ConfirmStop, Ctx { reachable: true, ..with(None) }),
            ("restarting", Screen::Restarting, with(None)),
            (
                "restart-failed",
                Screen::Failed(Action::Restart, "Windows' permission prompt was closed, so nothing changed.".into()),
                with(None),
            ),
            ("missing", Screen::Missing, with(None)),
            ("not-the-validator", Screen::NotTheValidator, with(None)),
            ("error", Screen::Error("It gave no link for your browser: not running".into()), with(None)),
            ("page-stopped", Screen::PageStopped, with(None)),
            ("report-a-problem", Screen::Report(sample_report(now)), with(None)),
            (
                "starting-service-differs",
                Screen::Starting,
                Ctx { service_release: Some("0.0.9".into()), ..with(Some(fresh_differs)) },
            ),
            // The bar while the page answers, and while it doesn't.
            ("log-up", Screen::Log, with(None)),
            ("log-down", Screen::Log, Ctx { page_down: Some(Screen::Stopped), ..with(None) }),
            ("not-running-down", Screen::NotRunning, Ctx { page_down: Some(Screen::NotRunning), ..with(None) }),
            ("starting-down", Screen::Starting, Ctx { page_down: Some(Screen::Starting), ..with(Some(fresh_down)) }),
            (
                "report-down",
                Screen::Report(sample_report(now)),
                Ctx { page_down: Some(Screen::NotAnswering), ..with(None) },
            ),
        ];
        for (name, screen, c) in shots {
            // as the app shows them: the screen is the one the window would show
            let waiting = matches!(
                screen,
                Screen::Starting
                    | Screen::Stuck(_)
                    | Screen::NotAnswering
                    | Screen::NotRunning
                    | Screen::Stopped
                    | Screen::Stopping
                    | Screen::Restarting
                    | Screen::Missing
                    | Screen::NotTheValidator
                    | Screen::Forbidden
            );
            let c = if waiting && c.page_down.is_none() { Ctx { page_down: Some(screen.clone()), ..c } } else { c };
            let html = render(&screen, &c).replace("url(\"/fonts/", "url(\"fonts/");
            std::fs::write(dir.join(format!("{name}.html")), html).unwrap();
        }
    }

    /// Report a problem: the comment box, the whole report as it goes out
    /// (escaped), and the two ways out; nothing sends by itself.
    #[test]
    fn report_a_problem_shows_what_goes_out() {
        let html = render(
            &Screen::Report(
                "Release: 0.1.0-rc.7
Tor: BLOCKED <x>"
                    .into(),
            ),
            &ctx(Os::Windows),
        );
        assert!(html.contains("<h1>Report a problem.</h1>"));
        assert!(html.contains("What happened? (optional)</label>"));
        assert!(html.contains(
            "<pre id=\"report\" class=\"report\" tabindex=\"0\">Release: 0.1.0-rc.7
Tor: BLOCKED &lt;x&gt;</pre>"
        ));
        assert!(html.contains(">Copy the report and open Send feedback</button>"));
        assert!(html.contains("post it in the Ministry of Validation wave from Send feedback on 6529.io."));
        assert!(
            html.contains("id=\"report-save\">Save as a file</button>") && html.contains("data-say=\"back\">Back<")
        );
        assert!(html.contains("Nothing leaves this computer until you post it."));
        assert!(html.contains(r#""copy-report\n""#) && html.contains(r#""save-report\n""#));
        let main = html.split("<main>").nth(1).unwrap().split("</main>").next().unwrap();
        assert!(!main.to_lowercase().contains("menu"));
        assert_eq!(
            render(&Screen::Log, &ctx(Os::Windows)),
            crate::logview::page(r"C:\ProgramData\6529-validator\logs", &ctx(Os::Windows))
        );
        // The screen's own script still comes after the bar's.
        assert!(html.ends_with("</script></body></html>"));
        assert!(html.rfind("window.reportSaved").unwrap() > html.find("window.appBar = quietly").unwrap());
        // Every screen leads to both, in its footer (and ≡'s list).
        for s in ALL.iter().cloned().chain([Screen::Log, Screen::Report(String::new())]) {
            let h = render(&s, &Ctx { progress: Some(looping()), ..ctx(Os::Windows) });
            let foot = h.split("<footer class=\"foot\">").nth(1).unwrap().split("</footer>").next().unwrap();
            for (word, label) in [("show-log", "Show the log"), ("report-problem", "Report a problem")] {
                let here = matches!((&s, word), (Screen::Log, "show-log") | (Screen::Report(_), "report-problem"));
                let link = format!("data-bar=\"{word}\">{label}</button>");
                assert_eq!(foot.contains(&link), !here, "{s:?} {word}");
                assert_eq!(foot.contains(&format!("<span aria-current=\"page\">{label}</span>")), here, "{s:?} {word}");
            }
        }
    }

    /// The owner, 9 Nov 2026, on the Log screen: "not clear how you get back
    /// to regular top menu once here?"; then the judges: "the header still
    /// changes between the page and the Log screen". Every screen of the
    /// app's has the page's own bar: its markup (node-ui app.js topbar), its
    /// rules ([`bar_css`]), the ten tabs, the time, the state pill and this
    /// computer as the page last drew them, and ≡ with the page's list
    /// (crate::nav), in its order.
    #[test]
    fn every_screen_has_the_pages_bar() {
        let bar_of = |html: &str| -> String {
            html.split("<header class=\"topbar\" id=\"bar\" data-why=\"\" data-local=\"0\">")
                .nth(1)
                .unwrap()
                .split("</header>")
                .next()
                .unwrap()
                .to_string()
        };
        let page = PageBar {
            pill: Some(BarPill {
                kind: "need",
                icon: "alert",
                word: "Needs you".into(),
                title: "Needs you".into(),
                href: "/history",
            }),
            machine: Some(BarMachine { name: "Kitchen PC".into(), icon: "computer", dot: Some("need") }),
            local: false,
            theme: None,
            need: 0,
            update: None,
        };
        let up = Ctx { page_bar: Some(page), ..ctx(Os::Windows) };
        for s in ALL.iter().cloned().chain([Screen::Log, Screen::Report("r".into())]) {
            let html = render(&s, &up);
            let bar = bar_of(&html);
            // the page's places, in its order
            let places: Vec<usize> = [
                "class=\"brand\"",
                "class=\"topmid\"",
                "class=\"clock\"",
                "class=\"status need\"",
                "class=\"machine\"",
                "class=\"menuwrap\"",
            ]
            .iter()
            .map(|x| bar.find(x).unwrap_or_else(|| panic!("{s:?} {x}")))
            .collect();
            assert!(places.windows(2).all(|w| w[0] < w[1]), "{s:?}");
            assert!(bar.contains(&logo()) && bar.contains("<span class=\"wname\">6529 Validator</span>"), "{s:?}");
            assert!(bar.contains(&release_line(crate::RELEASE, None)), "{s:?}");
            // the pill and the chip as the page drew them, each opening its page
            assert!(bar.contains("<a class=\"status need\" href=\"/history\" data-open=\"/history\" title=\"Needs you\" aria-label=\"Needs you\"><svg class=\"g\""), "{s:?}");
            assert!(bar.contains("<span class=\"sword\">Needs you</span>"));
            assert!(bar.contains("<a class=\"machine\" href=\"/this\" data-open=\"/this\" title=\"Kitchen PC\" aria-label=\"Kitchen PC: status\"><i class=\"mdot need\""), "{s:?}");
            let nav =
                bar.split("<nav class=\"nav\" aria-label=\"Screens\">").nth(1).unwrap().split("</nav>").next().unwrap();
            let want: String = crate::nav::TABS
                .iter()
                .map(|t| {
                    format!("<a href=\"{r}\" data-open=\"{r}\" data-tab=\"{}\">{}</a>", t.key, t.label, r = t.route)
                })
                .collect();
            assert_eq!(nav, want, "{s:?}");
            // ≡'s list: the time and the release, a line, the pages (shown
            // where the tabs don't fit), a line, the actions, a line, Quit
            let menu = bar
                .split("<div class=\"menu\" id=\"topmenu\">")
                .nth(1)
                .unwrap()
                .split("<p class=\"closed\"")
                .next()
                .unwrap();
            assert!(
                menu.starts_with(
                    "<div class=\"menuclock\"><span><b></b> <span></span></span></div><div class=\"menuver\">Version "
                ),
                "{s:?}"
            );
            let labels: Vec<&str> = menu
                .split("</nav>")
                .flat_map(|part| part.split(['>']).collect::<Vec<_>>())
                .filter_map(|x| x.strip_suffix("</a").or_else(|| x.strip_suffix("</button")))
                .collect();
            assert_eq!(
                labels,
                [
                    "Today",
                    "Chain",
                    "Balance",
                    "Identity",
                    "Transactions",
                    "Network",
                    "Keys",
                    "History",
                    "Settings",
                    "Help",
                    "How TDH is computed",
                    "Open in your browser",
                    "Show the log",
                    "Report a problem",
                    "Quit"
                ],
                "{s:?}"
            );
            assert_eq!(menu.matches("<hr class=\"menusep").count(), 3);
            assert!(menu.contains("data-bar=\"quit\" title=\"The validator service keeps running.\">Quit<"));
            for w in bar.split("data-bar=\"").skip(1).map(|w| w.split('"').next().unwrap()) {
                assert!(is_word(w), "{w}");
            }
            for p in bar.split("data-open=\"").skip(1).map(|w| w.split('"').next().unwrap()) {
                assert!(is_word(&format!("open\n{p}")), "{p}");
            }
            // the screen shown is marked in the list, and leads nowhere
            let current: Vec<&str> =
                menu.split("aria-current=\"page\">").skip(1).map(|b| b.split('<').next().unwrap()).collect();
            match s {
                Screen::Log => assert_eq!(current, ["Show the log"]),
                Screen::Report(_) => assert_eq!(current, ["Report a problem"]),
                _ => assert!(current.is_empty(), "{s:?}"),
            }
            assert!(!bar.contains("aria-disabled"), "the page answers: nothing quiet");
            assert!(html.contains("<p class=\"closed\" id=\"closed\" role=\"status\" hidden><span class=\"why\"></span><button type=\"button\" class=\"linebtn\" hidden></button></p>"));
        }
        // Before the page has drawn its bar: no pill, this computer as "PC"
        let html = render(&Screen::Log, &ctx(Os::Windows));
        let bar = bar_of(&html);
        assert!(!bar.contains("class=\"status"));
        assert!(bar.contains("title=\"PC\" aria-label=\"PC: status\">"));
        assert!(is_word("quit") && is_word("open\n/network") && is_word("open\n/") && is_word("open\n/help/tdh"));
        assert!(is_word("open\n/this") && is_word("open\n/update"), "the chip's page and the update pill's");
        for w in ["open\n", "open /network", "open\n/keys/stop", "open\nhttps://example.com"] {
            assert!(!is_word(w), "{w:?}");
        }
    }

    /// The bar's CSS is the page's own: its rules for the bar, in their
    /// `@media`, and its tokens given to the bar alone. Nothing of the
    /// page's other parts or of its body comes with it.
    #[test]
    fn the_bar_is_the_pages_to_the_pixel() {
        let css = bar_css();
        for rule in [
            ".topbar .wrap { display: flex; align-items: center; gap: 22px; height: 64px; }",
            ".nav a { position: relative;",
            ".topbar.noname .machine .mname { display: none; }",
            ".topbar.norel .brand .ver { display: none; }",
            ".topend .machine { max-width: 150px; }",
            ".menu.open { display: block;",
            ".topbar {",
            ":root[data-theme=\"light\"] .topbar {",
        ] {
            assert!(css.contains(rule), "{rule}");
        }
        // the narrow steps in their @media
        assert!(css.contains("@media (max-width: 760px) {\n"));
        assert!(css.contains("@media (min-width: 1181px) {\n.topbar .wrap { gap: 12px; }"));
        // nothing of the page's body, cards or tab bar
        for not in ["\nbody {", "\nhtml, body", ".card {", ".tabbar {", "\nmain {", ".flash {", "\na {"] {
            assert!(!css.contains(not), "{not}");
        }
        assert!(!css.contains("/*"), "no comments");
        // the page's token block, scoped to the bar
        assert!(!css.contains(":root {"));
        // the theme by the attribute the page uses, never the system's alone
        let doc = render(&Screen::Stopped, &ctx(Os::Windows));
        assert!(!doc.contains("@media (prefers-color-scheme: light)"), "turned into :root[data-theme=\"light\"]");
        assert!(doc.contains(":root[data-theme=\"light\"] {"));
        assert!(
            doc.contains("document.documentElement.dataset.theme = m.matches ? \"light\" : \"dark\""),
            "the system's, while no choice is known"
        );
        let light = render(&Screen::Log, &Ctx { theme: Some(Theme::Light), ..ctx(Os::Windows) });
        assert!(light.starts_with("<!doctype html><html lang=\"en\" data-theme=\"light\"><head>"));
        assert!(!light.contains("matchMedia(\"(prefers-color-scheme: light)\")"), "the holder's choice, kept");
        assert!(!light.contains("@media (prefers-color-scheme: light)"), "the Log's own sheet too");
    }

    /// The page tells its bar (node-ui app.js tellBar); the app takes only
    /// the page's own kinds, icons and pages.
    #[test]
    fn the_pages_bar_is_read_strictly() {
        let ok = r#"{"pill":{"kind":"busy","icon":"down","word":"Update available","title":"0.1.1 is available","href":"/update"},"machine":{"name":"Desktop PC","icon":"computer","dot":"ok"},"local":true,"theme":"light"}"#;
        let b = parse_bar(ok).unwrap();
        assert_eq!(b.pill.as_ref().unwrap().href, "/update");
        assert_eq!(b.machine.as_ref().unwrap().name, "Desktop PC");
        assert!(b.local);
        assert_eq!(b.theme, Some(Theme::Light));
        let none = parse_bar(r#"{"pill":null,"machine":null,"local":false,"theme":null}"#).unwrap();
        assert_eq!(none, PageBar::default());
        // the tabs' count and dot, and the notice where the tabs give way
        let tabs = parse_bar(&ok.replace("\"local\":true", "\"need\":2,\"update\":\"0.1.1\",\"local\":true")).unwrap();
        assert_eq!((tabs.need, tabs.update.as_deref()), (2, Some("0.1.1")));
        let html = render(&Screen::Log, &Ctx { page_bar: Some(tabs), ..ctx(Os::Windows) });
        let nav =
            html.split("<nav class=\"nav\" aria-label=\"Screens\">").nth(1).unwrap().split("</nav>").next().unwrap();
        assert!(nav.contains(
            "data-tab=\"history\">History<span class=\"count\">2<span class=\"cwords\"> need you</span></span></a>"
        ));
        assert!(nav.contains("data-tab=\"settings\">Settings<span class=\"updot\" title=\"0.1.1 is available\"><span class=\"vh\"> · 0.1.1 is available</span></span></a>"));
        assert!(html.contains("</nav><a href=\"/update\" data-open=\"/update\" class=\"updnote\"><svg class=\"gi\""));
        assert!(html.contains("<span>0.1.1 is available</span></a></div>"));
        assert!(html.contains("<a class=\"status busy updpill\" href=\"/update\""));
        let one = parse_bar(&ok.replace("\"local\":true", "\"need\":1,\"local\":true")).unwrap();
        assert!(render(&Screen::Log, &Ctx { page_bar: Some(one), ..ctx(Os::Windows) })
            .contains(">History<span class=\"count\">1<span class=\"cwords\"> needs you</span></span></a>"));
        for bad in [
            ok.replace("\"local\":true", "\"need\":-1,\"local\":true"),
            ok.replace("\"local\":true", "\"need\":1000,\"local\":true"),
            ok.replace("\"local\":true", "\"update\":\"0.1.1<b>\",\"local\":true"),
            ok.replace("\"local\":true", "\"update\":2,\"local\":true"),
            ok.replace("\"busy\"", "\"red\""),
            ok.replace("\"down\"", "\"skull\""),
            ok.replace("/update", "https://example.com"),
            ok.replace("\"light\"", "\"blue\""),
            ok.replace("Desktop PC", &"x".repeat(61)),
            ok.replace("Update available", "Update\u{7}"),
            "not json".to_string(),
        ] {
            assert_eq!(parse_bar(&bad), None, "{bad}");
        }
        // words are escaped in the bar
        let ctx = Ctx {
            page_bar: Some(PageBar {
                machine: Some(BarMachine { name: "<b>PC</b>".into(), icon: "computer", dot: None }),
                ..PageBar::default()
            }),
            ..ctx(Os::Windows)
        };
        assert!(render(&Screen::Log, &ctx).contains("&lt;b&gt;PC&lt;/b&gt;"));
        // an icon the page has, drawn as the page draws it
        assert_eq!(
            icon("menu", ""),
            r#"<svg class="gi" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M4.5 7h15M4.5 12h15M4.5 17h15" fill="none" stroke="currentColor" stroke-linecap="round" stroke-width="1.9"/></svg>"#
        );
        assert_eq!(icon("nothing-of-the-kind", "g"), "");
    }

    /// While the page doesn't answer, the tabs stay, quieter, and a press
    /// says why on one line under the bar, in plain words: the screen the
    /// window would show, and from the Log or a report, the way there. On
    /// the screen that is itself the reason, only why the tabs are quiet.
    /// The pill and the chip are quiet too, the pill in the screen's words.
    #[test]
    fn a_tab_says_why_while_the_page_doesnt_answer() {
        let down = |x: Screen, os: Os| Ctx { page_down: Some(x), ..ctx(os) };
        let line = |here: Screen, x: Screen| closed_line(&here, &down(x, Os::Windows)).unwrap();
        assert_eq!(
            line(Screen::Log, Screen::Stopped),
            "The validator's page isn't answering: the validator service isn't running."
        );
        // the way on is a button in the line: Start or Restart itself, or
        // the button that leads to the screen that says what to do
        let button = |here: Screen, x: Screen| closed(&here, &down(x, Os::Windows)).unwrap().1;
        assert_eq!(button(Screen::Log, Screen::Stopped), Some(("start", "Start the validator service")));
        assert_eq!(
            button(Screen::Report(String::new()), Screen::NotAnswering),
            Some(("restart", "Restart the validator service"))
        );
        assert_eq!(button(Screen::Report(String::new()), Screen::Starting), Some(("back", "Back")));
        assert_eq!(button(Screen::ConfirmStop, Screen::Missing), Some(("cancel", "Cancel")));
        assert_eq!(button(Screen::Log, Screen::Stopping), None);
        assert_eq!(button(Screen::Stopped, Screen::Stopped), None, "the screen's own Start is right there");
        for (w, _) in [Screen::Stopped, Screen::NotAnswering, Screen::Starting]
            .iter()
            .filter_map(|x| button(Screen::Log, x.clone()))
        {
            assert!(is_word(w), "{w}");
        }
        assert_eq!(line(Screen::Stopped, Screen::Stopped), "The tabs work once the validator service runs.");
        assert_eq!(line(Screen::NotRunning, Screen::NotRunning), line(Screen::Stopped, Screen::Stopped));
        assert_eq!(
            line(Screen::Report(String::new()), Screen::Starting),
            "The validator's page isn't answering yet: the validator service is starting. Press Back, and its page opens when it is ready."
        );
        assert_eq!(line(Screen::Starting, Screen::Stuck("tor".into())), "The tabs work once its page is ready.");
        assert_eq!(line(Screen::NotAnswering, Screen::NotAnswering), "The tabs work once its page answers.");
        assert_eq!(
            line(Screen::Log, Screen::NotAnswering),
            "The validator's page isn't answering, though the validator service is running."
        );
        assert_eq!(
            line(Screen::Failed(Action::Start, String::new()), Screen::NotTheValidator),
            "The validator's page isn't answering: another program has its address."
        );
        assert_eq!(
            line(Screen::ConfirmStop, Screen::Missing),
            "The validator's page isn't answering: the validator service isn't installed. Press Cancel for what to do."
        );
        assert_eq!(
            line(Screen::Log, Screen::Stopping),
            "The validator's page isn't answering: the validator service is stopping."
        );
        assert_eq!(
            closed_line(&Screen::Log, &down(Screen::Forbidden, Os::MacDaemon)).unwrap(),
            "This app can't open the validator's page: only Terminal can. Press Back for what to do."
        );
        assert_eq!(closed_line(&Screen::Log, &ctx(Os::Windows)), None, "the page answers");
        // The line never says the screen's own headline again.
        for x in ALL.iter().filter(|x| !matches!(x, Screen::Log | Screen::Report(_))) {
            let html = render(x, &down(x.clone(), Os::Windows));
            let h1 =
                html.split("<h1>").nth(1).unwrap().split("</h1>").next().unwrap().trim_end_matches('.').to_lowercase();
            let l = closed_line(x, &down(x.clone(), Os::Windows)).unwrap().to_lowercase();
            assert!(!l.contains(&h1), "{x:?}: {l}");
        }
        // The bar holds the line, quiet; the script shows it on a press.
        let html = render(&Screen::Log, &down(Screen::Stopped, Os::Mac));
        assert!(html.contains("<header class=\"topbar quiet\" id=\"bar\" data-why=\"The validator's page isn't answering: the validator service isn't running.\" data-local=\"0\">"));
        assert!(html.contains("<p class=\"closed\" id=\"closed\" role=\"status\" hidden><span class=\"why\"></span><button type=\"button\" class=\"linebtn\" data-bar=\"start\">Start the validator service</button></p>"));
        let bar = html.split("</header>").next().unwrap();
        // the logo, each tab, the list's pages, Help, How TDH is computed
        // and Open in your browser are quiet; the Log, the report and Quit work
        assert_eq!(bar.matches(" aria-disabled=\"true\"").count(), 1 + 9 + 9 + 2 + 1);
        assert!(bar.contains("data-bar=\"browser\" aria-disabled=\"true\">Open in your browser<"));
        assert!(
            bar.contains("data-bar=\"report-problem\">Report a problem<") && bar.contains("data-bar=\"quit\" title=")
        );
        // the pill in the screen's words, quiet, opening nothing; the chip too
        assert!(bar.contains("<span class=\"status calm\" title=\"Stopped\">"));
        assert!(bar.contains("<span class=\"sword\">Stopped</span>"));
        assert!(bar.contains("<span class=\"machine\" title=\"Mac\" aria-label=\"Mac\"><i class=\"mdot calm\""));
        // the screen's own state in the bar, its kind too, and not again in the screen
        let not_running = render(&Screen::NotRunning, &down(Screen::NotRunning, Os::Windows));
        assert!(not_running.contains("<span class=\"status need\" title=\"Not running\">"));
        assert!(not_running.contains("<i class=\"mdot need\""));
        assert!(!not_running.contains("<p class=\"pill"));
        assert!(
            render(&Screen::NotRunning, &ctx(Os::Windows)).contains("<p class=\"pill needs\">"),
            "where the bar doesn't say it"
        );
        // and the app says it again after each look
        assert_eq!(
            bar_state(&Screen::Log, &down(Screen::Stopping, Os::Mac)),
            "window.appBar && window.appBar(\"The validator's page isn't answering: the validator service is stopping.\", null);"
        );
        assert_eq!(
            bar_state(&Screen::Log, &down(Screen::Stopped, Os::Mac)),
            "window.appBar && window.appBar(\"The validator's page isn't answering: the validator service isn't running.\", [\"start\",\"Start the validator service\"]);"
        );
        assert_eq!(bar_state(&Screen::Log, &ctx(Os::Mac)), "window.appBar && window.appBar(\"\", null);");
        // The words follow docs/WRITING.md: one sentence each, no menu (B116).
        for x in ALL {
            for here in [Screen::Log, x.clone()] {
                let l = closed_line(&here, &down(x.clone(), Os::Windows)).unwrap();
                assert!(l.split(". ").all(|s| s.split_whitespace().count() <= 16), "{l}");
                assert!(!l.to_lowercase().contains("menu") && !l.contains('!'), "{l}");
            }
        }
    }

    /// The bar's script: what fits is measured in the bar in the page's own
    /// steps, not set by a width; a press posts `open` and the page, or the
    /// action's word, and while the page doesn't answer shows the line
    /// instead.
    #[test]
    fn the_bar_measures_and_posts() {
        // the page's steps, word for word (node-ui app.js fitBar)
        let page_js = include_str!("../../node-ui/assets/app.js");
        for line in ["const FITS = [", "const FIT_CLASSES = ["] {
            let of =
                |js: &str| js.lines().find(|l| l.trim_start().starts_with(line)).map(str::trim).map(str::to_string);
            assert_eq!(of(BAR_JS), of(page_js), "{line}");
            assert!(of(BAR_JS).is_some(), "{line}");
        }
        assert!(BAR_JS.contains("\"fold noclock noname norel nobrand noword\"];"));
        // every tab measured as the page's current one, as the page measures
        assert!(BAR_JS.contains("bar.classList.add(\"measure\");\n    for (const f of FITS)"));
        assert!(BAR_JS.contains("bar.classList.remove(\"measure\");\n    set(at);"));
        assert!(bar_css().contains(".topbar.measure .nav a { font-weight: 600; }"));
        assert!(BAR_JS.contains("(f.startsWith(\"fold\") || nav.getClientRects().length > 0) && end.getBoundingClientRect().right <= edge() + 0.5"));
        assert!(BAR_JS.contains(
            "if (c.classList.contains(\"local\") !== local) { c.classList.toggle(\"local\", local); soon(); }"
        ));
        assert!(BAR_JS.contains("addEventListener(\"resize\", soon)"));
        assert!(BAR_JS.contains(
            "new MutationObserver(soon).observe(x, { childList: true, characterData: true, subtree: true })"
        ));
        assert!(
            BAR_JS.contains("window.ipc.postMessage(b.dataset.open ? \"open\\n\" + b.dataset.open : b.dataset.bar)")
        );
        assert!(BAR_JS.contains(
            "if (needs(b) && bar.dataset.why) { why.textContent = bar.dataset.why; line.hidden = false; return; }"
        ));
        assert!(BAR_JS
            .contains("if (button) { act.dataset.bar = button[0]; act.textContent = button[1]; act.hidden = false; }"));
        // the time as the page says it
        assert!(BAR_JS.contains("`${two(d.getHours())}:${two(d.getMinutes())} your time (${utc})`"));
        assert!(!CSS.contains("max-width: 1180px") && !CSS.contains("min-width: 1181px"));
    }

    /// B122: the header's logo is the page's glyph in the header's ink, so
    /// it reads on both themes; no black tile.
    #[test]
    fn the_logo_follows_the_theme() {
        let html = render(&Screen::Stopped, &ctx(Os::Windows));
        let shown = html.split("<span class=\"logo\">").nth(1).unwrap().split("</span>").next().unwrap();
        assert!(
            shown.contains("fill=\"currentColor\"") && !shown.contains("#fff") && !shown.contains("#000"),
            "{shown}"
        );
        assert!(!shown.contains("<rect"), "no tile behind the glyph");
        assert!(BAR_EXTRA.contains(".topbar .logo { color: var(--ink-1); }"));
        // the text the page's body gives its bar: its figures as wide as each other
        assert!(BAR_EXTRA.contains(":where(.topbar) { font-family: var(--sans); font-size: 16px; line-height: 26px; font-weight: 400; color: var(--ink-2); -webkit-font-smoothing: antialiased; font-variant-numeric: tabular-nums; text-rendering: optimizeLegibility; }"));
        assert!(crate::logview::page("x", &ctx(Os::Mac)).contains(&logo()));
    }

    /// rc.10: the release under the name, as the page's top bar says it
    /// (node-ui views.js releaseShown); both when the service runs another.
    #[test]
    fn the_header_names_the_release() {
        assert_eq!(
            release_line("0.1.0-rc.10", None),
            r#"<span class="ver" title="Version 0.1.0-rc.10"><span>0.1.0-rc.10</span></span>"#
        );
        assert_eq!(release_line("0.1.0-rc.10", Some("0.1.0-rc.10")), release_line("0.1.0-rc.10", None));
        assert_eq!(release_line("0.1.0-rc.10", Some("")), release_line("0.1.0-rc.10", None));
        assert_eq!(
            release_line("0.1.0-rc.11", Some("0.1.0-rc.10")),
            r#"<span class="ver differs" title="The app is 0.1.0-rc.11. The validator service runs 0.1.0-rc.10."><span>App 0.1.0-rc.11</span><span>Service 0.1.0-rc.10</span></span>"#
        );
        assert!(release_line("0.1.0", Some("<b>")).contains("Service &lt;b&gt;"));
        // Every screen, the Log view and Report a problem included.
        let other = Ctx { service_release: Some("0.0.9".into()), ..ctx(Os::Mac) };
        for s in [Screen::Stopped, Screen::Starting, Screen::Log, Screen::Report("r".into())] {
            let h = render(&s, &other);
            assert!(h.contains(&format!("<span>App {}</span><span>Service 0.0.9</span>", crate::RELEASE)), "{s:?}");
            assert!(render(&s, &ctx(Os::Mac)).contains(&format!("<span>{}</span>", crate::RELEASE)), "{s:?}");
        }
    }

    /// The service's release comes from its status, or from the running
    /// service's progress file; a stopped service's file names the release
    /// before an update, so it says nothing then.
    #[test]
    fn the_service_release_is_the_running_ones() {
        let status = serde_json::json!({ "release": "0.1.0-rc.10" });
        let file = Progress { release: "0.1.0-rc.9".into(), ..Progress::default() };
        let r = |s, st: Option<&serde_json::Value>, p: Option<&Progress>| service_release(s, st, p);
        assert_eq!(r(Service::Running, Some(&status), Some(&file)).as_deref(), Some("0.1.0-rc.10"));
        assert_eq!(r(Service::Unknown, Some(&status), None).as_deref(), Some("0.1.0-rc.10"));
        assert_eq!(r(Service::Running, None, Some(&file)).as_deref(), Some("0.1.0-rc.9"));
        assert_eq!(r(Service::Changing, None, Some(&file)).as_deref(), Some("0.1.0-rc.9"));
        for s in [Service::Stopped, Service::Down, Service::Missing, Service::Unknown] {
            assert_eq!(r(s, None, Some(&file)), None, "{s:?}");
        }
        assert_eq!(r(Service::Running, None, Some(&Progress::default())), None);
        assert_eq!(r(Service::Running, Some(&serde_json::json!({})), None), None);
    }

    #[test]
    fn the_apps_urls_and_files() {
        assert!(is_app_url("validator-app://localhost/screen"));
        assert!(is_app_url(&screen_url(3)));
        assert!(screen_url(3).ends_with("/screen?n=3"));
        assert!(is_app_url("http://validator-app.localhost/screen"));
        assert!(!is_app_url("http://127.0.0.1:27183/"));
        assert!(!is_app_url("http://validator-app.localhost.evil.example/"));
        assert!(asset("/fonts/Montserrat-Variable.woff2").is_some_and(|(_, b)| b.starts_with(b"wOF2")));
        assert!(asset("/etc/passwd").is_none());
        assert!(!is_word("eval") && !is_word("retry"));
    }
}
