//! The window as a machine: which screen or page it shows, the one service
//! job that may run at a time, and its sign-in to the validator's page.
//!
//! - **A job** (Pause, Resume, Start, Stop, Restart, Allow this user) runs
//!   alone. A second press while one runs starts nothing; the app's screens
//!   say what is still running ([`View::busy`]). A job with no answer after
//!   [`Cfg::job_limit_ms`] (a permission prompt nobody answered) is given
//!   up: its screen says so, and the next press is taken. When Pause or
//!   Resume's answer doesn't arrive, the app reads the validator's state
//!   again before the job ends, and its screens say so ([`View::checking`]).
//! - **The job's screens** (Starting, Stopping, Restarting) come from the
//!   job, never pinned: they end with it. After a Start or Restart that
//!   worked, Starting stays until the page answers, the service stops, the
//!   start fails, or [`Cfg::start_patience_ms`].
//! - **The holder's screens** (Stop?, a failure, an error, "The page
//!   stopped", the log, Report a problem) stay until the holder answers
//!   them or closes the window; nothing else takes them away.
//! - **The sign-in**: one at a time, matched to its answer by number. One
//!   that fails is tried again after 4, 8, 16 and 32 seconds, then every
//!   minute; from the fifth failure the window says why, until it works.
//! - **The first close** says once that the validator runs in the
//!   background.
//!
//! [`step`] is pure. `main.rs` is the shell: it opens and closes the
//! window, loads what [`Effect`]s say, runs the jobs and the sign-ins, asks
//! the web-view mender (`crate::mend`) about each failure, and feeds the
//! answers back as [`Event`]s.

use crate::control::{failure_words, Action};
use crate::mend::Mend;
use crate::pages::Screen;
use crate::state::Service;

/// The machine's settings, in milliseconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cfg {
    /// How long a page that stopped answering stays, while the service runs.
    pub page_patience_ms: u64,
    /// How long Starting waits for the page after a Start or Restart.
    pub start_patience_ms: u64,
    /// How long a page that came up may not answer before "not answering".
    pub page_gone_ms: u64,
    /// How long an older service, without `progress.json`, gets to answer.
    pub start_grace_ms: u64,
    /// How long a job may wait for its answer before it is given up.
    pub job_limit_ms: u64,
    /// The waits before each sign-in again; the last one repeats.
    pub login_backoff_ms: Vec<u64>,
    /// From this many failed sign-ins in a row, the window says why.
    pub login_tries_shown: u32,
}

impl Default for Cfg {
    fn default() -> Cfg {
        Cfg {
            page_patience_ms: 10_000,
            start_patience_ms: 180_000,
            page_gone_ms: 30_000,
            start_grace_ms: crate::state::START_GRACE.as_millis() as u64,
            job_limit_ms: 600_000,
            login_backoff_ms: vec![4_000, 8_000, 16_000, 32_000, 60_000],
            login_tries_shown: 5,
        }
    }
}

/// A job the app runs for the holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Job {
    /// Pause signing.
    Pause,
    /// Resume signing.
    Resume,
    /// Start, stop or restart the validator service.
    Service(Action),
    /// B136: let this Windows user open the validator.
    AllowUser,
}

impl Job {
    /// What it does, as the app's screens say it after "The app is still":
    /// "stopping the validator service".
    pub fn doing(self) -> &'static str {
        match self {
            Job::Pause => "pausing signing",
            Job::Resume => "resuming signing",
            Job::Service(Action::Start) => "starting the validator service",
            Job::Service(Action::Stop) => "stopping the validator service",
            Job::Service(Action::Restart) => "restarting the validator service",
            Job::AllowUser => "letting this Windows user open the validator",
        }
    }
}

/// The note on the app's screens while a job runs: a press of another
/// button does nothing until it ends.
pub fn busy_note(doing: &str) -> String {
    format!("The app is still {doing}. Try again when it's done.")
}

impl Job {
    /// The note on the app's screens while the app reads the validator's
    /// state again, after the job's answer didn't arrive
    /// ([`Event::JobChecking`]).
    pub fn checking(self) -> &'static str {
        match self {
            Job::Pause => "The validator's answer to Pause signing didn't arrive. It may have gone through; checking.",
            Job::Resume => {
                "The validator's answer to Resume signing didn't arrive. It may have gone through; checking."
            }
            Job::Service(_) | Job::AllowUser => "The answer didn't arrive. It may have gone through; checking.",
        }
    }
}

/// The job running, and since when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Running {
    /// Its number, which its answer carries.
    pub id: u64,
    /// The job.
    pub job: Job,
    /// When it began (the app's clock).
    pub since: u64,
    /// The start (Unix ms) of the newest run seen before the press, to tell
    /// a later run's failure from an earlier run's.
    pub pressed_wall_ms: u64,
    /// Its answer didn't arrive, and the app reads the state again.
    pub checking: bool,
}

/// A Start or Restart that worked, until the page answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AfterStart {
    /// When the job ended (the app's clock).
    pub ended: u64,
    /// The start (Unix ms) of the newest run seen before the press.
    pub pressed_wall_ms: u64,
}

/// A Stop that worked, until a look at the service taken after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AfterStop {
    /// When the job ended (the app's clock).
    pub ended: u64,
}

/// A screen that waits on the holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pin {
    /// "Stop the validator service?"
    ConfirmStop,
    /// A Start, Stop or Restart failed, and why.
    Failed(Action, String),
    /// Something else failed, and why.
    Error(String),
    /// "The page stopped" (crate::mend).
    PageStopped,
    /// The Log view.
    Log,
    /// Report a problem, with the report.
    Report(String),
    /// Job `id` got no answer within `minutes`: given up.
    GivenUp {
        /// The job's number, whose answer may still come.
        id: u64,
        /// The job.
        job: Job,
        /// How long it waited.
        minutes: u64,
    },
}

impl Pin {
    /// Its screen.
    pub fn screen(&self) -> Screen {
        match self {
            Pin::ConfirmStop => Screen::ConfirmStop,
            Pin::Failed(a, why) => Screen::Failed(*a, why.clone()),
            Pin::Error(why) => Screen::Error(why.clone()),
            Pin::PageStopped => Screen::PageStopped,
            Pin::Log => Screen::Log,
            Pin::Report(text) => Screen::Report(text.clone()),
            Pin::GivenUp { job, minutes, .. } => Screen::NoAnswer(format!(
                "Nothing came back in {minutes} minutes while {}. If a permission prompt is still open, answer \
                 it: this window then shows what happened.",
                job.doing()
            )),
        }
    }
}

/// The window's sign-in to the validator's page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignIn {
    /// None under way.
    Idle,
    /// Number `seq` asked for, for the run `run` of the validator, after
    /// `failures` failed ones in a row.
    Minting {
        /// Its number.
        seq: u64,
        /// The run it is for.
        run: Option<u64>,
        /// Sign-ins that failed just before it.
        failures: u32,
        /// The last failure, in words.
        why: String,
    },
    /// Signed in to the run `run`.
    SignedIn {
        /// The run.
        run: Option<u64>,
    },
    /// Failed `tries` times in a row; again at `retry_at`.
    Failed {
        /// The run it was for.
        run: Option<u64>,
        /// Failures in a row.
        tries: u32,
        /// When to try again (the app's clock).
        retry_at: u64,
        /// The last failure, in words.
        why: String,
    },
}

/// What the web view has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shown {
    /// Nothing the machine knows of (it is loading, or failed).
    Nothing,
    /// A sign-in is under way.
    LoggingIn,
    /// The validator's page.
    Page,
    /// One of the app's screens.
    Screen(Screen),
}

/// Why a look at the page got no status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissKind {
    /// This user may not read `run/api.json`.
    Forbidden,
    /// Another program answers at the validator's address.
    NotTheValidator,
    /// Nothing answers, or an error.
    Other,
}

/// What `run/progress.json` says, as far as the window decides on it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProgressLook {
    /// When this run started (Unix ms).
    pub started_unix_ms: u64,
    /// The page is up.
    pub page_up: bool,
    /// The step that has run past its patience, if any.
    pub stuck: Option<String>,
    /// This run failed.
    pub failed: bool,
    /// Runs in a row before this one that ended without a clean stop.
    pub restarts: u32,
}

/// One look at the validator, as the poller took it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Look {
    /// When the look began (the app's clock).
    pub taken: u64,
    /// The service, as its manager says.
    pub service: Service,
    /// The page answered with a status.
    pub answered: bool,
    /// Why it didn't, and the words for the log.
    pub miss: Option<(MissKind, String)>,
    /// The run of the validator `run/api.json` names.
    pub run: Option<u64>,
    /// Signing is paused.
    pub paused: bool,
    /// `run/progress.json`.
    pub progress: Option<ProgressLook>,
}

/// The window's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// The web view's generation, while the window is open.
    pub open: Option<u64>,
    /// The job running.
    pub job: Option<Running>,
    /// The last jobs given up, whose answers may still come.
    pub given_up: Vec<Running>,
    /// A Start or Restart that worked, until the page answers.
    pub after_start: Option<AfterStart>,
    /// A Stop that worked, until a look taken after it.
    pub after_stop: Option<AfterStop>,
    /// The screen that waits on the holder.
    pub pin: Option<Pin>,
    /// The sign-in.
    pub sign_in: SignIn,
    /// What the web view has.
    pub shown: Shown,
    /// Since when the page has not answered while the service runs.
    pub silent_since: Option<u64>,
    /// Since when the system has said the service is stopping.
    pub stopping_since: Option<u64>,
    /// The last look.
    pub last: Option<Look>,
    /// The page's address to sign in again on.
    pub reopen: Option<String>,
    /// The page's address at the last look, for when the web view can't say.
    pub page_url: Option<String>,
    /// The page a tab or ≡'s list on one of the app's screens asked for
    /// (`/network`), for the next sign-in.
    pub open_at: Option<String>,
    /// The first close has said the validator runs in the background.
    pub told_background: bool,
    /// Quit was pressed.
    pub quitting: bool,
    /// The next job's number.
    pub next_job: u64,
    /// The next sign-in's number.
    pub next_seq: u64,
}

impl State {
    /// An app that just started; `told_background` from its mark file.
    pub fn new(told_background: bool) -> State {
        State {
            open: None,
            job: None,
            given_up: Vec::new(),
            after_start: None,
            after_stop: None,
            pin: None,
            sign_in: SignIn::Idle,
            shown: Shown::Nothing,
            silent_since: None,
            stopping_since: None,
            last: None,
            reopen: None,
            page_url: None,
            open_at: None,
            told_background,
            quitting: false,
            next_job: 1,
            next_seq: 1,
        }
    }
}

/// Why the window opens or closes (crate::applog::Why, as far as the
/// machine decides it).
pub use crate::applog::Why;

/// A menu item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    /// Open 6529 Validator.
    Open,
    /// Open in your browser.
    Browser,
    /// Show the log.
    Log,
    /// Pause signing, or Resume signing.
    Pause,
    /// Stop the validator service, or Start it.
    Service,
    /// Quit app.
    Quit,
}

/// What happens to the window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A look at the validator, and the page's address now when it shows.
    Poll(Look, Option<String>),
    /// A menu item, and the page's address now.
    Menu(Item, Option<String>),
    /// A word from one of the app's screens, or the page's menu, and the
    /// page's address now.
    Word(String, Option<String>),
    /// Report a problem, from the menu or a screen, with the report as it
    /// stands, and the page's address now.
    ShowReport(String, Option<String>),
    /// Job `id`'s answer didn't arrive after its request went out: it may
    /// have gone through, and the app reads the validator's state again
    /// before the job ends.
    JobChecking(u64),
    /// Job `id` ended.
    JobDone(u64, Result<(), String>),
    /// macOS: the first run's preparation failed, before any job.
    PrepareFailed(String),
    /// Sign-in `seq` ended: the page's address, or why not.
    Login(u64, Result<String, (MissKind, String)>),
    /// The web view failed, and what the mender says to do; the page's
    /// address now.
    PageFailed(Mend, Option<String>),
    /// The window opened, with a web view of this generation.
    Opened(u64),
    /// macOS: the web view that failed is kept and loads again (crate::mend).
    Reused(u64),
    /// The window could not be opened.
    NotOpened,
    /// The window's close button.
    CloseButton,
    /// Another start of the app, the tray icon, the Dock: show the window.
    Show(Why),
    /// Open in your browser: the link went to the browser, or none came,
    /// and why.
    BrowserLink(Result<(), String>),
}

/// What the shell does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Open the window, or bring it to the front.
    OpenWindow(Why),
    /// Close the window.
    CloseWindow(Why),
    /// Load one of the app's screens.
    ShowScreen(Screen),
    /// Ask for sign-in `seq`.
    Mint(u64),
    /// Load the page through sign-in `seq`'s token, at this path.
    LoadPage(u64, String),
    /// Run job `id`.
    RunJob(u64, Job),
    /// Look at the validator now.
    Poke,
    /// A fresh start for the web-view mender.
    ResetMender,
    /// The one-time notice that the validator runs in the background.
    TellBackground,
    /// Ask the validator for a link for the default browser.
    OpenInBrowser,
    /// No web view: the system's dialog (Windows).
    NoPage,
    /// A new web view in the same window.
    Rebuild,
    /// A line for the app's log.
    Log(String),
    /// An event the machine has no row for.
    Illegal(String, String),
    /// Quit the app.
    Quit,
}

/// One step.
pub fn step(cfg: &Cfg, mut s: State, e: Event, now: u64) -> (State, Vec<Effect>) {
    let mut fx = Vec::new();
    match e {
        Event::Poll(look, live) => on_poll(cfg, &mut s, look, live, now, &mut fx),
        Event::Menu(item, live) => on_menu(&mut s, item, live, now, &mut fx),
        Event::Word(w, live) => on_word(cfg, &mut s, &w, live, now, &mut fx),
        Event::ShowReport(text, live) => {
            remember_page(&mut s, live);
            set_pin(&mut s, Some(Pin::Report(text)), &mut fx);
            fx.push(Effect::OpenWindow(Why::MenuReport));
        }
        Event::JobChecking(id) => {
            if let Some(r) = s.job.as_mut().filter(|r| r.id == id) {
                r.checking = true;
                fx.push(Effect::Log(format!("window: {}: {}", r.job.doing(), r.job.checking())));
                // The screen again, with the note.
                show_again(&mut s);
            } else if !s.given_up.iter().any(|g| g.id == id) {
                // A job given up already ends with its answer, when it comes.
                fx.push(Effect::Illegal(state_name(&s), format!("JobChecking({id})")));
            }
        }
        Event::JobDone(id, r) => on_done(&mut s, id, r, now, &mut fx),
        Event::PrepareFailed(why) => {
            fx.push(Effect::Log(failure_words(Action::Start, &why)));
            set_pin(&mut s, Some(Pin::Failed(Action::Start, why)), &mut fx);
            fx.push(Effect::OpenWindow(Why::Failed));
        }
        Event::Login(seq, r) => on_login(cfg, &mut s, seq, r, now, &mut fx),
        Event::PageFailed(mend, live) => on_page_failed(&mut s, mend, live, &mut fx),
        Event::Opened(generation) => {
            s.open = Some(generation);
            s.shown = Shown::Screen(first_screen(cfg, &s, now));
            fx.push(Effect::Poke);
        }
        // Nothing is loaded in it yet: what the window wants is drawn below.
        Event::Reused(generation) => {
            s.open = Some(generation);
            s.shown = Shown::Nothing;
            fx.push(Effect::Poke);
        }
        Event::NotOpened => {
            forget(&mut s, &mut fx);
            fx.push(Effect::NoPage);
        }
        Event::CloseButton => {
            if s.open.is_some() {
                fx.push(Effect::CloseWindow(Why::CloseButton));
                forget(&mut s, &mut fx);
                if !s.told_background && !s.quitting {
                    s.told_background = true;
                    fx.push(Effect::TellBackground);
                }
            }
        }
        Event::Show(why) => fx.push(Effect::OpenWindow(why)),
        Event::BrowserLink(Ok(())) => {
            // "The page stopped" again: its buttons turned off when one was
            // pressed, and it offers Reopen beside the browser.
            if s.shown == Shown::Screen(Screen::PageStopped) {
                s.shown = Shown::Nothing;
            }
        }
        Event::BrowserLink(Err(why)) => {
            fx.push(Effect::Log(format!("browser: no link from the validator ({why})")));
            if s.open.is_some() {
                set_pin(&mut s, Some(Pin::Error(format!("It gave no link for your browser: {why}"))), &mut fx);
            }
        }
    }
    render(cfg, &mut s, now, &mut fx);
    (s, fx)
}

/// Loads the app's screen again (its buttons turned off when one was
/// pressed, or its note changed), but never the Log view or a report: they
/// keep what the holder typed, filtered or scrolled.
fn show_again(s: &mut State) {
    let keep = |x: &Screen| {
        matches!(x, Screen::Log | Screen::Report(_) | Screen::Starting | Screen::Stopping | Screen::Restarting)
    };
    if matches!(&s.shown, Shown::Screen(x) if !keep(x)) {
        s.shown = Shown::Nothing;
    }
}

/// The page's address, while it shows.
fn remember_page(s: &mut State, live: Option<String>) {
    if s.shown == Shown::Page {
        s.reopen = live.or_else(|| s.page_url.clone());
    }
}

/// Sets the holder's screen; leaving "The page stopped" any way resets the
/// mender, so the next failure is mended again.
fn set_pin(s: &mut State, pin: Option<Pin>, fx: &mut Vec<Effect>) {
    if s.pin == Some(Pin::PageStopped) && pin != Some(Pin::PageStopped) {
        fx.push(Effect::ResetMender);
    }
    s.pin = pin;
}

/// What goes with the window when it closes.
fn forget(s: &mut State, fx: &mut Vec<Effect>) {
    s.open = None;
    s.shown = Shown::Nothing;
    // A sign-in under way goes on: its answer serves the window opened next
    // (one at a time).
    if !matches!(s.sign_in, SignIn::Minting { .. }) {
        s.sign_in = SignIn::Idle;
    }
    s.reopen = None;
    s.page_url = None;
    s.open_at = None;
    set_pin(s, None, fx);
    fx.push(Effect::ResetMender);
}

fn stopped(s: &State) -> bool {
    s.last.as_ref().is_some_and(|p| !p.answered && matches!(p.service, Service::Stopped | Service::Down))
}

/// Starts `job`, or says why not: one at a time.
fn start_job(s: &mut State, job: Job, wall_ms: u64, now: u64, fx: &mut Vec<Effect>) -> bool {
    if let Some(r) = &s.job {
        fx.push(Effect::Log(format!(
            "window: asked for {} while {} still runs; nothing done",
            job.doing(),
            r.job.doing()
        )));
        // The screen again, with the note.
        show_again(s);
        return false;
    }
    let id = s.next_job;
    s.next_job += 1;
    s.job = Some(Running { id, job, since: now, pressed_wall_ms: wall_ms, checking: false });
    if matches!(job, Job::Service(_)) {
        s.after_start = None;
        s.after_stop = None;
    }
    fx.push(Effect::RunJob(id, job));
    // Pause, Resume and Allow this user have no screen of their own: the
    // screen shown says what runs.
    if !matches!(job, Job::Service(_)) {
        show_again(s);
    }
    true
}

/// The start (Unix ms) of the newest run of the validator the window has
/// seen: a press is dated by it, since the machine has no wall clock, and
/// a failure of a later run is this press's.
fn newest_run_start(s: &State) -> u64 {
    s.last.as_ref().and_then(|l| l.progress.as_ref()).map_or(0, |p| p.started_unix_ms)
}

fn on_menu(s: &mut State, item: Item, live: Option<String>, now: u64, fx: &mut Vec<Effect>) {
    match item {
        Item::Open => fx.push(Effect::OpenWindow(Why::MenuOpen)),
        Item::Browser => {
            fx.push(Effect::Log("menu: Open in your browser".into()));
            fx.push(Effect::OpenInBrowser);
        }
        Item::Log => {
            remember_page(s, live);
            set_pin(s, Some(Pin::Log), fx);
            fx.push(Effect::OpenWindow(Why::MenuLog));
        }
        Item::Pause => {
            let paused = s.last.as_ref().is_some_and(|l| l.answered && l.paused);
            start_job(s, if paused { Job::Resume } else { Job::Pause }, newest_run_start(s), now, fx);
        }
        Item::Service if stopped(s) => {
            // The window first: a Mac's administrator prompt then comes
            // over it, not under it.
            fx.push(Effect::OpenWindow(Why::StartValidator));
            if start_job(s, Job::Service(Action::Start), newest_run_start(s), now, fx) {
                set_pin(s, None, fx);
            }
        }
        Item::Service => {
            set_pin(s, Some(Pin::ConfirmStop), fx);
            fx.push(Effect::OpenWindow(Why::MenuStop));
        }
        Item::Quit => {
            s.quitting = true;
            fx.push(Effect::Quit);
        }
    }
}

fn on_word(cfg: &Cfg, s: &mut State, word: &str, live: Option<String>, now: u64, fx: &mut Vec<Effect>) {
    let wall = newest_run_start(s);
    match word {
        "start" => {
            fx.push(Effect::OpenWindow(Why::StartValidator));
            if start_job(s, Job::Service(Action::Start), wall, now, fx) {
                set_pin(s, None, fx);
            }
        }
        "stop" => {
            if start_job(s, Job::Service(Action::Stop), wall, now, fx) {
                set_pin(s, None, fx);
            }
        }
        // B116: Restart, on the screen itself (one prompt).
        "restart" => {
            fx.push(Effect::Log("Restart the validator service pressed".into()));
            if start_job(s, Job::Service(Action::Restart), wall, now, fx) {
                set_pin(s, None, fx);
            }
        }
        // Stop's screen offers Pause instead.
        "pause" => {
            if start_job(s, Job::Pause, wall, now, fx) {
                set_pin(s, None, fx);
                s.shown = Shown::Nothing;
            }
        }
        "show-log" => on_menu(s, Item::Log, live, now, fx),
        // The page's menu in this window (B137): as the tray's Quit app.
        "quit" => on_menu(s, Item::Quit, live, now, fx),
        // Back from the Log view, Report a problem, or a screen's OK:
        // the page, or the screen the service's state calls for. A
        // sign-in that keeps failing is tried again now.
        "back" | "cancel" => {
            set_pin(s, None, fx);
            s.shown = Shown::Nothing;
            // OK on the sign-in's own error: tried again now, and said again
            // only if this try fails too.
            if let SignIn::Failed { retry_at, tries, .. } = &mut s.sign_in {
                *retry_at = now;
                *tries = (*tries).min(cfg.login_tries_shown.saturating_sub(1));
            }
            fx.push(Effect::Poke);
        }
        // B136: the Forbidden screen's button (Windows' UAC prompt).
        "allow-user" => {
            fx.push(Effect::Log("Add this Windows user pressed".into()));
            start_job(s, Job::AllowUser, wall, now, fx);
        }
        // "The page stopped": try again from the start.
        "reopen" => {
            fx.push(Effect::Log("page: Reopen pressed".into()));
            fx.push(Effect::ResetMender);
            s.pin = None;
            s.shown = Shown::Nothing;
            if !matches!(s.sign_in, SignIn::Minting { .. }) {
                s.sign_in = SignIn::Idle;
            }
            fx.push(Effect::Poke);
        }
        "browser" => {
            fx.push(Effect::Log("page: Open in your browser pressed".into()));
            fx.push(Effect::OpenInBrowser);
        }
        // A tab, or a page of ≡'s list, on one of the app's screens (owner,
        // 9 Nov 2026): that page, in this window.
        w if w.starts_with("open\n") => open_page(cfg, s, &w["open\n".len()..], now, fx),
        _ => fx.push(Effect::Illegal(state_name(s), format!("Word({word})"))),
    }
}

/// Opens `path` (one of crate::nav's pages) in the window: the holder's
/// screen goes, as with Back, and the next sign-in opens that page. Only
/// while the page answers: the bar says why it doesn't, and no press waits
/// for it to come back.
fn open_page(cfg: &Cfg, s: &mut State, path: &str, now: u64, fx: &mut Vec<Effect>) {
    if !crate::nav::is_route(path) {
        return fx.push(Effect::Log(format!("window: {path:?} is no page of the bar's; nothing done")));
    }
    if !s.last.as_ref().is_some_and(|l| l.answered) {
        return fx.push(Effect::Log(format!("window: {path} pressed while the page doesn't answer; nothing done")));
    }
    fx.push(Effect::Log(format!("window: {path} pressed on {}", state_name(s))));
    set_pin(s, None, fx);
    s.open_at = Some(path.to_string());
    s.shown = Shown::Nothing;
    if let SignIn::Failed { retry_at, tries, .. } = &mut s.sign_in {
        *retry_at = now;
        *tries = (*tries).min(cfg.login_tries_shown.saturating_sub(1));
    }
    fx.push(Effect::Poke);
}

fn on_done(s: &mut State, id: u64, r: Result<(), String>, now: u64, fx: &mut Vec<Effect>) {
    if let Some(run) = s.job.clone().filter(|j| j.id == id) {
        s.job = None;
        // The app's screen again, without the "still doing" note.
        show_again(s);
        return ended(s, &run, r, now, fx);
    }
    let Some(run) = s.given_up.iter().find(|g| g.id == id).cloned() else {
        return fx.push(Effect::Illegal(state_name(s), format!("JobDone({id})")));
    };
    // Given up, and answered after all: its screen said this window would
    // show what happened, so it ends as an answer in time would.
    fx.push(Effect::Log(format!("window: job {id} answered after it was given up: {r:?}")));
    s.given_up.retain(|g| g.id != id);
    if matches!(&s.pin, Some(Pin::GivenUp { id: g, .. }) if *g == id) {
        set_pin(s, None, fx);
    }
    ended(s, &run, r, now, fx);
}

/// What a job's answer does, in time or late.
fn ended(s: &mut State, run: &Running, r: Result<(), String>, now: u64, fx: &mut Vec<Effect>) {
    match (run.job, r) {
        (Job::Service(Action::Stop), Ok(())) => s.after_stop = Some(AfterStop { ended: now }),
        (Job::Service(Action::Start | Action::Restart), Ok(())) => {
            s.after_start = Some(AfterStart { ended: now, pressed_wall_ms: run.pressed_wall_ms });
        }
        (Job::AllowUser, Ok(())) => {
            fx.push(Effect::Log("this Windows user may now open the validator".into()));
            s.shown = Shown::Nothing;
        }
        (Job::AllowUser, Err(why)) => {
            fx.push(Effect::Log(format!("let this Windows user open it: {why}")));
            let words = format!("This Windows user still can't open the validator. {why}");
            set_pin(s, Some(Pin::Error(words)), fx);
            fx.push(Effect::OpenWindow(Why::Failed));
        }
        (Job::Service(action), Err(why)) => {
            fx.push(Effect::Log(failure_words(action, &why)));
            set_pin(s, Some(Pin::Failed(action, why)), fx);
            fx.push(Effect::OpenWindow(Why::Failed));
        }
        (Job::Pause | Job::Resume, Ok(())) => {}
        (Job::Pause | Job::Resume, Err(why)) => {
            fx.push(Effect::Log(format!("pause or resume: {why}")));
            set_pin(s, Some(Pin::Error(why)), fx);
            fx.push(Effect::OpenWindow(Why::Failed));
        }
    }
    fx.push(Effect::Poke);
}

/// Keeps the last few given-up jobs.
const GIVEN_UP_KEPT: usize = 8;

fn on_poll(cfg: &Cfg, s: &mut State, look: Look, live: Option<String>, now: u64, fx: &mut Vec<Effect>) {
    // A job whose answer never came (a permission prompt left open).
    if let Some(r) = s.job.clone().filter(|r| now.saturating_sub(r.since) >= cfg.job_limit_ms) {
        s.job = None;
        s.given_up.push(r.clone());
        if s.given_up.len() > GIVEN_UP_KEPT {
            s.given_up.remove(0);
        }
        let minutes = cfg.job_limit_ms / 60_000;
        fx.push(Effect::Log(format!("window: {} given up after {minutes} minutes", r.job.doing())));
        set_pin(s, Some(Pin::GivenUp { id: r.id, job: r.job, minutes }), fx);
        fx.push(Effect::OpenWindow(Why::Failed));
    }
    if look.answered || !matches!(look.service, Service::Running | Service::Unknown) {
        s.silent_since = None;
    } else if s.silent_since.is_none() {
        s.silent_since = Some(now);
    }
    if look.service == Service::Stopping {
        s.stopping_since.get_or_insert(now);
    } else {
        s.stopping_since = None;
    }
    if s.after_stop.as_ref().is_some_and(|a| look.taken >= a.ended) {
        s.after_stop = None;
    }
    if let Some(a) = &s.after_start {
        let after_job = look.taken >= a.ended;
        let failed_now = look.progress.as_ref().is_some_and(|p| p.failed && p.started_unix_ms > a.pressed_wall_ms);
        let gone = after_job && matches!(look.service, Service::Stopped | Service::Down | Service::Missing);
        let patience = now.saturating_sub(a.ended) > cfg.start_patience_ms;
        // An answer from a look begun before the job ended may be the run
        // that is going away.
        if (look.answered && after_job) || failed_now || gone || patience {
            s.after_start = None;
        }
    }
    // The page is back and answers: the address it was opened on is used.
    if s.shown == Shown::Page && look.answered && matches!(s.sign_in, SignIn::SignedIn { .. }) {
        s.reopen = None;
    }
    // The validator restarted while the page showed: its session ended
    // with the old run, so the window signs in again, on the same page.
    let signed_run = match &s.sign_in {
        SignIn::SignedIn { run } => *run,
        _ => None,
    };
    if s.shown == Shown::Page && look.answered && crate::window::run_changed(signed_run, look.run) {
        fx.push(Effect::Log("the validator restarted: signing the window in again".into()));
        s.reopen = live.clone().or_else(|| s.page_url.clone());
        s.shown = Shown::Nothing;
        s.sign_in = SignIn::Idle;
    }
    // A sign-in that failed for a run that has since changed starts over.
    if let SignIn::Failed { run, .. } = &s.sign_in {
        if look.run.is_some() && *run != look.run {
            s.sign_in = SignIn::Idle;
        }
    }
    if s.shown == Shown::Page {
        if let Some(u) = live {
            s.page_url = Some(u);
        }
    }
    s.last = Some(look);
}

fn on_login(cfg: &Cfg, s: &mut State, seq: u64, r: Result<String, (MissKind, String)>, now: u64, fx: &mut Vec<Effect>) {
    let (run, failures) = match &s.sign_in {
        SignIn::Minting { seq: q, run, failures, .. } if *q == seq => (*run, *failures),
        _ => {
            fx.push(Effect::Log(format!("login: sign-in {seq} answered late; not used")));
            return;
        }
    };
    if s.open.is_none() {
        s.sign_in = SignIn::Idle;
        return;
    }
    match r {
        // The window moved on meanwhile (the log, a stopped service): the
        // token is not spent, and the page signs in again when wanted.
        Ok(_) if matches!(want(cfg, s, now), Shown::Screen(_)) => {
            fx.push(Effect::Log(format!("login: sign-in {seq} came after the window moved on; not used")));
            s.sign_in = SignIn::Idle;
            s.open_at = None;
        }
        Ok(base) => {
            // The page a tab asked for, else the address to open again. It
            // stays until another replaces it, so a load that fails signs
            // in on the same page.
            if let Some(p) = s.open_at.take() {
                s.reopen = Some(format!("{base}{p}"));
            }
            let path = crate::window::login_path(s.reopen.as_deref(), &base);
            s.shown = Shown::Page;
            s.sign_in = SignIn::SignedIn { run };
            fx.push(Effect::LoadPage(seq, path));
        }
        Err((MissKind::Forbidden, _)) => {
            s.shown = Shown::Nothing;
            s.sign_in = SignIn::Idle;
            if let Some(l) = &mut s.last {
                l.answered = false;
                l.miss = Some((MissKind::Forbidden, String::new()));
            }
        }
        Err((_, why)) => {
            fx.push(Effect::Log(format!("login: {why}")));
            let tries = failures + 1;
            let wait =
                cfg.login_backoff_ms.get(tries as usize - 1).or(cfg.login_backoff_ms.last()).copied().unwrap_or(0);
            s.sign_in = SignIn::Failed { run, tries, retry_at: now + wait, why };
            if s.shown == Shown::LoggingIn {
                s.shown = Shown::Nothing;
            }
        }
    }
}

fn on_page_failed(s: &mut State, mend: Mend, live: Option<String>, fx: &mut Vec<Effect>) {
    match mend {
        Mend::Nothing => {}
        Mend::Close => {
            fx.push(Effect::CloseWindow(Why::PageFailed));
            forget(s, fx);
            fx.push(Effect::NoPage);
        }
        Mend::Reload | Mend::Rebuild | Mend::Stopped => {
            remember_page(s, live);
            s.shown = Shown::Nothing;
            // A sign-in under way goes on: its answer loads in the new web
            // view. Only one is ever under way.
            if !matches!(s.sign_in, SignIn::Minting { .. }) {
                s.sign_in = SignIn::Idle;
            }
            if mend == Mend::Stopped {
                s.pin = Some(Pin::PageStopped);
            }
            // Reload: the same web view signs in again (below). The others
            // build a new one first (macOS keeps its one; crate::mend), and
            // draw once it is there (`Opened`).
            if mend != Mend::Reload {
                s.open = None;
                fx.push(Effect::Rebuild);
            }
        }
    }
}

/// The screen a new web view shows first: what the window wants, or
/// Starting while that is the page.
pub fn first_screen(cfg: &Cfg, s: &State, now: u64) -> Screen {
    match want(cfg, s, now) {
        Shown::Screen(x) => x,
        _ => Screen::Starting,
    }
}

/// Loads what the window wants, when the web view doesn't have it.
fn render(cfg: &Cfg, s: &mut State, now: u64, fx: &mut Vec<Effect>) {
    if s.open.is_none() {
        return;
    }
    match want(cfg, s, now) {
        Shown::Page => {
            if s.shown == Shown::Page {
                return;
            }
            let (failures, why) = match &s.sign_in {
                SignIn::Minting { .. } => return,
                SignIn::Failed { tries, retry_at, why, .. } => {
                    // From the fifth failure in a row the window says why,
                    // while the sign-in goes on being tried.
                    if *tries >= cfg.login_tries_shown {
                        let x = Screen::Error(format!("This window can't sign in to the validator's page: {why}"));
                        if s.shown != Shown::Screen(x.clone()) {
                            s.shown = Shown::Screen(x.clone());
                            fx.push(Effect::ShowScreen(x));
                        }
                    }
                    if now < *retry_at {
                        return;
                    }
                    (*tries, why.clone())
                }
                SignIn::Idle | SignIn::SignedIn { .. } => (0, String::new()),
            };
            let seq = s.next_seq;
            s.next_seq += 1;
            let run = s.last.as_ref().and_then(|l| l.run);
            s.sign_in = SignIn::Minting { seq, run, failures, why };
            if failures < cfg.login_tries_shown {
                s.shown = Shown::LoggingIn;
            }
            fx.push(Effect::Mint(seq));
        }
        Shown::Screen(x) => {
            if s.shown == Shown::Screen(x.clone()) {
                return;
            }
            // Leaving the page for a screen: where it was, to sign in there
            // again after.
            if s.shown == Shown::Page && s.reopen.is_none() {
                s.reopen = s.page_url.clone();
            }
            if matches!(x, Screen::NotTheValidator | Screen::NotAnswering | Screen::NotRunning) {
                let miss = s.last.as_ref().and_then(|l| l.miss.as_ref()).map_or("nothing", |m| m.1.as_str());
                fx.push(Effect::Log(format!("window: {x:?}, as the last look at the page met: {miss}")));
            }
            s.shown = Shown::Screen(x.clone());
            fx.push(Effect::ShowScreen(x));
        }
        Shown::Nothing | Shown::LoggingIn => {}
    }
}

/// What the window wants to show.
pub fn want(cfg: &Cfg, s: &State, now: u64) -> Shown {
    if let Some(p) = &s.pin {
        return Shown::Screen(p.screen());
    }
    unpinned(cfg, s, now)
}

/// What the window would show with no screen of the holder's: the page,
/// or the screen the validator service's state calls for.
fn unpinned(cfg: &Cfg, s: &State, now: u64) -> Shown {
    let progress = s.last.as_ref().and_then(|l| l.progress.as_ref());
    let starting = || match progress.and_then(|p| p.stuck.clone()) {
        Some(step) => Screen::Stuck(step),
        None => Screen::Starting,
    };
    match s.job.as_ref().map(|r| r.job) {
        Some(Job::Service(Action::Stop)) => return Shown::Screen(Screen::Stopping),
        Some(Job::Service(Action::Restart)) => return Shown::Screen(Screen::Restarting),
        Some(Job::Service(Action::Start)) => return Shown::Screen(starting()),
        _ => {}
    }
    if s.after_stop.is_some() {
        return Shown::Screen(Screen::Stopping);
    }
    if s.after_start.is_some() {
        return Shown::Screen(starting());
    }
    let Some(p) = &s.last else { return Shown::Screen(Screen::Starting) };
    if p.answered {
        return Shown::Page;
    }
    let silent = s.silent_since.map_or(0, |t| now.saturating_sub(t));
    // A page that just stopped answering (a restart) stays a moment, while
    // the service runs.
    let patience = std::time::Duration::from_millis(cfg.page_patience_ms);
    if matches!(s.shown, Shown::Page | Shown::LoggingIn)
        && crate::window::page_stays(p.service, std::time::Duration::from_millis(silent), patience)
    {
        return s.shown.clone();
    }
    Shown::Screen(match (p.miss.as_ref().map(|m| m.0), p.service) {
        (Some(MissKind::Forbidden), _) => Screen::Forbidden,
        (_, Service::Stopped) => Screen::Stopped,
        (_, Service::Down) => Screen::NotRunning,
        (_, Service::Missing) => Screen::Missing,
        (_, Service::Changing) => starting(),
        // A stop that hangs gets the screen with Restart and the log.
        (_, Service::Stopping) if s.stopping_since.is_some_and(|t| now.saturating_sub(t) >= cfg.page_gone_ms) => {
            Screen::NotAnswering
        }
        (_, Service::Stopping) => Screen::Stopping,
        (miss, Service::Running | Service::Unknown) => match progress {
            // Its start under way, step by step (B117).
            Some(pr) if !pr.page_up => starting(),
            // Something else answers at the address run/api.json names (B130).
            _ if miss == Some(MissKind::NotTheValidator) => Screen::NotTheValidator,
            // Its page came up and then stopped answering.
            Some(_) if silent < cfg.page_gone_ms => Screen::Starting,
            Some(_) => Screen::NotAnswering,
            // An older service, without the file.
            None if silent < cfg.start_grace_ms => Screen::Starting,
            None => Screen::NotAnswering,
        },
    })
}

/// A name for the state in an illegal-move report: the screen's name, never
/// what it holds (a report's text).
fn state_name(s: &State) -> String {
    let shown = match &s.shown {
        Shown::Screen(x) => format!("{x:?}").split('(').next().unwrap_or("").to_string(),
        other => format!("{other:?}"),
    };
    let job = s.job.as_ref().map_or("no job", |r| r.job.doing());
    format!("{shown}, {job}")
}

/// The menu as the window's state sets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Menu {
    /// "Pause signing" or "Resume signing".
    pub pause_text: &'static str,
    /// Whether Pause or Resume may be pressed.
    pub pause_enabled: bool,
    /// "Stop the validator service" or "Start the validator service".
    pub service_text: &'static str,
    /// Whether it may be pressed.
    pub service_enabled: bool,
    /// Whether Open in your browser may be pressed (the page answers).
    pub browser_enabled: bool,
}

/// What the window's state shows beside the screen: the menu, and what
/// the app's screens say while a job runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    /// What the window wants.
    pub want: Shown,
    /// "stopping the validator service", while a job runs.
    pub busy: Option<&'static str>,
    /// [`Job::checking`], while the app reads the state again after the
    /// job's answer didn't arrive: said in place of the busy note.
    pub checking: Option<&'static str>,
    /// The menu.
    pub menu: Menu,
    /// The screen the window would show in place of the validator's page,
    /// the holder's own screen aside (the Log view, a report): none while
    /// the page answers or signs in. The bar's tabs on the app's screens
    /// say why from it (crate::pages::closed_line).
    pub page_down: Option<Screen>,
}

/// The view of `s`.
pub fn view(cfg: &Cfg, s: &State, now: u64) -> View {
    let answered = s.last.as_ref().is_some_and(|l| l.answered);
    let service = s.last.as_ref().map_or(Service::Unknown, |l| l.service);
    let idle = s.job.is_none();
    View {
        want: want(cfg, s, now),
        busy: s.job.as_ref().map(|r| r.job.doing()),
        checking: s.job.as_ref().filter(|r| r.checking).map(|r| r.job.checking()),
        menu: Menu {
            pause_text: if s.last.as_ref().is_some_and(|l| l.paused) { "Resume signing" } else { "Pause signing" },
            pause_enabled: answered && idle,
            service_text: if stopped(s) { "Start the validator service" } else { "Stop the validator service" },
            service_enabled: idle
                && s.after_stop.is_none()
                && s.after_start.as_ref().is_none_or(|a| s.last.as_ref().is_some_and(|l| l.taken >= a.ended))
                && !matches!(service, Service::Missing | Service::Unknown)
                && (service != Service::Stopping
                    || s.stopping_since.is_some_and(|t| now.saturating_sub(t) >= cfg.page_gone_ms)),
            browser_enabled: answered,
        },
        page_down: match unpinned(cfg, s, now) {
            Shown::Screen(x) => Some(x),
            Shown::Page | Shown::LoggingIn | Shown::Nothing => None,
        },
    }
}

#[cfg(test)]
mod tests;
