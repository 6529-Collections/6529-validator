//! `validator-app`: the 6529 Validator app (crate docs in `lib.rs`).
//!
//! One window with the validator's local page, and the tray (Windows) or
//! menu-bar (macOS) icon with today's state. Closing the window keeps the
//! icon; Quit app ends this program and leaves the validator running.

// A window program: no console window when it starts.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(any(windows, target_os = "macos"))]
fn main() {
    gui::main();
}

/// Linux has no app: its validator opens its page in the browser.
#[cfg(not(any(windows, target_os = "macos")))]
fn main() -> std::process::ExitCode {
    eprintln!(
        "The 6529 Validator app is for Windows and macOS. Here, open the validator's page with `validator open`."
    );
    std::process::ExitCode::from(1)
}

#[cfg(any(windows, target_os = "macos"))]
mod gui {
    use serde_json::Value;
    use std::borrow::Cow;
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::{Duration, Instant};
    use tao::dpi::LogicalSize;
    use tao::event::{Event, StartCause, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy, EventLoopWindowTarget};
    use tao::window::{Window, WindowBuilder};
    use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
    use validator_app::applog::{self, Why};
    use validator_app::mend;
    use validator_app::pages::{service_release, Ctx, Screen};
    use validator_app::sm::saves;
    use validator_app::sm::window::{self as win, Job};
    use validator_app::state::{Dot, Service};
    use validator_app::update;
    use validator_app::{
        api, control, icon, instance, logview, pages, progress, report, settings, state, sys, window as page, Args,
        Setup, NAME,
    };
    use wry::{http, NewWindowResponse, WebContext, WebView, WebViewBuilder};

    #[derive(Debug)]
    enum UserEvent {
        Menu(MenuEvent),
        Tray(TrayIconEvent),
        Show,
        /// A copy from a folder that lasts started while this one runs from
        /// the disk image or macOS's temporary copy: this one quits for it
        /// (crate::instance, macOS).
        HandOver,
        /// A later copy of a newer release started: this one quits for it
        /// (crate::instance, macOS).
        QuitForNewer,
        Poll(Box<Poll>),
        Ipc(String),
        /// Sign-in `seq` ended: the page's address and its one-time token.
        Login(u64, Result<(String, String), api::Miss>),
        /// Job `id`'s answer didn't arrive, and the app reads the state
        /// again (crate::sm::window).
        Checking(u64),
        /// Job `id` ended (crate::sm::window).
        Done(u64, Job, Result<(), String>),
        /// macOS: the updater replaced this app with a new release, and asks
        /// it to quit (instance::QUIT_FOR_UPDATE).
        QuitForUpdate,
        /// macOS: the first run's preparation failed (sys::prepare).
        PrepareFailed(String),
        /// The web view of this generation failed: its process ended, or a
        /// load in it failed (crate::mend).
        PageFailed(u64, mend::Failure),
        /// A link that signs the default browser in (Open in your browser).
        Browser(Result<String, api::Miss>),
        /// Reopen, from the system dialog after the page stopped (Windows).
        #[cfg(windows)]
        Reopen,
        /// The Log view's copy for a bug report is on the clipboard, or not.
        LogCopied(bool),
        /// macOS: two seconds after the window opened or came forward, the
        /// log says again whether the app is the active one.
        #[cfg(target_os = "macos")]
        MenuCheck,
        /// One of the page's saves started (crate::sm::saves): its address,
        /// whether it is the page's own file, where it goes, and the web
        /// view's generation.
        SaveStarted(String, bool, Option<String>, u64),
        /// The save of this address ended: saved or not, and where.
        SaveEnded(String, bool, Option<String>),
        /// Update now's install (or Go back) ended: the log's words, and
        /// whether the app quits for the new one (macOS), or why not.
        Updated(Result<(String, update::After), String>),
        /// Windows: Setup.exe's window is open (crate::update::Told).
        UpdateOpened,
        /// Debug builds: a menu item, as `VALIDATOR_APP_QA_MENU` names it.
        #[cfg(debug_assertions)]
        QaMenu(String),
    }

    /// One look at the validator.
    #[derive(Debug)]
    struct Poll {
        /// When the look began.
        taken: Instant,
        service: Service,
        status: Option<Value>,
        miss: Option<api::Miss>,
        /// The run of the validator `run/api.json` names (page::run_mark).
        run: Option<u64>,
        /// The service's start, `run/progress.json` (crate::progress).
        progress: Option<progress::Progress>,
        /// The TDH days on the 6529 chain (`GET /api/v1/chain/days`), for
        /// the tray's line; `None` before rc.25 and without the chain.
        chain_days: Option<Value>,
        /// macOS: why the app's last look couldn't set up the updater's
        /// LaunchAgent, in the page's words (update::UpdaterLook).
        updater: Option<String>,
    }

    struct Shell {
        // Dropped first: the web view before its window.
        webview: WebView,
        window: Window,
        /// Which web view this is: a failure of an earlier one is old news.
        generation: u64,
    }

    struct Items {
        status: MenuItem,
        open: MenuItem,
        /// Open in your browser: the page, signed in, in the default
        /// browser (the one-time link, Self::open_in_browser).
        browser: MenuItem,
        log: MenuItem,
        report: MenuItem,
        pause: MenuItem,
        service: MenuItem,
        login: CheckMenuItem,
        quit: MenuItem,
        /// macOS: Quit for an update (sys::quit_for_update).
        #[cfg(target_os = "macos")]
        update: MenuItem,
    }

    struct App {
        /// The hold on the app's name, let go first when the app quits.
        instance: sys::Instance,
        args: Args,
        setup: Setup,
        proxy: EventLoopProxy<UserEvent>,
        poke: mpsc::Sender<()>,
        visible: Arc<AtomicBool>,
        tray: Option<TrayIcon>,
        /// macOS: the menu bar's app and Edit menus, kept for as long as the
        /// app runs. muda takes NSApp's main menu away when the last copy of
        /// its Menu is dropped, and up to rc.8 that was at once: the menu
        /// bar showed the app's name alone, and Quit, Cmd+Q, Cmd+C and Cmd+V
        /// did nothing (B152).
        #[cfg(target_os = "macos")]
        menu_bar: Option<Menu>,
        items: Items,
        shell: Option<Shell>,
        web_context: WebContext,
        /// The screen the app's scheme serves, and what its words need.
        screen: Arc<Mutex<Screen>>,
        ctx: Arc<Mutex<Ctx>>,
        /// What a report says beside the log (crate::report), as of the
        /// last poll; the Log view's copy reads it too.
        facts: Arc<Mutex<report::Facts>>,
        /// What a report leaves out.
        who: report::Who,
        screen_count: u64,
        /// The page's origin, for the navigation check.
        base: Arc<Mutex<Option<String>>>,
        /// What the window shows, its job and its sign-in
        /// (crate::sm::window); this is its shell.
        win: win::State,
        wcfg: win::Cfg,
        /// The machine's clock starts with the app.
        clock0: Instant,
        /// The page's saves under way (crate::sm::saves).
        saves: saves::Saves,
        /// Events the machine's effects gave, run in order.
        queue: VecDeque<win::Event>,
        /// Each sign-in's page address and one-time token, by its number:
        /// kept here, never in the machine's state.
        tokens: BTreeMap<u64, (String, String)>,
        /// The number of the newest web view (Shell::generation).
        generation: u64,
        /// The web view's failures, and what to do about the next one.
        mender: mend::Mender,
        last: Option<Poll>,
        dot: Option<Dot>,
        quit: bool,
        /// Update now (crate::update): what the page is told.
        told: update::Told,
        /// "Install after today's vote", pressed then, for the vote of
        /// that day (crate::update::vote_day).
        after_vote: Option<(Instant, u64)>,
        /// The install under way is a Go back: its failure is drawn under
        /// Go back (update::Told::back_error).
        going_back: bool,
    }

    /// Install and Go back's checks (crate::update::Checks) for this app:
    /// 6529's keys built into this release, and this release.
    fn checks<'a>(setup: &'a Setup, app_dir: &'a std::path::Path, install: &'a str) -> update::Checks<'a> {
        update::Checks {
            data_dir: &setup.data_dir,
            app_dir,
            install,
            trust: releases::TRUSTED,
            current: validator_app::RELEASE,
            log: &log,
        }
    }

    /// Install: the validator's checked download, checked again on the
    /// app's own copy, then the system's install (crate::update). `status`:
    /// the validator's last answer, whose newest release it must be.
    /// `opened` tells the page an installer's window is open. `Ok` with the
    /// log's words and whether the app quits for the new one.
    #[cfg(windows)]
    fn install(setup: &Setup, status: Option<&Value>, opened: &dyn Fn()) -> Result<(String, update::After), String> {
        let app_dir = sys::app_dir();
        let (ready, file, _) = checks(setup, &app_dir, "windows").download(status, today())?;
        let own = update::own_dir(&app_dir);
        // The way back: the installer of the release running now, when
        // this app installed it (crate::update::keep_way_back).
        match update::keep_way_back(&app_dir, &ready) {
            Ok(v) => log(&format!("update: the way back to {v} is kept")),
            Err(why) => log(&format!("update: no way back to {}: {why}", ready.from)),
        }
        let src = update::ready_dir(&setup.data_dir).join(&file.name);
        let copy = update::copy_checked(&src, &own.join("new"), &file.name, file.size, &file.sha256)?;
        let signer = sys::authenticode_signer(&copy)?;
        if signer != update::SIGNER {
            return Err(format!("The installer is signed by {signer}, not {}, so it wasn't opened.", update::SIGNER));
        }
        // This installer is the way back at the next update, once the
        // validator runs its release (crate::update::promote_installed).
        if let Err(e) = update::stage_installed(&app_dir, &ready.version, &file.name, &file.sha256, &copy) {
            log(&format!("update: {}'s installer isn't kept for the next update: {e}", ready.version));
        }
        let end = run_installer(&copy, opened, update::Press::Install)?;
        Ok((format!("{} of {}, signed by {signer}: {end:?}", file.name, ready.version), update::After::of(end)))
    }

    /// Opens a checked installer and waits for it (the .msi in it closes
    /// this app when it installs).
    #[cfg(windows)]
    fn run_installer(
        copy: &std::path::Path,
        opened: &dyn Fn(),
        press: update::Press,
    ) -> Result<update::SetupEnd, String> {
        let installer = sys::open_installer(copy)?;
        log(&format!("update: opened {}", copy.display()));
        opened();
        let code = installer.wait();
        log(&format!("update: the installer ended with code {code}"));
        sys::installer_result(code, press)
    }

    #[cfg(target_os = "macos")]
    fn install(setup: &Setup, status: Option<&Value>, _opened: &dyn Fn()) -> Result<(String, update::After), String> {
        let app_dir = sys::app_dir();
        let (ready, file, wanted) = checks(setup, &app_dir, "mac").download(status, today())?;
        let own = update::own_dir(&app_dir);
        let src = update::ready_dir(&setup.data_dir).join(&file.name);
        let dmg = update::copy_download(&src, &own, &file)?;
        update::SWAPPING.store(true, Ordering::SeqCst);
        let r = sys::install_dmg(setup, &dmg, &ready.from, &wanted, sys::By::App);
        // Kept when the image went to Finder, which mounts it after this.
        update::end_download(&own, &r);
        let r = r.map_err(|e| e.words);
        let done = r.map(|s| (format!("{} of {}: {}", file.name, ready.version, s.words), update::After::Quit));
        if done.is_err() {
            update::SWAPPING.store(false, Ordering::SeqCst);
        }
        done
    }

    /// Go back: the release kept from before the update (crate::update),
    /// only while 6529's signed list, verified here, still allows it
    /// (crate::list). On Windows the kept installer must be the list's file
    /// of that release, and the validator's record must name it too.
    #[cfg(windows)]
    fn go_back(setup: &Setup, status: Option<&Value>, opened: &dyn Fn()) -> Result<(String, update::After), String> {
        // Across a version drop, Windows installs no older release over a
        // newer one: the automatic updater goes back, at its next run, asked
        // through the validator with this app's admin token.
        if let Some(to) = update::by_updater(status) {
            let at =
                api::Api::from_data_dir(&setup.data_dir).and_then(|a| a.ask_back(&to)).map_err(|m| m.to_string())?;
            return Ok((format!("asked the updater to go back to {to} (at {at})"), update::After::Asked));
        }
        let app_dir = sys::app_dir();
        let k = update::kept(&app_dir).ok_or("No earlier release is kept on this computer.")?;
        go_back_allowed(&k.version, status)?;
        let file = checks(setup, &app_dir, "windows").way_back(&k, today())?.ok_or(
            "6529's release list names no installer of the release before for this computer, so nothing changed.",
        )?;
        let own = update::own_dir(&app_dir);
        let src = own.join("previous").join(&k.name);
        let copy = update::copy_checked(&src, &own.join("new"), &k.name, file.size, &file.sha256)?;
        let signer = sys::authenticode_signer(&copy)?;
        if signer != update::SIGNER {
            return Err(format!(
                "The kept installer is signed by {signer}, not {}, so it wasn't opened.",
                update::SIGNER
            ));
        }
        let end = run_installer(&copy, opened, update::Press::GoBack)?;
        Ok((format!("{} of {} to go back: {end:?}", k.name, k.version), update::After::of(end)))
    }

    #[cfg(target_os = "macos")]
    fn go_back(setup: &Setup, status: Option<&Value>, _opened: &dyn Fn()) -> Result<(String, update::After), String> {
        let app_dir = sys::app_dir();
        // A Go back cut short leaves the kept app where it moved it: the
        // repair comes before the record is read (sys::kept_for_going_back).
        let (mended, k) = sys::kept_for_going_back()?;
        if let Some(m) = mended {
            log(&format!("update: {m}"));
        }
        let k = k.ok_or("No earlier release is kept on this computer.")?;
        go_back_allowed(&k.version, status)?;
        checks(setup, &app_dir, "mac").way_back(&k, today())?;
        update::SWAPPING.store(true, Ordering::SeqCst);
        // The kept app must be that release, as its own validator says, not
        // only by the record beside it.
        let r = sys::rollback_mac(setup, None, Some(k.version.as_str()), sys::By::App)
            .map(|s| (format!("went back: {}", s.words), update::After::Quit))
            .map_err(|e| e.words);
        if r.is_err() {
            update::SWAPPING.store(false, Ordering::SeqCst);
        }
        r
    }

    /// Go back only as the validator allows (crate::update::may_go_back).
    /// Debug builds only: `VALIDATOR_APP_QA_GO_BACK=VERSION` stands in for a
    /// validator too old to say (packaging/QA-desktop.md).
    fn go_back_allowed(version: &str, status: Option<&Value>) -> Result<(), String> {
        let allowed = update::may_go_back(version, status);
        #[cfg(debug_assertions)]
        if allowed.is_err() && std::env::var("VALIDATOR_APP_QA_GO_BACK").ok().as_deref() == Some(version) {
            log(&format!("QA: going back to {version} as VALIDATOR_APP_QA_GO_BACK says"));
            return Ok(());
        }
        allowed
    }

    /// Today, as the release list's rules count days: Unix days, UTC.
    fn today() -> u32 {
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        u32::try_from(secs / 86_400).unwrap_or(u32::MAX)
    }

    fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn now_ms() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
    }

    /// This copy's log (crate::applog), from any thread.
    static LOG: Mutex<Option<applog::Log>> = Mutex::new(None);

    /// A line in the app's log (`app.log` in its folder), for support.
    fn log(line: &str) {
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        lock(&LOG).get_or_insert_with(|| applog::Log::new(sys::app_dir(), std::process::id())).write(secs, line);
    }

    /// Before the app exits: the count of a line that repeated.
    fn flush_log() {
        if let Some(l) = lock(&LOG).as_mut() {
            l.flush();
        }
    }

    /// The web view this computer has, for the first line of the log.
    fn engine() -> String {
        let name = if cfg!(windows) { "WebView2" } else { "WebKit" };
        match wry::webview_version() {
            Ok(v) => format!("{name} {v}"),
            Err(e) => format!("no {name} ({e})"),
        }
    }

    pub fn main() {
        // The executable path may not be valid UTF-8 on Linux.
        let Ok(raw) = std::env::args_os().skip(1).map(std::ffi::OsString::into_string).collect::<Result<Vec<_>, _>>()
        else {
            eprintln!("validator-app: a command argument is not valid UTF-8");
            std::process::exit(2);
        };
        let program = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
        #[cfg(feature = "test-feed")]
        log(validator_app::TEST_FEED_MARK);
        log(&applog::start_line(validator_app::RELEASE, std::process::id(), &program, &raw, &engine()));
        // The updater's run of this program (macOS): no window, no menu-bar
        // icon, no one-app check; one line for the updater, then exit.
        #[cfg(target_os = "macos")]
        if let Some(parsed) = validator_app::parse_headless(&raw) {
            let (line, code) = match parsed {
                Err(why) => update::usage_ended(&why),
                Ok((job, args)) => update::ended(&sys::headless(&job, &sys::setup(&args))),
            };
            log(&format!("updater: {line}"));
            flush_log();
            println!("{line}");
            std::process::exit(code.into());
        }
        let args = match validator_app::parse_args(&raw) {
            Ok(a) => a,
            Err(e) => {
                log(&format!("exit: {e}"));
                return;
            }
        };
        let setup = sys::setup(&args);
        let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
        let proxy = event_loop.create_proxy();
        let shower = proxy.clone();
        let checked = sys::single_instance(args.background, move |answer| {
            let event = match answer {
                instance::Answer::Show | instance::Answer::Stay => UserEvent::Show,
                instance::Answer::HandOver => UserEvent::HandOver,
                instance::Answer::QuitForUpdate => UserEvent::QuitForUpdate,
                instance::Answer::QuitForNewer => UserEvent::QuitForNewer,
                instance::Answer::Ignore => return,
            };
            let _ = shower.send_event(event);
        });
        log(&checked.line);
        let instance = match checked.held {
            Some(held) => held,
            // macOS: the other copy didn't answer, didn't quit, or can't
            // hand over. After the notice, this copy runs if the other has
            // ended meanwhile, and exits if not.
            None => {
                let Some((first, rest)) = checked.notice else { return };
                flush_log();
                sys::show_notice(first, rest);
                match checked.again.map(|again| again()) {
                    Some(Ok((held, line))) => {
                        log(&line);
                        held
                    }
                    Some(Err(line)) => {
                        log(&line);
                        return;
                    }
                    None => return,
                }
            }
        };
        // macOS: the first copy runs from the app's update folder, the copy
        // an update keeps for going back, which the Dock can still open. It
        // says so (not in the background), and quits for the app in
        // Applications, which opens once it has. With no app there, or when
        // nothing could be started to open it, it runs on, and its window
        // says what to do (instance::Place::Kept).
        #[cfg(target_os = "macos")]
        if let Some(app) = sys::app_instead() {
            if !args.background {
                let (first, rest) = instance::KEPT_COPY;
                flush_log();
                sys::show_notice(first, rest);
            }
            match sys::open_after_quit(&app, args.background) {
                Ok(opens) => {
                    log(&format!(
                        "exit: this copy runs from the app's update folder, so {} opens instead: {opens}",
                        app.display()
                    ));
                    instance.let_go();
                    flush_log();
                    return;
                }
                Err(e) => log(&format!(
                    "start: this copy runs from the app's update folder, and {} couldn't be opened ({e}), so it \
                     runs on",
                    app.display()
                )),
            }
        }
        #[cfg(target_os = "macos")]
        let event_loop = {
            use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
            let mut event_loop = event_loop;
            if args.background {
                event_loop.set_activation_policy(ActivationPolicy::Accessory);
            }
            event_loop
        };
        let p = proxy.clone();
        MenuEvent::set_event_handler(Some(move |e| {
            let _ = p.send_event(UserEvent::Menu(e));
        }));
        let p = proxy.clone();
        TrayIconEvent::set_event_handler(Some(move |e| {
            let _ = p.send_event(UserEvent::Tray(e));
        }));
        first_run(&args);
        qa_menu(&proxy);
        let visible = Arc::new(AtomicBool::new(!args.background));
        let poke = start_poller(setup.clone(), proxy.clone(), visible.clone());
        let mut app = App {
            instance,
            items: Items {
                status: MenuItem::new("Looking for the validator", false, None),
                open: MenuItem::new("Open 6529 Validator", true, None),
                browser: MenuItem::new("Open in your browser", false, None),
                log: MenuItem::new("Show the log", true, None),
                report: MenuItem::new("Report a problem", true, None),
                pause: MenuItem::new("Pause signing", false, None),
                service: MenuItem::new("Stop the validator service", false, None),
                login: CheckMenuItem::new("Start at login", true, sys::autostart_enabled(), None),
                quit: MenuItem::new(state::quit_label(Service::Unknown), true, None),
                #[cfg(target_os = "macos")]
                update: MenuItem::new("Quit for an update", true, None),
            },
            web_context: WebContext::new(Some(sys::app_dir().join("WebView"))),
            screen: Arc::new(Mutex::new(Screen::Starting)),
            ctx: Arc::new(Mutex::new(Ctx {
                installed_for: sys::installed_for(),
                // the holder's Light or Dark, as the page last said it
                theme: settings::load(&sys::app_dir()).theme.as_deref().and_then(validator_app::pages::Theme::parse),
                ..Ctx::new(setup.os, setup.data_dir.join("logs").display().to_string())
            })),
            facts: Arc::new(Mutex::new(report::Facts {
                app_release: validator_app::RELEASE.to_string(),
                os: sys::os_version(),
                ..report::Facts::default()
            })),
            who: report::Who::here(),
            screen_count: 0,
            base: Arc::new(Mutex::new(None)),
            win: win::State::new(sys::app_dir().join(page::BACKGROUND_TOLD).exists()),
            wcfg: win::Cfg::default(),
            clock0: Instant::now(),
            saves: saves::Saves::default(),
            queue: VecDeque::new(),
            tokens: BTreeMap::new(),
            generation: 0,
            mender: mend::Mender::default(),
            last: None,
            dot: None,
            quit: false,
            told: update::Told {
                previous: update::kept(&sys::app_dir()).map(|k| k.version),
                ..update::Told::default()
            },
            after_vote: None,
            going_back: false,
            tray: None,
            #[cfg(target_os = "macos")]
            menu_bar: None,
            shell: None,
            args,
            setup,
            proxy,
            poke,
            visible,
        };
        event_loop.run(move |event, target, control_flow| {
            *control_flow = ControlFlow::Wait;
            match event {
                Event::NewEvents(StartCause::Init) => {
                    app.make_tray();
                    sys::quiet_helper_windows().iter().for_each(|l| log(l));
                    if !app.args.background {
                        app.feed(target, win::Event::Show(Why::Start));
                    }
                }
                #[cfg(target_os = "macos")]
                Event::Reopen { .. } => app.feed(target, win::Event::Show(Why::Dock)),
                Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                    app.feed(target, win::Event::CloseButton)
                }
                Event::UserEvent(e) => app.on_event(e, target),
                // Quit app, from the menu or (macOS) the app menu.
                Event::LoopDestroyed => {
                    app.instance.let_go();
                    if app.shell.take().is_some() {
                        log(&applog::window_line(applog::Window::Closed, Why::Quit));
                    }
                    log(if app.quit { "exit: Quit app in the menu" } else { "exit: the app quit" });
                    flush_log();
                }
                _ => {}
            }
            if app.quit {
                // First, so a copy that is slow to end holds up no other.
                app.instance.let_go();
                if app.shell.take().is_some() {
                    log(&applog::window_line(applog::Window::Closed, Why::Quit));
                }
                app.tray = None;
                *control_flow = ControlFlow::Exit;
            }
        });
    }

    /// The first run of an installed app turns Start at login on, once;
    /// later runs keep the holder's choice and only follow the app's path.
    fn first_run(args: &Args) {
        if !sys::installed(args) {
            return;
        }
        let dir = sys::app_dir();
        let mut s = settings::load(&dir);
        if s.autostart_set_once {
            sys::refresh_autostart();
            return;
        }
        match sys::set_autostart(true) {
            Ok(()) => {
                s.autostart_set_once = true;
                if let Err(e) = settings::save(&dir, &s) {
                    log(&format!("settings: {e}"));
                }
            }
            Err(e) => log(&format!("start at login: {e}")),
        }
    }

    /// Looks at the service and the node every few seconds (more often with
    /// the window open), and at once when poked.
    fn start_poller(setup: Setup, proxy: EventLoopProxy<UserEvent>, visible: Arc<AtomicBool>) -> mpsc::Sender<()> {
        let (tx, rx) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            let prepared = match sys::prepare(&setup) {
                // The window's machine logs the words with the Failed
                // screen; what the words leave out goes in the log first.
                Err(e) => {
                    if let Some(line) = &e.log {
                        log(line);
                    }
                    let _ = proxy.send_event(UserEvent::PrepareFailed(e.words));
                    false
                }
                Ok(lines) => {
                    // macOS: what it restarted.
                    lines.iter().for_each(|l| log(l));
                    true
                }
            };
            // macOS: the updater's LaunchAgent beside the validator's, set
            // up at the first look and looked after while the app runs; a
            // look that failed is tried again a minute on, and the page says
            // why meanwhile (rc.26).
            #[cfg(target_os = "macos")]
            let (mut updater, began) = (update::UpdaterLook::default(), Instant::now());
            // The validator's last word that the updater hasn't run for an
            // hour (update::node_says_updater_silent), from the poll before.
            #[cfg(target_os = "macos")]
            let mut silent = false;
            #[cfg(not(target_os = "macos"))]
            let _ = prepared;
            #[cfg(target_os = "macos")]
            let mut revive = control::Revive::default();
            #[cfg(target_os = "macos")]
            let mut older = control::OldService::default();
            // This Windows user's proxy, for the service to offer for Tor
            // (rc.13): the service can't read the user's settings.
            #[cfg(windows)]
            let mut proxy_word = api::ProxyWord::default();
            // 6529's list as the validator's copy changes, so the app's
            // floor follows it between presses (validator_app::list).
            let mut follow = validator_app::list::Follow::default();
            loop {
                let taken = Instant::now();
                #[cfg(target_os = "macos")]
                if prepared && updater.due(began.elapsed().as_secs()) {
                    let set = sys::prepare_updater(&setup, silent, &updater);
                    if let Some(line) = updater.looked(began.elapsed().as_secs(), set) {
                        log(&line);
                    }
                }
                follow.look(&setup.data_dir, &sys::app_dir(), releases::TRUSTED, &log);
                let service = qa_service(sys::service_state(&setup));
                // The user's own LaunchAgent loaded and not running, or not
                // loaded (macOS; B150, B155).
                // Not while Update now or the updater swaps the app: the
                // agent stays stopped until the new app is in place.
                // No swap begins while it does (update::SwapMark::shared).
                #[cfg(target_os = "macos")]
                if let Some(_no_swap) = update::SwapMark::shared(&sys::app_dir()) {
                    if !update::SWAPPING.load(Ordering::SeqCst) {
                        if let Some(line) = sys::revive(&setup, service, &mut revive) {
                            log(&line);
                        }
                    }
                }
                let progress = progress::read(&setup.data_dir);
                let file = api::read_api_file(&setup.data_dir);
                let run = file.as_ref().ok().map(page::run_mark);
                #[cfg(windows)]
                proxy_word.run(file.as_ref().ok().map(|f| f.token.as_str()));
                #[cfg(target_os = "macos")]
                let api_pid = file.as_ref().ok().and_then(|f| f.pid);
                // The page must show it is this install's validator before
                // the token goes to it (B130).
                let checked = file
                    .and_then(|f| api::Api::new(&f.url, &f.token))
                    .map(|a| a.with_timeout(Duration::from_secs(5)))
                    .and_then(|a| a.check_identity().map(|()| a));
                let mut chain_days = None;
                let (status, miss) = match checked {
                    Ok(a) => {
                        #[cfg(windows)]
                        {
                            let server = sys::user_proxy_server();
                            let now = Instant::now();
                            if proxy_word.due(&server, now) {
                                // An older validator refuses it, a busy one
                                // may not answer: again in a minute, quietly.
                                match a.system_proxy(server.as_deref()) {
                                    Ok(()) => proxy_word.sent(server, now),
                                    Err(_) => proxy_word.failed(now),
                                }
                            }
                        }
                        match a.status() {
                            Ok(v) => {
                                chain_days = a.chain_days();
                                (Some(v), None)
                            }
                            Err(m) => (None, Some(m)),
                        }
                    }
                    Err(m) => (None, Some(m)),
                };
                // The validator of another release than this app (B156):
                // the page's own word, or, from a validator too old to say
                // who it is (no identity answer before rc.8), this agent's
                // process at the address it wrote down.
                #[cfg(target_os = "macos")]
                {
                    // Kept for the next look at the updater's agent; a
                    // validator that doesn't answer says nothing of it.
                    if let Some(v) = &status {
                        silent = update::node_says_updater_silent(v);
                    }
                    let running = status.as_ref().and_then(|v| v.get("release")).and_then(Value::as_str);
                    let other = match (running, &miss) {
                        (Some(r), _) => Some(r != validator_app::RELEASE),
                        (None, Some(api::Miss::NotTheValidator(_))) => sys::agent_runs(&setup, api_pid).then_some(true),
                        _ => None,
                    };
                    // Looked at again: the look at the validator takes a few
                    // seconds, in which a swap can begin.
                    if let Some(_no_swap) = update::SwapMark::shared(&sys::app_dir()) {
                        if !update::SWAPPING.load(Ordering::SeqCst) {
                            if let Some(line) = sys::restart_older(&setup, service, other, running, &mut older) {
                                log(&line);
                            }
                        }
                    }
                }
                if proxy
                    .send_event(UserEvent::Poll(Box::new(Poll {
                        taken,
                        service,
                        status,
                        miss,
                        run,
                        progress,
                        chain_days,
                        #[cfg(target_os = "macos")]
                        updater: updater.failed.clone(),
                        #[cfg(not(target_os = "macos"))]
                        updater: None,
                    })))
                    .is_err()
                {
                    return;
                }
                let wait = if visible.load(Ordering::Relaxed) { 4 } else { 20 };
                match rx.recv_timeout(Duration::from_secs(wait)) {
                    Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => {
                        // Coalesce a burst of pokes.
                        while rx.try_recv().is_ok() {}
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                }
            }
        });
        tx
    }

    /// Debug builds only: `VALIDATOR_APP_QA_SERVICE` stands in for the
    /// service manager's answer (running, stopped, down, missing,
    /// changing), so each screen can be looked at on a machine without the
    /// service (packaging/QA-desktop.md). Release builds read the real one.
    #[cfg(debug_assertions)]
    fn qa_service(real: Service) -> Service {
        match std::env::var("VALIDATOR_APP_QA_SERVICE").as_deref() {
            Ok("running") => Service::Running,
            Ok("stopped") => Service::Stopped,
            Ok("down") => Service::Down,
            Ok("missing") => Service::Missing,
            Ok("changing") => Service::Changing,
            Ok("stopping") => Service::Stopping,
            _ => real,
        }
    }

    #[cfg(not(debug_assertions))]
    fn qa_service(real: Service) -> Service {
        real
    }

    /// Debug builds only: with `VALIDATOR_APP_QA_MENU=FILE`, a word written
    /// to FILE (`open`, `log`, `report`, `quit`) acts as a click on that
    /// menu item (`start`, `stop`, `restart`, `pause`: on that button of the
    /// window's screens; Update now's words: as the page sends them), so a test reaches the menu's own code without knowing
    /// the order of its items (tests/helper_windows.rs). The app removes
    /// the file once it has read it.
    #[cfg(debug_assertions)]
    fn qa_menu(proxy: &EventLoopProxy<UserEvent>) {
        let Some(file) = std::env::var_os("VALIDATOR_APP_QA_MENU") else { return };
        let proxy = proxy.clone();
        std::thread::spawn(move || loop {
            if let Ok(word) = std::fs::read_to_string(&file) {
                let _ = std::fs::remove_file(&file);
                if proxy.send_event(UserEvent::QaMenu(word.trim().to_string())).is_err() {
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        });
    }

    #[cfg(not(debug_assertions))]
    fn qa_menu(_proxy: &EventLoopProxy<UserEvent>) {}

    /// A link for the default browser. Debug builds only: with
    /// `VALIDATOR_APP_QA_OPEN=FILE` the link is written to FILE instead, so
    /// a test can follow "Sign in your browser" on a machine whose browser
    /// it must not drive (packaging/QA-desktop.md).
    #[cfg(debug_assertions)]
    fn open_external(url: &str) {
        if let Some(f) = std::env::var_os("VALIDATOR_APP_QA_OPEN") {
            use std::io::Write as _;
            if let Ok(mut out) = std::fs::OpenOptions::new().create(true).append(true).open(f) {
                let _ = writeln!(out, "{url}");
            }
            return;
        }
        sys::open_external(url);
    }

    #[cfg(not(debug_assertions))]
    fn open_external(url: &str) {
        sys::open_external(url);
    }

    /// Debug builds only: with `VALIDATOR_APP_QA_DOWNLOADS=DIR` the page's
    /// saves go to DIR instead of Downloads, so a test Mac, where the first
    /// save to Downloads waits for macOS's permission prompt and nobody can
    /// answer it, can check the rest (packaging/QA-desktop.md).
    #[cfg(debug_assertions)]
    fn qa_downloads(path: &mut std::path::PathBuf) {
        if let (Some(dir), Some(name)) = (std::env::var_os("VALIDATOR_APP_QA_DOWNLOADS"), path.file_name()) {
            *path = std::path::PathBuf::from(dir).join(name);
        }
    }

    #[cfg(not(debug_assertions))]
    fn qa_downloads(_path: &mut std::path::PathBuf) {}

    fn tray_image(dot: Dot) -> Option<tray_icon::Icon> {
        let img = icon::with_dot(icon::size_for(sys::small_icon_px()), dot).ok()?;
        tray_icon::Icon::from_rgba(img.rgba, img.size, img.size).ok()
    }

    fn window_icon() -> Option<tao::window::Icon> {
        let img = icon::logo(64).ok()?;
        tao::window::Icon::from_rgba(img.rgba, img.size, img.size).ok()
    }

    fn respond(status: u16, mime: &str, body: Vec<u8>) -> http::Response<Cow<'static, [u8]>> {
        http::Response::builder()
            .status(status)
            .header("Content-Type", mime)
            .header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'",
            )
            .header("Cache-Control", "no-store")
            .body(Cow::Owned(body))
            .unwrap_or_else(|_| http::Response::new(Cow::Borrowed(&b""[..])))
    }

    /// Whether the web view may go to `url`: the app's screens and the
    /// page's own origin. Anything else opens in the default browser.
    fn allowed(url: &str, base: &Mutex<Option<String>>) -> bool {
        if pages::is_app_url(url) || url == "about:blank" {
            return true;
        }
        if let Some(b) = lock(base).as_deref() {
            if url == b || url.starts_with(&format!("{b}/")) || url.starts_with(&format!("blob:{b}/")) {
                return true;
            }
        }
        open_external(url);
        false
    }

    impl App {
        fn make_tray(&mut self) {
            let menu = Menu::new();
            let sep = PredefinedMenuItem::separator;
            let i = &self.items;
            let added = menu.append_items(&[
                &i.status,
                &sep(),
                &i.open,
                &i.browser,
                &i.log,
                &i.report,
                &sep(),
                &i.pause,
                &i.service,
                &sep(),
                &i.login,
                &i.quit,
            ]);
            if let Err(e) = added {
                log(&format!("menu: {e}"));
            }
            #[cfg(target_os = "macos")]
            if let Err(e) = menu.append(&i.update) {
                log(&format!("menu: {e}"));
            }
            #[cfg(target_os = "macos")]
            {
                self.menu_bar = app_menu(&self.items.browser, &self.items.update);
                if self.menu_bar.is_none() {
                    log("menu: the app and Edit menus could not be made");
                }
            }
            let mut b = TrayIconBuilder::new().with_menu(Box::new(menu)).with_tooltip(NAME);
            if let Some(img) = tray_image(Dot::Waiting) {
                b = b.with_icon(img);
            }
            // Windows: a left click opens the window, a right click the menu.
            #[cfg(windows)]
            {
                b = b.with_menu_on_left_click(false);
            }
            match b.build() {
                Ok(t) => self.tray = Some(t),
                Err(e) => log(&format!("tray: {e}")),
            }
        }

        /// Runs `e` through the window's machine (crate::sm::window), and
        /// every event its effects give after it, in order.
        fn feed(&mut self, target: &EventLoopWindowTarget<UserEvent>, e: win::Event) {
            self.queue.push_back(e);
            while let Some(e) = self.queue.pop_front() {
                let now = self.mono();
                let (s, fx) = win::step(&self.wcfg, std::mem::replace(&mut self.win, win::State::new(false)), e, now);
                self.win = s;
                // The screens' "still doing" note, before a screen loads.
                {
                    let job = self.win.job.as_ref();
                    let mut c = lock(&self.ctx);
                    c.busy = job.map(|r| r.job.doing());
                    c.checking = job.filter(|r| r.checking).map(|r| r.job.checking());
                }
                for f in fx {
                    self.perform(target, f);
                }
            }
            let v = win::view(&self.wcfg, &self.win, self.mono());
            let i = &self.items;
            i.pause.set_text(v.menu.pause_text);
            i.pause.set_enabled(v.menu.pause_enabled);
            i.service.set_text(v.menu.service_text);
            i.service.set_enabled(v.menu.service_enabled);
            i.browser.set_enabled(v.menu.browser_enabled);
            let mut c = lock(&self.ctx);
            c.busy = v.busy;
            c.page_down = v.page_down;
            c.checking = v.checking;
        }

        /// The machine's clock: milliseconds since the app started.
        fn mono(&self) -> u64 {
            self.clock0.elapsed().as_millis() as u64
        }

        /// Does what the machine says.
        fn perform(&mut self, target: &EventLoopWindowTarget<UserEvent>, f: win::Effect) {
            match f {
                win::Effect::OpenWindow(why) => self.open_window(target, why),
                win::Effect::CloseWindow(why) => self.close_window(target, why),
                win::Effect::ShowScreen(screen) => self.show_screen(screen),
                win::Effect::Mint(seq) => self.mint(seq),
                win::Effect::LoadPage(seq, path) => self.load_page(seq, &path),
                win::Effect::RunJob(id, job) => self.run_job(id, job),
                win::Effect::Poke => {
                    let _ = self.poke.send(());
                }
                win::Effect::ResetMender => self.mender.reset(),
                win::Effect::TellBackground => {
                    // The mark first: a notice that can't be marked is not
                    // shown, so it never comes at every close (rc.10).
                    if page::tell_background(Why::CloseButton, false, &sys::app_dir().join(page::BACKGROUND_TOLD)) {
                        log("window: the first close, the notice that the validator runs in the background");
                        let (first, rest) = page::background_words(self.setup.os);
                        sys::show_notice(first, rest);
                    }
                }
                win::Effect::OpenInBrowser => self.open_in_browser(),
                win::Effect::NoPage => self.no_page(),
                win::Effect::Rebuild => self.rebuild(target),
                win::Effect::Log(line) => log(&line),
                win::Effect::Illegal(from, event) => log(&format!("window: no rule for {event} in {from}")),
                win::Effect::Quit => self.quit = true,
            }
        }

        /// macOS: the app brought to the front as the active one, so the
        /// keys and the menu bar's shortcuts reach it; the log's menu line
        /// now and again two seconds on.
        #[cfg(target_os = "macos")]
        fn activate_and_check(&self) {
            activate_app();
            if let Some((menus, active)) = menu_state() {
                log(&applog::menu_line(menus, active, false));
            }
            let proxy = self.proxy.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(2));
                let _ = proxy.send_event(UserEvent::MenuCheck);
            });
        }

        /// Shows the window, for `why`: the open one again, or a new one,
        /// built hidden and shown only once its web view is there, so it is
        /// never an empty frame.
        fn open_window(&mut self, target: &EventLoopWindowTarget<UserEvent>, why: Why) {
            if let Some(s) = &self.shell {
                s.window.set_visible(true);
                s.window.set_minimized(false);
                s.window.set_focus();
                #[cfg(target_os = "macos")]
                self.activate_and_check();
                log(&applog::window_line(applog::Window::Forward, why));
                return;
            }
            #[cfg(windows)]
            if !sys::webview_available() {
                log(&applog::window_not_opened(why, "WebView2 is missing"));
                match sys::ask_no_webview() {
                    sys::NoWebView::Install => sys::open_external(sys::WEBVIEW2_DOWNLOAD),
                    sys::NoWebView::Browser => sys::open_in_browser(&self.setup),
                    sys::NoWebView::Cancel => {}
                }
                return;
            }
            dock_icon(target, true);
            // 1180 by 820, or nine tenths of a smaller screen (a 1366 by 768
            // laptop), never under the page's narrowest layout.
            let (mut w, mut h) = (1180.0_f64, 820.0_f64);
            if let Some(m) = target.primary_monitor() {
                let screen = m.size().to_logical::<f64>(m.scale_factor());
                w = w.min(screen.width * 0.9).max(720.0);
                h = h.min(screen.height * 0.9).max(540.0);
            }
            let window = WindowBuilder::new()
                .with_title(NAME)
                .with_inner_size(LogicalSize::new(w, h))
                .with_min_inner_size(LogicalSize::new(720.0, 540.0))
                .with_window_icon(window_icon())
                .with_visible(false)
                .build(target);
            let window = match window {
                Ok(w) => w,
                Err(e) => {
                    log(&applog::window_not_opened(why, &format!("no window: {e}")));
                    dock_icon(target, false);
                    return;
                }
            };
            #[cfg(windows)]
            {
                use tao::platform::windows::WindowExtWindows;
                let big = icon::logo(64).ok().and_then(|i| tao::window::Icon::from_rgba(i.rgba, i.size, i.size).ok());
                window.set_taskbar_icon(big);
            }
            match self.new_webview(&window) {
                Ok(webview) => {
                    window.set_visible(true);
                    window.set_focus();
                    // macOS: the menu bar set once more now the app is a
                    // regular app again, so its shortcuts (Cmd+Q, Cmd+W,
                    // Cmd+C) reach it, and the app brought to the front.
                    #[cfg(target_os = "macos")]
                    {
                        if let Some(bar) = &self.menu_bar {
                            bar.init_for_nsapp();
                        }
                        self.activate_and_check();
                    }
                    self.shell = Some(Shell { webview, window, generation: self.generation });
                    self.apply_theme();
                    self.visible.store(true, Ordering::Relaxed);
                    log(&applog::window_line(applog::Window::Opened, why));
                    self.queue.push_back(win::Event::Opened(self.generation));
                }
                Err(e) => {
                    drop(window);
                    log(&applog::window_not_opened(why, &format!("the web view could not be built: {e}")));
                    dock_icon(target, false);
                    self.queue.push_back(win::Event::NotOpened);
                }
            }
        }

        /// A new web view for `window`, on the screen the window should
        /// show first (the page signs in after). Its failures come back as
        /// `PageFailed` with its generation.
        fn new_webview(&mut self, window: &Window) -> wry::Result<WebView> {
            *lock(&self.screen) = win::first_screen(&self.wcfg, &self.win, self.mono());
            self.generation += 1;
            let webview = self.build_webview(window)?;
            #[cfg(windows)]
            {
                let (proxy, generation) = (self.proxy.clone(), self.generation);
                let watched = sys::watch_webview(&webview, move |f| {
                    let _ = proxy.send_event(UserEvent::PageFailed(generation, f));
                });
                if let Err(e) = watched {
                    log(&format!(
                        "page: WebView2's failures cannot be watched ({e}); a load that fails still mends it"
                    ));
                }
            }
            Ok(webview)
        }

        fn build_webview(&mut self, window: &Window) -> wry::Result<WebView> {
            let screen = self.screen.clone();
            let ctx = self.ctx.clone();
            let facts = self.facts.clone();
            let logs = self.setup.data_dir.join("logs");
            let ipc = self.proxy.clone();
            let ipc_base = self.base.clone();
            let base = self.base.clone();
            let saves = self.base.clone();
            let (started, finished, generation) = (self.proxy.clone(), self.proxy.clone(), self.generation);
            let builder = WebViewBuilder::new_with_web_context(&mut self.web_context)
                .with_incognito(true)
                .with_background_color((13, 13, 15, 255))
                // The Log view's reads go to a thread of their own: the
                // window's thread only draws.
                .with_asynchronous_custom_protocol(pages::SCHEME.to_string(), move |_id, req, responder| {
                    let path = req.uri().path().to_string();
                    let query = req.uri().query().unwrap_or("").to_string();
                    if path.starts_with("/log/") {
                        let (facts, logs) = (facts.clone(), logs.clone());
                        std::thread::spawn(move || {
                            let mut f = lock(&facts).clone();
                            f.now_ms = now_ms();
                            let (mime, body) = log_answer(&path, &query, &logs, &f);
                            responder.respond(respond(200, mime, body.into_bytes()));
                        });
                        return;
                    }
                    if path == "/screen" || path == "/screen/live" {
                        let mut c = lock(&ctx).clone();
                        c.now_ms = now_ms();
                        let s = lock(&screen).clone();
                        let r = if path == "/screen/live" {
                            respond(200, "text/plain; charset=utf-8", pages::live(&s, &c).into_bytes())
                        } else {
                            respond(200, "text/html; charset=utf-8", pages::render(&s, &c).into_bytes())
                        };
                        return responder.respond(r);
                    }
                    responder.respond(match pages::asset(&path).or_else(|| logview::asset(&path)) {
                        Some((mime, bytes)) => respond(200, mime, bytes.to_vec()),
                        None => respond(404, "text/plain", b"not found".to_vec()),
                    })
                })
                .with_ipc_handler(move |req: http::Request<String>| {
                    let from = req.uri().to_string();
                    let word = req.body();
                    if may_say(&from, word, lock(&ipc_base).as_deref()) {
                        let _ = ipc.send_event(UserEvent::Ipc(word.clone()));
                    }
                })
                .with_navigation_handler(move |url| allowed(&url, &base))
                // A link the page opens in a new window ("Sign in your
                // browser", Help's links): the default browser.
                .with_new_window_req_handler(|url, _features| {
                    open_external(&url);
                    NewWindowResponse::Deny
                })
                // The page's own files only (grant.json for a signing
                // tool), into the Downloads folder the web view names,
                // never over a file already there. Without this handler
                // WKWebView drops the file (wry cancels the download).
                // Each save's end goes back to the page, to the press that
                // made it (crate::sm::saves): it says Saved only then.
                .with_download_started_handler(move |url, path| {
                    let allowed = page::may_save(&url, lock(&saves).as_deref());
                    if allowed {
                        qa_downloads(path);
                        *path = page::save_path(path);
                    }
                    let to = allowed.then(|| path.display().to_string());
                    let _ = started.send_event(UserEvent::SaveStarted(url, allowed, to, generation));
                    allowed
                })
                .with_download_completed_handler(move |url, path, ok| {
                    let to = path.map(|p| p.display().to_string());
                    let _ = finished.send_event(UserEvent::SaveEnded(url, ok, to));
                })
                .with_initialization_script(page::SAYS_SAVES_SCRIPT)
                .with_url(pages::screen_url(0));
            // macOS: WKWebView's page process ended (it then shows nothing).
            // The web view itself is fine and signs in again (crate::mend).
            #[cfg(target_os = "macos")]
            let builder = {
                use wry::WebViewBuilderExtDarwin;
                let (proxy, generation) = (self.proxy.clone(), self.generation);
                builder.with_on_web_content_process_terminate_handler(move || {
                    let f = mend::Failure { kind: mend::Kind::Page, detail: "WKWebView's web content process".into() };
                    let _ = proxy.send_event(UserEvent::PageFailed(generation, f));
                })
            };
            // Debug builds only: `VALIDATOR_APP_QA_DEVTOOLS=PORT` opens the
            // web view's DevTools port, so a test can drive the window
            // (packaging/QA-desktop.md). wry's own arguments are kept.
            #[cfg(all(windows, debug_assertions))]
            let builder = match std::env::var("VALIDATOR_APP_QA_DEVTOOLS").ok().and_then(|p| p.parse::<u16>().ok()) {
                Some(port) => {
                    use wry::WebViewBuilderExtWindows;
                    builder.with_additional_browser_args(format!(
                        "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --remote-debugging-port={port}"
                    ))
                }
                None => builder,
            };
            builder.build(window)
        }

        /// Closes the window, for `why` (the tray icon stays). The machine
        /// forgets what went with it.
        fn close_window(&mut self, target: &EventLoopWindowTarget<UserEvent>, why: Why) {
            let Some(gone) = self.shell.take() else { return };
            self.on_save(saves::Event::WebViewGone { generation: gone.generation });
            drop(gone);
            log(&applog::window_line(applog::Window::Closed, why));
            *lock(&self.base) = None;
            self.visible.store(false, Ordering::Relaxed);
            dock_icon(target, false);
        }

        /// The page's address: the web view's, while it shows the page.
        fn live_page_url(&self) -> Option<String> {
            if self.win.shown != win::Shown::Page {
                return None;
            }
            let live = self.shell.as_ref().and_then(|s| live_url(&s.webview));
            live.filter(|u| u.starts_with("http") && !pages::is_app_url(u))
        }

        /// The web view of `generation` failed (crate::mend): the mender
        /// decides, and the machine signs in again, builds a new web view,
        /// shows "The page stopped", or closes the window and asks.
        fn on_page_failed(&mut self, generation: u64, f: mend::Failure, target: &EventLoopWindowTarget<UserEvent>) {
            if self.shell.as_ref().map(|s| s.generation) != Some(generation) {
                return;
            }
            let mend = self.mender.decide(&f.kind, Instant::now());
            log(&mend::line(&f, mend));
            let live = self.live_page_url();
            self.feed(target, win::Event::PageFailed(mend, live));
        }

        /// A new web view in the same window, for one that failed. On macOS
        /// the same web view signs in again instead: WKWebView outlives its
        /// page's process, and wry cannot put a second web view in a window
        /// its first one filled (that one took the window's own view).
        fn rebuild(&mut self, target: &EventLoopWindowTarget<UserEvent>) {
            // macOS: the same web view; the machine draws into it again.
            #[cfg(target_os = "macos")]
            {
                let _ = target;
                self.queue.push_back(win::Event::Reused(self.generation));
            }
            #[cfg(windows)]
            {
                let Some(Shell { webview, window, generation }) = self.shell.take() else { return };
                sys::drop_webview(webview);
                self.on_save(saves::Event::WebViewGone { generation });
                let started = Instant::now();
                match self.new_webview(&window) {
                    Ok(webview) => {
                        self.shell = Some(Shell { webview, window, generation: self.generation });
                        self.apply_theme();
                        log(&format!("page: the new web view is ready ({} ms)", started.elapsed().as_millis()));
                        self.queue.push_back(win::Event::Opened(self.generation));
                    }
                    Err(e) => {
                        drop(window);
                        log(&format!("page: the new web view could not be built ({e}); the window closes"));
                        log(&applog::window_line(applog::Window::Closed, Why::PageFailed));
                        *lock(&self.base) = None;
                        self.visible.store(false, Ordering::Relaxed);
                        dock_icon(target, false);
                        self.queue.push_back(win::Event::NotOpened);
                    }
                }
            }
        }

        /// No web view to show the app's own screen in: the same question
        /// in a system dialog (Windows), so the holder is never left with
        /// an empty window or none. On macOS the menu-bar icon stays.
        fn no_page(&mut self) {
            #[cfg(windows)]
            {
                let choice = sys::ask_page_stopped();
                log(&format!("page: the dialog's answer: {choice:?}"));
                match choice {
                    sys::PageStopped::Reopen => {
                        let _ = self.proxy.send_event(UserEvent::Reopen);
                    }
                    sys::PageStopped::Browser => self.open_in_browser(),
                    sys::PageStopped::Cancel => {}
                }
            }
        }

        /// Open in your browser: a one-time link from the validator, for
        /// the default browser (`validator open`'s link).
        fn open_in_browser(&self) {
            let proxy = self.proxy.clone();
            let dir = self.setup.data_dir.clone();
            std::thread::spawn(move || {
                let r = api::Api::from_data_dir(&dir).and_then(|a| a.login_link());
                let _ = proxy.send_event(UserEvent::Browser(r));
            });
        }

        fn on_event(&mut self, e: UserEvent, target: &EventLoopWindowTarget<UserEvent>) {
            match e {
                UserEvent::Show => self.feed(target, win::Event::Show(Why::AnotherStart)),
                UserEvent::HandOver => {
                    // The socket's thread let the name go already: the
                    // later copy runs.
                    self.instance.let_go();
                    log(&instance::hand_over_line(sys::place()));
                    flush_log();
                    std::process::exit(0);
                }
                UserEvent::QuitForNewer => {
                    // The socket's thread let the name go already: the
                    // later copy runs.
                    self.instance.let_go();
                    log(instance::NEWER_QUIT_LINE);
                    flush_log();
                    std::process::exit(0);
                }
                // The updater's run of this program put a new release in
                // this app's place: it opens once this copy has ended, with
                // its window only if this one showed one.
                #[cfg(target_os = "macos")]
                UserEvent::QuitForUpdate => {
                    self.instance.let_go();
                    let shown = self.visible.load(Ordering::Relaxed);
                    log(&format!("update: the updater installed a new release; {}", sys::reopen_for_update(!shown)));
                    log("exit: for the new version, which opens by itself");
                    flush_log();
                    std::process::exit(0);
                }
                #[cfg(windows)]
                UserEvent::QuitForUpdate => {}
                UserEvent::Tray(TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }) => {
                    #[cfg(windows)]
                    self.feed(target, win::Event::Show(Why::TrayIcon));
                }
                UserEvent::Tray(_) => {}
                UserEvent::Menu(m) => self.on_menu(m, target),
                UserEvent::Poll(p) => self.on_poll(*p, target),
                UserEvent::Ipc(word) => self.on_word(&word, target),
                UserEvent::Login(seq, r) => {
                    let r = match r {
                        Ok((base, token)) => {
                            self.tokens.insert(seq, (base.clone(), token));
                            self.tokens.retain(|k, _| *k + 8 > seq);
                            Ok(base)
                        }
                        Err(api::Miss::Forbidden(p)) => Err((win::MissKind::Forbidden, p.display().to_string())),
                        Err(e) => Err((win::MissKind::Other, e.to_string())),
                    };
                    self.feed(target, win::Event::Login(seq, r));
                }
                UserEvent::Checking(id) => self.feed(target, win::Event::JobChecking(id)),
                UserEvent::Done(id, _job, r) => self.feed(target, win::Event::JobDone(id, r)),
                UserEvent::PrepareFailed(why) => self.feed(target, win::Event::PrepareFailed(why)),
                UserEvent::PageFailed(generation, f) => self.on_page_failed(generation, f, target),
                UserEvent::Browser(Ok(link)) => {
                    open_external(&link);
                    self.feed(target, win::Event::BrowserLink(Ok(())));
                }
                UserEvent::Browser(Err(e)) => self.feed(target, win::Event::BrowserLink(Err(e.to_string()))),
                #[cfg(windows)]
                UserEvent::Reopen => self.feed(target, win::Event::Show(Why::Reopen)),
                UserEvent::LogCopied(ok) => self.say(&format!("window.logCopied && window.logCopied({ok})")),
                #[cfg(target_os = "macos")]
                UserEvent::MenuCheck => {
                    if let Some((menus, active)) = menu_state() {
                        log(&applog::menu_line(menus, active, true));
                    }
                }
                UserEvent::SaveStarted(url, allowed, path, generation) => {
                    self.on_save(saves::Event::Started { url, allowed, path, generation })
                }
                UserEvent::SaveEnded(url, ok, path) => self.on_save(saves::Event::Completed { url, ok, path }),
                UserEvent::Updated(r) => self.on_updated(r),
                UserEvent::UpdateOpened => {
                    self.told.installing = false;
                    self.told.opened = true;
                    self.tell_update();
                }
                #[cfg(all(debug_assertions, target_os = "macos"))]
                UserEvent::QaMenu(word) if word.starts_with("cmd+") => log(&qa_key(&word["cmd+".len()..])),
                #[cfg(all(debug_assertions, target_os = "macos"))]
                UserEvent::QaMenu(word) if word == "close" => log(&qa_close()),
                // Debug builds: a click at "click X Y", the window's size at
                // "size W H", and a script's answer at "js SCRIPT", in the log
                // (packaging/QA-desktop.md).
                #[cfg(all(debug_assertions, target_os = "macos"))]
                UserEvent::QaMenu(word) if word.starts_with("click ") => {
                    let n: Vec<f64> = word.split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
                    match n[..] {
                        [x, y] => log(&qa_click(x, y)),
                        _ => log(&format!("QA: {word:?} needs X and Y")),
                    }
                }
                #[cfg(debug_assertions)]
                UserEvent::QaMenu(word) if word.starts_with("size ") => {
                    let n: Vec<f64> = word.split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
                    match (&self.shell, &n[..]) {
                        (Some(s), [w, h]) => {
                            s.window.set_inner_size(LogicalSize::new(*w, *h));
                            log(&format!("QA: the window set to {w} x {h}"));
                        }
                        _ => log(&format!("QA: {word:?} needs W, H and an open window")),
                    }
                }
                #[cfg(debug_assertions)]
                UserEvent::QaMenu(word) if word.starts_with("js ") => {
                    let Some(s) = &self.shell else { return log("QA: js needs an open window") };
                    let r = s.webview.evaluate_script_with_callback(&word["js ".len()..], |answer| {
                        log(&format!("QA: js: {}", answer.chars().take(1500).collect::<String>()))
                    });
                    if let Err(e) = r {
                        log(&format!("QA: js failed: {e}"));
                    }
                }
                // Update now's words, as the page's buttons send them
                // (packaging/QA-desktop.md: the install path on a test box).
                #[cfg(debug_assertions)]
                UserEvent::QaMenu(word) if update::Word::parse(&word).is_some() => {
                    if let Some(w) = update::Word::parse(&word) {
                        log(&format!("QA: {word}"));
                        self.on_update_word(w);
                    }
                }
                #[cfg(debug_assertions)]
                UserEvent::QaMenu(word) => {
                    let i = &self.items;
                    let id = match word.as_str() {
                        "open" => Some(i.open.id().clone()),
                        "log" => Some(i.log.id().clone()),
                        "report" => Some(i.report.id().clone()),
                        "quit" => Some(i.quit.id().clone()),
                        #[cfg(target_os = "macos")]
                        "update" => Some(i.update.id().clone()),
                        _ => None,
                    };
                    match id {
                        Some(id) => self.on_menu(MenuEvent { id }, target),
                        // The window's own buttons, as its screens send them
                        // (Start, Stop, Restart, Pause), for a test box with
                        // no one to press them.
                        None if matches!(word.as_str(), "start" | "stop" | "restart" | "pause") => {
                            log(&format!("QA: {word}"));
                            let live = self.live_page_url();
                            self.feed(target, win::Event::Word(word.clone(), live));
                        }
                        None => log(&format!("QA: no menu item {word:?}")),
                    }
                }
            }
        }

        fn on_menu(&mut self, m: MenuEvent, target: &EventLoopWindowTarget<UserEvent>) {
            let id = m.id();
            let live = self.live_page_url();
            let item = if id == self.items.open.id() {
                Some(win::Item::Open)
            } else if id == self.items.browser.id() {
                Some(win::Item::Browser)
            } else if id == self.items.log.id() {
                Some(win::Item::Log)
            } else if id == self.items.pause.id() {
                Some(win::Item::Pause)
            } else if id == self.items.service.id() {
                Some(win::Item::Service)
            } else if id == self.items.quit.id() {
                Some(win::Item::Quit)
            } else {
                None
            };
            if let Some(item) = item {
                self.feed(target, win::Event::Menu(item, live));
            } else if id == self.items.report.id() {
                self.show_report(target);
            } else if id == self.items.login.id() {
                // What is set decides, not the tick (autostart::after_click).
                let (on_file, ticked) = (sys::autostart_enabled(), self.items.login.is_checked());
                let click = validator_app::autostart::after_click(on_file, ticked);
                if click.raced {
                    log("start at login: the menu's tick was set back before the click arrived; what is set decides");
                }
                let on = click.on;
                if let Err(e) = sys::set_autostart(on) {
                    log(&format!("start at login: {e}"));
                }
                self.items.login.set_checked(sys::autostart_enabled());
            }
            #[cfg(target_os = "macos")]
            if id == self.items.update.id() {
                // The name goes after the agent's bootout (Quit app below):
                // a copy opened sooner would load the agent again.
                // Nothing may run from inside the app while Finder
                // replaces it: the validator's agent goes too, and comes
                // back when the app opens again (B155's watch) or at the
                // next login.
                match sys::quit_for_update(&self.setup) {
                    Ok(words) => log(&format!("exit: Quit for an update; {words}")),
                    Err(e) => log(&format!("exit: Quit for an update; the validator's LaunchAgent: {e}")),
                }
                self.feed(target, win::Event::Menu(win::Item::Quit, None));
            }
        }

        /// A word from the app's screens or the page's menu (`may_say`):
        /// the window's words go to its machine; the rest are done here.
        fn on_word(&mut self, word: &str, target: &EventLoopWindowTarget<UserEvent>) {
            match word {
                "open-logs" => {
                    let logs = self.setup.data_dir.join("logs");
                    if let Err(e) = sys::open_folder(&logs) {
                        log(&format!("open the log folder: {e}"));
                    }
                }
                "report-problem" => self.show_report(target),
                w if update::Word::parse(w).is_some() => {
                    if let Some(word) = update::Word::parse(w) {
                        self.on_update_word(word);
                    }
                }
                w if w.starts_with("save-report\n") => self.save_report(&w["save-report\n".len()..]),
                w if w.starts_with("copy-report\n") => self.copy_report(&w["copy-report\n".len()..]),
                w if w.starts_with("copy-range\n") => self.copy_log(&w["copy-range\n".len()..]),
                // The page's scripts did not start (node-ui boot.js): for the log.
                w if w.starts_with("page-failed\n") => log(&applog::page_failed_line(&w["page-failed\n".len()..])),
                // One of its screens could not be drawn (node-ui app.js
                // brokenView, B154): for the log.
                w if w.starts_with("page-error\n") => log(&applog::page_error_line(&w["page-error\n".len()..])),
                // Its bar, for the app's own screens (crate::pages::PageBar).
                w if w.starts_with("bar\n") => self.on_bar(&w["bar\n".len()..]),
                "releases" | "download" => sys::open_external("https://6529.io/validator"),
                w => {
                    let live = self.live_page_url();
                    self.feed(target, win::Event::Word(w.to_string(), live));
                }
            }
        }

        /// The page's bar (node-ui app.js tellBar): the app's own screens
        /// draw the same one, and the holder's Light or Dark goes on the
        /// window, its web view and the app's settings, for the screens
        /// shown while the page is down.
        fn on_bar(&mut self, json: &str) {
            let Some(bar) = validator_app::pages::parse_bar(json) else {
                return log("page: a bar the app doesn't read; the screens keep the last one");
            };
            let theme = bar.theme;
            let changed = {
                let mut c = lock(&self.ctx);
                c.page_bar = Some(bar);
                let changed = c.theme != theme;
                c.theme = theme;
                changed
            };
            if changed {
                let dir = sys::app_dir();
                let mut s = settings::load(&dir);
                s.theme = theme.map(|t| t.word().to_string());
                if let Err(e) = settings::save(&dir, &s) {
                    log(&format!("settings: {e}"));
                }
                self.apply_theme();
            }
        }

        /// The holder's Light or Dark on the window and its web view, so the
        /// app's screens and the window's own parts follow it; the
        /// system's while there is none.
        fn apply_theme(&self) {
            let Some(shell) = &self.shell else { return };
            let theme = lock(&self.ctx).theme;
            shell.window.set_theme(theme.map(|t| match t {
                validator_app::pages::Theme::Light => tao::window::Theme::Light,
                validator_app::pages::Theme::Dark => tao::window::Theme::Dark,
            }));
            #[cfg(windows)]
            {
                use wry::WebViewExtWindows;
                let w = match theme {
                    Some(validator_app::pages::Theme::Light) => wry::Theme::Light,
                    Some(validator_app::pages::Theme::Dark) => wry::Theme::Dark,
                    None => wry::Theme::Auto,
                };
                if let Err(e) = shell.webview.set_theme(w) {
                    log(&format!("theme: {e}"));
                }
            }
        }

        /// Report a problem (crate::report): the report as it stands now,
        /// shown in full before anything leaves the computer.
        fn show_report(&mut self, target: &EventLoopWindowTarget<UserEvent>) {
            let mut f = lock(&self.facts).clone();
            f.now_ms = now_ms();
            let lines = logview::read_tail(&self.setup.data_dir.join("logs"), logview::TAIL_BYTES).unwrap_or_default();
            let text = report::problem(&f, &lines, &self.who);
            log(&format!("report: shown ({} characters)", text.chars().count()));
            let live = self.live_page_url();
            self.feed(target, win::Event::ShowReport(text, live));
        }

        /// A save's start or end (crate::sm::saves): the page hears how each
        /// of its saves ended, once.
        fn on_save(&mut self, e: saves::Event) {
            let (s, fx) = saves::step(std::mem::take(&mut self.saves), e);
            self.saves = s;
            for f in fx {
                match f {
                    saves::Effect::Tell { url, ok, name } => self.say(&page::saved_script(ok, name.as_deref(), &url)),
                    saves::Effect::Log(line) => log(&line),
                }
            }
        }

        /// The report Report a problem shows, while it shows.
        fn report_text(&self) -> Option<&str> {
            match &self.win.pin {
                Some(win::Pin::Report(text)) => Some(text),
                _ => None,
            }
        }

        /// Save as a file: the comment and the report, in Downloads, never
        /// over a file already there; the screen says where.
        fn save_report(&mut self, comment: &str) {
            let Some(text) = self.report_text() else { return };
            let dir = sys::downloads_dir();
            let path = page::save_path(&dir.join(report::file_name(now_ms())));
            let said = match std::fs::write(&path, report::with_comment(comment, text)) {
                Ok(()) => {
                    log(&format!("report: saved {}", path.display()));
                    format!("Saved in {} as {}.", dir.display(), path.file_name().unwrap_or_default().to_string_lossy())
                }
                Err(e) => {
                    log(&format!("report: not saved ({e})"));
                    page::report_not_saved(&dir, &e, self.setup.os)
                }
            };
            self.say(&format!("window.reportSaved && window.reportSaved({})", serde_json::Value::String(said)));
        }

        /// Copy the report and open Send feedback: the comment and the
        /// report on the clipboard, then the download page's Send feedback
        /// in the browser, from where the holder pastes and posts them in
        /// the Ministry of Validation wave. Nothing is sent from here.
        fn copy_report(&mut self, comment: &str) {
            let Some(text) = self.report_text() else { return };
            let said = match sys::copy_text(&report::with_comment(comment, text)) {
                Ok(()) => {
                    log("report: copied; Send feedback opens in the browser");
                    open_external(report::FEEDBACK_URL);
                    "Copied. Send feedback opens in your browser: paste it in the Ministry of Validation wave there."
                        .to_string()
                }
                Err(e) => {
                    log(&format!("report: not copied ({e})"));
                    "It could not be copied. Select the report and copy it, then paste it in the wave.".to_string()
                }
            };
            self.say(&format!("window.reportSaved && window.reportSaved({})", serde_json::Value::String(said)));
        }

        /// The Log view's copies, Copy this range and Copy with repeats
        /// unfolded (`/log/copy`), on the clipboard.
        fn copy_log(&mut self, query: &str) {
            let (facts, logs, proxy) = (self.facts.clone(), self.setup.data_dir.join("logs"), self.proxy.clone());
            let query = query.to_string();
            std::thread::spawn(move || {
                let mut f = lock(&facts).clone();
                f.now_ms = now_ms();
                let (_, text) = log_answer("/log/copy", &query, &logs, &f);
                let ok = sys::copy_text(&text);
                if let Err(e) = &ok {
                    log(&format!("log: not copied ({e})"));
                }
                let _ = proxy.send_event(UserEvent::LogCopied(ok.is_ok()));
            });
        }

        /// Runs `script` in the window's screen.
        fn say(&self, script: &str) {
            if let Some(s) = &self.shell {
                let _ = s.webview.evaluate_script(script);
            }
        }

        /// Tells the bar of the app's screen shown whether the validator's
        /// page answers, and why not (crate::pages::bar_state): its tabs
        /// work, or say why, after each look.
        fn tell_bar(&self) {
            if let win::Shown::Screen(here) = &self.win.shown {
                let script = pages::bar_state(here, &lock(&self.ctx));
                self.say(&script);
            }
        }

        /// Tells the validator's page what Update now's install is doing
        /// (node-ui's `window.appUpdate`).
        fn tell_update(&self) {
            if self.win.shown == win::Shown::Page {
                self.say(&self.told.script());
            }
        }

        /// The page's Install, Install after today's vote, its cancel, and
        /// Go back (crate::update::Word): each only on the holder's press.
        fn on_update_word(&mut self, word: update::Word) {
            match word {
                update::Word::Install => {
                    log("update: Install pressed");
                    self.after_vote = None;
                    self.told.waiting_vote = false;
                    update::end_waiting(&sys::app_dir());
                    self.install_update(false);
                }
                update::Word::AfterVote => {
                    let st = self.last.as_ref().and_then(|p| p.status.as_ref());
                    let Some(day) = st.and_then(update::vote_day) else {
                        log("update: Install after today's vote pressed, with no status: nothing to wait for");
                        self.told.error = Some(
                            "The validator isn't answering, so the app can't tell when today's vote is out. Nothing \
                             was installed."
                                .into(),
                        );
                        self.tell_update();
                        return;
                    };
                    log(&format!("update: Install after today's vote pressed (day {day})"));
                    self.after_vote = Some((Instant::now(), day));
                    update::note_waiting(&sys::app_dir(), day);
                    self.told.waiting_vote = true;
                    self.told.error = None;
                    self.tell_update();
                    let _ = self.poke.send(());
                }
                update::Word::CancelAfterVote => {
                    log("update: no longer waiting for today's vote");
                    self.after_vote = None;
                    update::end_waiting(&sys::app_dir());
                    self.told.waiting_vote = false;
                    self.tell_update();
                }
                update::Word::Rollback => {
                    log("update: Go back pressed");
                    self.install_update(true);
                }
            }
        }

        /// While "Install after today's vote" waits: installs once that
        /// day's vote is out (crate::update::vote_out), or stops waiting
        /// after an hour and asks again; nothing installs then.
        fn check_after_vote(&mut self, status: Option<&Value>) {
            let Some((since, day)) = self.after_vote else {
                // A wait this app left when it last closed: it waits only
                // while open, so it ended then (crate::update::WAITING_FILE).
                if update::wait_ended_with_the_app(&sys::app_dir()) {
                    log("update: the wait for today's vote ended when the app closed; nothing installed");
                    self.told.error = Some(update::WAIT_ENDED_WORDS.into());
                }
                return;
            };
            if since.elapsed() >= update::AFTER_VOTE_LIMIT {
                log("update: today's vote didn't go out within the hour; nothing installed");
                self.after_vote = None;
                update::end_waiting(&sys::app_dir());
                self.told.waiting_vote = false;
                self.told.error =
                    Some("Today's vote hadn't gone out after an hour, so nothing was installed. Install it when it suits you.".into());
                return;
            }
            if let Some(st) = status {
                if update::vote_out(st, day) {
                    log("update: today's vote is out; installing");
                    self.after_vote = None;
                    update::end_waiting(&sys::app_dir());
                    self.told.waiting_vote = false;
                    self.install_update(false);
                }
            }
        }

        /// Install (or Go back) in the background: the checks and the
        /// system's part (crate::update, sys).
        fn install_update(&mut self, back: bool) {
            // One at a time: checking, or an installer already open.
            if self.told.installing || self.told.opened {
                return;
            }
            self.told.installing = true;
            self.told.error = None;
            self.told.back_error = None;
            self.going_back = back;
            self.tell_update();
            let proxy = self.proxy.clone();
            let setup = self.setup.clone();
            let status = self.last.as_ref().and_then(|p| p.status.clone());
            std::thread::spawn(move || {
                let said = proxy.clone();
                let opened = move || {
                    let _ = said.send_event(UserEvent::UpdateOpened);
                };
                let r = if back {
                    go_back(&setup, status.as_ref(), &opened)
                } else {
                    install(&setup, status.as_ref(), &opened)
                };
                let _ = proxy.send_event(UserEvent::Updated(r));
            });
        }

        fn on_updated(&mut self, r: Result<(String, update::After), String>) {
            self.told.installing = false;
            match r {
                Ok((words, after)) => {
                    log(&format!("update: {words}"));
                    self.told.opened = false;
                    // Windows' 3010: the release before runs until Windows
                    // restarts (the page says so; it says the new release
                    // runs only once the validator reports it).
                    self.told.restart = after == update::After::Restart;
                    self.told.asked_back = (after == update::After::Asked)
                        .then(|| update::by_updater(self.last.as_ref().and_then(|p| p.status.as_ref())))
                        .flatten()
                        .map(|to| update::asked_back_words(&to));
                    self.told.asked_at = self.told.asked_back.as_ref().and_then(|_| {
                        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
                    });
                    if after == update::After::Quit {
                        log("exit: for the new version, which opens by itself");
                        self.quit = true;
                    }
                }
                Err(why) => {
                    log(&format!("update: nothing installed: {why}"));
                    update::SWAPPING.store(false, Ordering::SeqCst);
                    self.told.opened = false;
                    if self.going_back {
                        self.told.back_error = Some(why);
                    } else {
                        self.told.error = Some(why);
                    }
                }
            }
            self.told.previous = update::kept(&sys::app_dir()).map(|k| k.version);
            self.tell_update();
            let _ = self.poke.send(());
        }

        /// Runs job `id` on a thread of its own; its answer comes back as
        /// `Done` (crate::sm::window: one job at a time).
        fn run_job(&mut self, id: u64, job: Job) {
            let proxy = self.proxy.clone();
            let setup = self.setup.clone();
            std::thread::spawn(move || {
                let r = match job {
                    // An answer that didn't arrive is checked against the
                    // status: no error for a pause that went through.
                    Job::Pause | Job::Resume => {
                        let said = proxy.clone();
                        let checking = move || {
                            let _ = said.send_event(UserEvent::Checking(id));
                        };
                        let pause = job == Job::Pause;
                        api::Api::from_data_dir(&setup.data_dir)
                            .and_then(|a| a.set_paused(pause, checking))
                            .map(|how| {
                                if how == api::Paused::Found {
                                    let now = if pause { "paused" } else { "on" };
                                    log(&format!(
                                        "{}: the validator's answer didn't arrive; its status shows signing {now}, \
                                         so it went through",
                                        job.doing()
                                    ));
                                }
                            })
                            .map_err(|m| m.to_string())
                    }
                    // macOS: not while an update moves the app, which would
                    // start the validator from the app being moved, and no
                    // swap begins while Start or Restart runs. Stop goes on:
                    // the swap keeps a Stop on file.
                    #[cfg(target_os = "macos")]
                    Job::Service(action) if action != control::Action::Stop => {
                        match update::SwapMark::shared(&sys::app_dir()) {
                            Some(_no_swap) => control::commands(&setup.manager, action).iter().try_for_each(sys::run),
                            None => Err("An update of the app is under way. Try again when it has ended; it takes \
                                         up to 15 minutes."
                                .into()),
                        }
                    }
                    Job::Service(action) => control::commands(&setup.manager, action).iter().try_for_each(sys::run),
                    Job::AllowUser => sys::allow_this_user(&setup),
                };
                // The holder's own Start, Stop or Restart: from here, the
                // agent's state is theirs (control::first_off).
                if r.is_ok() && matches!(job, Job::Service(_)) {
                    sys::holder_chose();
                }
                let _ = proxy.send_event(UserEvent::Done(id, job, r));
            });
        }

        fn on_poll(&mut self, p: Poll, target: &EventLoopWindowTarget<UserEvent>) {
            self.check_after_vote(p.status.as_ref());
            // macOS: the updater's set-up that failed, until a look works.
            self.told.updater.clone_from(&p.updater);
            self.tell_update();
            // Windows: the installer of the release now running is the next
            // update's way back (crate::update::promote_installed).
            #[cfg(windows)]
            if let Some(release) = p.status.as_ref().and_then(|s| s["release"].as_str()) {
                if let Some(v) = update::promote_installed(&sys::app_dir(), release) {
                    log(&format!("update: {v} runs; its installer is kept for the next update's way back"));
                }
            }
            {
                let mut c = lock(&self.ctx);
                c.progress = p.progress.clone();
                c.reachable = p.status.is_some();
                c.service_release = service_release(p.service, p.status.as_ref(), p.progress.as_ref());
            }
            let look = win::Look {
                taken: p.taken.saturating_duration_since(self.clock0).as_millis() as u64,
                service: p.service,
                answered: p.status.is_some(),
                miss: p.miss.as_ref().map(|m| {
                    let kind = match m {
                        api::Miss::Forbidden(_) => win::MissKind::Forbidden,
                        api::Miss::NotTheValidator(_) => win::MissKind::NotTheValidator,
                        _ => win::MissKind::Other,
                    };
                    (kind, m.to_string())
                }),
                run: p.run,
                paused: p.status.as_ref().is_some_and(|s| s["signing_paused"] == true),
                progress: p.progress.as_ref().map(|pr| win::ProgressLook {
                    started_unix_ms: pr.started_unix_ms,
                    page_up: pr.page_up(),
                    stuck: pr.stuck(now_ms()).map(|s| s.step.clone()),
                    failed: pr.failed.is_some(),
                    restarts: pr.restarts,
                }),
            };
            let live = self.live_page_url();
            self.feed(target, win::Event::Poll(look, live));
            self.tell_bar();
            let mono = self.mono();
            let silent = self.win.silent_since.map_or(0, |t| mono.saturating_sub(t));
            lock(&self.ctx).silent_since_ms = self.win.silent_since.map(|_| now_ms().saturating_sub(silent));
            let restarts = p.progress.as_ref().map_or(0, |pr| pr.restarts);
            let ts = state::tray_state(p.service, p.status.as_ref(), Duration::from_millis(silent), restarts);
            // Today's TDH on the chain, once the chain agrees days (rc.25).
            let ts = state::with_chain_day(ts, p.status.as_ref(), p.chain_days.as_ref());
            {
                let mut f = lock(&self.facts);
                f.service = Some(p.service);
                f.agent_at_open = sys::agent_seen();
                f.status = p.status.clone();
                f.progress = p.progress.clone();
                f.status_line = ts.line.clone();
            }
            self.last = Some(p);
            self.update_tray(&ts);
        }

        /// The icon's dot and line, and the menu's words that follow the
        /// service (the rest follow the window's machine, `feed`).
        fn update_tray(&mut self, ts: &state::TrayState) {
            let i = &self.items;
            i.status.set_text(&ts.line);
            let service = self.last.as_ref().map(|p| p.service).unwrap_or(Service::Unknown);
            i.quit.set_text(state::quit_label(service));
            i.login.set_checked(sys::autostart_enabled());
            if let Some(t) = &self.tray {
                if self.dot != Some(ts.dot) {
                    if let Some(img) = tray_image(ts.dot) {
                        if let Err(e) = t.set_icon(Some(img)) {
                            log(&format!("tray icon: {e}"));
                        }
                    }
                    self.dot = Some(ts.dot);
                }
                let _ = t.set_tooltip(Some(format!("{NAME}: {}", ts.line)));
            }
        }

        /// Loads one of the app's screens.
        fn show_screen(&mut self, screen: Screen) {
            let Some(shell) = &self.shell else { return };
            let generation = shell.generation;
            *lock(&self.screen) = screen;
            self.screen_count += 1;
            if let Err(e) = shell.webview.load_url(&pages::screen_url(self.screen_count)) {
                self.load_failed(generation, &e);
            }
        }

        /// A load in the web view of `generation` failed: the web view is
        /// taken to be gone (rc.6 logged WebView2's 0x8007139F here every 4
        /// seconds) and mended once (crate::mend).
        fn load_failed(&self, generation: u64, e: &dyn std::fmt::Display) {
            let _ = self.proxy.send_event(UserEvent::PageFailed(generation, mend::Failure::load(&e.to_string())));
        }

        /// Asks the validator for sign-in `seq`'s one-time token.
        fn mint(&mut self, seq: u64) {
            let proxy = self.proxy.clone();
            let dir = self.setup.data_dir.clone();
            std::thread::spawn(move || {
                let r = api::Api::from_data_dir(&dir).and_then(|a| a.login_token().map(|t| (a.base().to_string(), t)));
                let _ = proxy.send_event(UserEvent::Login(seq, r));
            });
        }

        /// Signs the window in with sign-in `seq`'s token, at `path` on the
        /// page.
        fn load_page(&mut self, seq: u64, path: &str) {
            let Some(shell) = &self.shell else { return };
            let generation = shell.generation;
            // The machine shows the page now: with no token, the web view is
            // mended and signs in again.
            let Some((base, token)) = self.tokens.remove(&seq) else {
                return self.load_failed(generation, &format!("login: no token for sign-in {seq}"));
            };
            *lock(&self.base) = Some(base.clone());
            let mut headers = http::HeaderMap::new();
            for (name, value) in page::login_headers(&token, validator_app::RELEASE, cfg!(windows)) {
                match http::HeaderValue::from_str(&value) {
                    Ok(v) => {
                        headers.insert(name, v);
                    }
                    Err(e) => return self.load_failed(generation, &format!("login: {name}: {e}")),
                }
            }
            // Windows: the app's release in the address, not a second
            // header (page::login_headers).
            let path =
                if cfg!(windows) { page::with_app_release(path, validator_app::RELEASE) } else { path.to_string() };
            if let Err(e) = shell.webview.load_url_with_headers(&format!("{base}{path}"), headers) {
                self.load_failed(generation, &e);
            }
        }
    }

    /// The Log view's addresses (crate::logview): its lines, with the
    /// summary at the top, and its copies.
    fn log_answer(path: &str, query: &str, logs: &std::path::Path, f: &report::Facts) -> (&'static str, String) {
        let summary = logview::sentence(&match f.progress.as_ref().and_then(|p| p.now_step()) {
            Some(s) => {
                let since = s.since_unix_ms.unwrap_or(f.now_ms);
                let detail = s.detail.as_deref().map(|d| format!("{d}, ")).unwrap_or_default();
                format!("{}: {detail}{}", s.doing, progress::elapsed_words(f.now_ms.saturating_sub(since)))
            }
            None => f.status_line.clone(),
        });
        logview::answer(path, query, logs, &summary).unwrap_or(("text/plain; charset=utf-8", String::new()))
    }

    /// Whether `word` from the page at `from` reaches the app: any of the
    /// screens' words from the app's own screens; from the validator's
    /// page (`base`), only its menu's: Show the log, Report a problem and
    /// Quit (B137).
    fn may_say(from: &str, word: &str, base: Option<&str>) -> bool {
        if pages::is_app_url(from) {
            return pages::is_word(word)
                || logview::is_word(word)
                || ["save-report\n", "copy-report\n", "copy-range\n"].iter().any(|p| word.starts_with(p));
        }
        let on_page = base.is_some_and(|b| from == b || from.starts_with(&format!("{b}/")));
        on_page && page::page_may_say(word)
    }

    /// The web view's address, or none when it can't say (WebView2's
    /// browser process ended).
    #[cfg(windows)]
    fn live_url(webview: &WebView) -> Option<String> {
        webview.url().ok()
    }

    /// The web view's address, from WKWebView itself: none before its first
    /// load, when wry 0.57's `url()` would panic (it unwraps it).
    #[cfg(target_os = "macos")]
    fn live_url(webview: &WebView) -> Option<String> {
        use wry::WebViewExtMacOS;
        // SAFETY: a property read on the main thread, which the web view is on.
        let url = unsafe { webview.webview().URL() }?;
        url.absoluteString().map(|s| s.to_string())
    }

    /// macOS: the app in the Dock and the app switcher while its window is
    /// open, in the menu bar only when it is not. Nothing on Windows.
    fn dock_icon(target: &EventLoopWindowTarget<UserEvent>, on: bool) {
        #[cfg(target_os = "macos")]
        {
            use tao::platform::macos::{ActivationPolicy, EventLoopWindowTargetExtMacOS};
            let policy = if on { ActivationPolicy::Regular } else { ActivationPolicy::Accessory };
            target.set_activation_policy_at_runtime(policy);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (target, on);
    }

    /// macOS: how many menus the menu bar holds, and whether the app is
    /// the active one (the shortcuts reach only the active app).
    #[cfg(target_os = "macos")]
    fn menu_state() -> Option<(i64, bool)> {
        use objc2::MainThreadMarker;
        use objc2_app_kit::NSApplication;
        let mtm = MainThreadMarker::new()?;
        let app = NSApplication::sharedApplication(mtm);
        let menus = app.mainMenu().map_or(0, |m| m.numberOfItems());
        Some((i64::try_from(menus).unwrap_or(0), app.isActive()))
    }

    /// macOS: this app made the active one as its window opens or comes
    /// forward, so the keys and the menu bar's shortcuts reach it. From
    /// macOS 14 an app asks to be activated (`activate`; macOS may say no
    /// while the person works in another app); before, it takes the front
    /// (`activateIgnoringOtherApps`).
    #[cfg(target_os = "macos")]
    #[allow(deprecated)]
    fn activate_app() {
        use objc2::MainThreadMarker;
        use objc2_app_kit::NSApplication;
        use objc2_foundation::{NSOperatingSystemVersion, NSProcessInfo};
        let Some(mtm) = MainThreadMarker::new() else { return };
        let app = NSApplication::sharedApplication(mtm);
        let v14 = NSOperatingSystemVersion { majorVersion: 14, minorVersion: 0, patchVersion: 0 };
        if NSProcessInfo::processInfo().isOperatingSystemAtLeastVersion(v14) {
            app.activate();
        } else {
            app.activateIgnoringOtherApps(true);
        }
    }

    /// The menu bar's app, Edit and Window menus, set as NSApp's main menu:
    /// the standard shortcuts are theirs (Cmd+Q and Cmd+H in the app menu;
    /// copy and paste in the page need Edit's; Cmd+W closes the window and
    /// Cmd+M minimizes it from Window's). The caller keeps the Menu:
    /// dropping it takes the main menu away again (B152).
    #[cfg(target_os = "macos")]
    fn app_menu(browser: &MenuItem, update: &MenuItem) -> Option<Menu> {
        use tray_icon::menu::{AboutMetadata, Submenu};
        let bar = Menu::new();
        let about = AboutMetadata { name: Some(NAME.into()), ..Default::default() };
        let app = Submenu::with_items(
            NAME,
            true,
            &[
                &PredefinedMenuItem::about(None, Some(about)),
                &PredefinedMenuItem::separator(),
                browser,
                &PredefinedMenuItem::separator(),
                &PredefinedMenuItem::hide(None),
                &PredefinedMenuItem::hide_others(None),
                &PredefinedMenuItem::show_all(None),
                &PredefinedMenuItem::separator(),
                // True whatever the service does (the tray's Quit says more).
                &PredefinedMenuItem::quit(Some("Quit 6529 Validator")),
                update,
            ],
        );
        let edit = Submenu::with_items(
            "Edit",
            true,
            &[
                &PredefinedMenuItem::undo(None),
                &PredefinedMenuItem::redo(None),
                &PredefinedMenuItem::separator(),
                &PredefinedMenuItem::cut(None),
                &PredefinedMenuItem::copy(None),
                &PredefinedMenuItem::paste(None),
                &PredefinedMenuItem::select_all(None),
            ],
        );
        let window = Submenu::with_items(
            "Window",
            true,
            &[
                &PredefinedMenuItem::minimize(None),
                &PredefinedMenuItem::maximize(None),
                &PredefinedMenuItem::separator(),
                &PredefinedMenuItem::close_window(None),
                &PredefinedMenuItem::separator(),
                &PredefinedMenuItem::bring_all_to_front(None),
            ],
        );
        let (app, edit, window) = (app.ok()?, edit.ok()?, window.ok()?);
        bar.append_items(&[&app, &edit, &window]).ok()?;
        bar.init_for_nsapp();
        window.set_as_windows_menu_for_nsapp();
        Some(bar)
    }

    /// Debug builds, macOS: Cmd and a key, as the keyboard sends them, into
    /// this app's own event queue (`NSApp postEvent:atStart:`), so a test Mac
    /// whose keyboard nothing may drive can check the menus' shortcuts
    /// (packaging/QA-desktop.md). The log's line, with the main menu's size.
    #[cfg(all(debug_assertions, target_os = "macos"))]
    fn qa_key(key: &str) -> String {
        use objc2::MainThreadMarker;
        use objc2_app_kit::{NSApplication, NSEvent, NSEventModifierFlags, NSEventType};
        use objc2_foundation::{NSPoint, NSString};
        // The keys' codes on a US keyboard (Carbon's kVK_ANSI_*).
        let code = match key {
            "a" => 0,
            "c" => 8,
            "v" => 9,
            "h" => 4,
            "q" => 12,
            "w" => 13,
            "m" => 46,
            _ => return format!("QA: no key {key:?}"),
        };
        let Some(mtm) = MainThreadMarker::new() else { return "QA: not on the main thread".into() };
        let app = NSApplication::sharedApplication(mtm);
        let window = app.keyWindow().map_or(0, |w| w.windowNumber());
        let menus = app.mainMenu().map_or(0, |m| m.numberOfItems());
        let chars = NSString::from_str(key);
        let now = objc2_foundation::NSProcessInfo::processInfo().systemUptime();
        for kind in [NSEventType::KeyDown, NSEventType::KeyUp] {
            let event = NSEvent::keyEventWithType_location_modifierFlags_timestamp_windowNumber_context_characters_charactersIgnoringModifiers_isARepeat_keyCode(
                kind,
                NSPoint::new(0.0, 0.0),
                NSEventModifierFlags::Command,
                now,
                window,
                None,
                &chars,
                &chars,
                false,
                code,
            );
            let Some(event) = event else { return format!("QA: no event for Cmd+{key}") };
            app.postEvent_atStart(&event, false);
        }
        format!("QA: Cmd+{} posted to the app (key window {window}, {menus} menus in the menu bar)", key.to_uppercase())
    }

    /// Debug builds, macOS: the window's close button, as a click on it does
    /// (`performClose:`: the window asks its delegate, and tao sends
    /// CloseRequested). The log's line.
    #[cfg(all(debug_assertions, target_os = "macos"))]
    fn qa_close() -> String {
        use objc2::MainThreadMarker;
        use objc2_app_kit::NSApplication;
        let Some(mtm) = MainThreadMarker::new() else { return "QA: not on the main thread".into() };
        let app = NSApplication::sharedApplication(mtm);
        let windows = app.windows();
        let closable = (0..windows.count())
            .map(|i| windows.objectAtIndex(i))
            .find(|w| w.isVisible() && w.styleMask().contains(objc2_app_kit::NSWindowStyleMask::Closable));
        let Some(w) = closable else { return "QA: no window with a close button".into() };
        w.performClose(None);
        format!("QA: the close button of window {}", w.windowNumber())
    }

    /// Debug builds, macOS: a left click, as the mouse sends it, at a point
    /// of the key window's web view (CSS pixels from its top left), into the
    /// app's own event queue, as [`qa_key`] does keys. The log's line.
    #[cfg(all(debug_assertions, target_os = "macos"))]
    fn qa_click(x: f64, y: f64) -> String {
        use objc2::MainThreadMarker;
        use objc2_app_kit::{NSApplication, NSEvent, NSEventModifierFlags, NSEventType};
        use objc2_foundation::NSPoint;
        let Some(mtm) = MainThreadMarker::new() else { return "QA: not on the main thread".into() };
        let app = NSApplication::sharedApplication(mtm);
        let Some(window) = app.keyWindow() else { return "QA: no key window".into() };
        let Some(view) = window.contentView() else { return "QA: no content view".into() };
        // The window's own coordinates start at the bottom left.
        let at = NSPoint::new(x, view.frame().size.height - y);
        let now = objc2_foundation::NSProcessInfo::processInfo().systemUptime();
        for (i, kind) in [NSEventType::LeftMouseDown, NSEventType::LeftMouseUp].into_iter().enumerate() {
            let event = NSEvent::mouseEventWithType_location_modifierFlags_timestamp_windowNumber_context_eventNumber_clickCount_pressure(
                kind,
                at,
                NSEventModifierFlags::empty(),
                now + 0.05 * i as f64,
                window.windowNumber(),
                None,
                0,
                1,
                if i == 0 { 1.0 } else { 0.0 },
            );
            let Some(event) = event else { return format!("QA: no event for a click at {x},{y}") };
            app.postEvent_atStart(&event, false);
        }
        format!("QA: a click posted at {x},{y} of the web view")
    }
}
