//! The real app's windows on Windows (B102), and its event loop with them.
//! The app this package builds starts with its own folders, and its
//! process's top-level windows are read with EnumWindows: only its main
//! window may be on screen (visible, with an area, not cloaked), and
//! CascadeWindows and TileWindows, given only the app's other windows,
//! leave them as they are. Then the event loop: the screen follows a
//! validator that starts and stops, the window closes and opens again, a
//! second start brings it forward, and Quit app ends the app.
//!
//! They open the app's window on this desktop, so they run only when asked,
//! one at a time, with no other copy of the app in this Windows session
//! (one app per user and session):
//!
//! ```text
//! VALIDATOR_APP_GUI_TESTS=1 cargo test -p validator-app --test helper_windows -- --nocapture
//! ```
//!
//! `VALIDATOR_APP_GUI_TESTS_EXE` names another build of the app to look
//! at in place of this one (an earlier release's, to see B102).
#![cfg(windows)]

use node_api::DataDir;
use node_ui::fake::{FakeNode, Machine, Scenario};
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use validator_app::NAME;
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{HWND, LPARAM, RECT};
use windows_sys::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CascadeWindows, EnumWindows, GetClassNameW, GetDlgItem, GetWindow, GetWindowLongW, GetWindowRect, GetWindowTextW,
    GetWindowThreadProcessId, IsWindowVisible, PostMessageW, TileWindows, GWL_EXSTYLE, GWL_STYLE, GW_OWNER,
    MDITILE_VERTICAL, WM_CLOSE, WS_EX_TOOLWINDOW,
};

/// One copy of the app at a time.
static ONE_APP: Mutex<()> = Mutex::new(());

fn exe() -> PathBuf {
    std::env::var_os("VALIDATOR_APP_GUI_TESTS_EXE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_validator-app")))
}

/// A top-level window as Windows reports it.
#[derive(Clone, Debug)]
struct Win {
    hwnd: HWND,
    class: String,
    title: String,
    style: u32,
    ex: u32,
    visible: bool,
    rect: (i32, i32, i32, i32),
    cloaked: bool,
    owned: bool,
}

impl Win {
    fn of(h: HWND) -> Win {
        let (mut class, mut title) = ([0u16; 256], [0u16; 256]);
        let mut r: RECT = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        let mut cloak = 0u32;
        // SAFETY: plain reads into buffers of their sizes.
        unsafe {
            let nc = GetClassNameW(h, class.as_mut_ptr(), 256);
            let nt = GetWindowTextW(h, title.as_mut_ptr(), 256);
            GetWindowRect(h, &mut r);
            let hr = DwmGetWindowAttribute(h, DWMWA_CLOAKED as u32, (&mut cloak as *mut u32).cast(), 4);
            Win {
                hwnd: h,
                class: String::from_utf16_lossy(&class[..usize::try_from(nc).unwrap_or(0)]),
                title: String::from_utf16_lossy(&title[..usize::try_from(nt).unwrap_or(0)]),
                style: GetWindowLongW(h, GWL_STYLE) as u32,
                ex: GetWindowLongW(h, GWL_EXSTYLE) as u32,
                visible: IsWindowVisible(h) != 0,
                rect: (r.left, r.top, r.right - r.left, r.bottom - r.top),
                cloaked: hr >= 0 && cloak != 0,
                owned: !GetWindow(h, GW_OWNER).is_null(),
            }
        }
    }

    /// On screen: visible to Windows, with an area, not cloaked.
    fn seen(&self) -> bool {
        self.visible && self.rect.2 > 0 && self.rect.3 > 0 && !self.cloaked
    }

    /// In Alt+Tab: visible, unowned, not a tool window, not cloaked.
    fn in_alt_tab(&self) -> bool {
        self.visible && !self.owned && self.ex & WS_EX_TOOLWINDOW == 0 && !self.cloaked
    }

    fn place(&self) -> String {
        let (x, y, w, h) = self.rect;
        format!("{w}x{h} at {x},{y}")
    }

    fn line(&self) -> String {
        format!(
            "{:?} '{}' '{}' style=0x{:08X} ex=0x{:08X} visible={} {} cloaked={} owned={} on-screen={} alt-tab={}",
            self.hwnd,
            self.class,
            self.title,
            self.style,
            self.ex,
            self.visible,
            self.place(),
            self.cloaked,
            self.owned,
            self.seen(),
            self.in_alt_tab()
        )
    }
}

/// A message box of process `pid` on screen (class #32770, the app's name).
fn message_box(pid: u32) -> Option<Win> {
    windows_of(pid).into_iter().find(|w| w.class == "#32770" && w.title == NAME && w.seen())
}

/// A message box's text (its static control, ID 0xFFFF).
fn message_text(h: HWND) -> String {
    let mut text = [0u16; 512];
    // SAFETY: a read into a buffer of its size, from a window of this test's app.
    let n = unsafe { GetWindowTextW(GetDlgItem(h, 0xFFFF), text.as_mut_ptr(), 512) };
    String::from_utf16_lossy(&text[..usize::try_from(n).unwrap_or(0)])
}

/// The top-level windows of process `pid`.
fn windows_of(pid: u32) -> Vec<Win> {
    unsafe extern "system" fn add(h: HWND, to: LPARAM) -> BOOL {
        // SAFETY: `to` is the list below, alive for the enumeration.
        unsafe { (*(to as *mut Vec<HWND>)).push(h) };
        1
    }
    let mut all: Vec<HWND> = Vec::new();
    // SAFETY: the callback only adds to `all`, which outlives the call.
    unsafe { EnumWindows(Some(add), &mut all as *mut Vec<HWND> as LPARAM) };
    all.into_iter()
        .filter(|&h| {
            let mut p = 0u32;
            // SAFETY: a plain read.
            unsafe { GetWindowThreadProcessId(h, &mut p) };
            p == pid
        })
        .map(Win::of)
        .collect()
}

fn wait_for<T>(what: &str, timeout: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(t) = f() {
            return t;
        }
        assert!(start.elapsed() < timeout, "{what}: not within {timeout:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// A copy of the app with its own folders, killed by its PID when dropped.
struct App {
    child: Child,
    dir: PathBuf,
    env: Vec<(String, String)>,
    /// How far the log has been read (App::wait_log).
    read_to: usize,
}

impl App {
    fn start(name: &str, extra: &[(&str, String)]) -> App {
        let dir =
            PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("helper-windows-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("lad")).unwrap();
        std::fs::create_dir_all(dir.join("data")).unwrap();
        let mut env = vec![
            ("LOCALAPPDATA".to_string(), dir.join("lad").display().to_string()),
            // Debug builds: links go to a file, never a browser, and the
            // service counts as running (packaging/QA-desktop.md).
            ("VALIDATOR_APP_QA_OPEN".to_string(), dir.join("opened.txt").display().to_string()),
            ("VALIDATOR_APP_QA_SERVICE".to_string(), "running".to_string()),
            ("VALIDATOR_APP_QA_MENU".to_string(), dir.join("menu.txt").display().to_string()),
        ];
        env.extend(extra.iter().map(|(k, v)| (k.to_string(), v.clone())));
        let child = Self::command(&dir, &env).spawn().expect("the app starts");
        let app = App { child, dir, env, read_to: 0 };
        println!("app: {} (pid {})", exe().display(), app.pid());
        app
    }

    fn command(dir: &std::path::Path, env: &[(String, String)]) -> Command {
        let mut c = Command::new(exe());
        c.arg("--data-dir").arg(dir.join("data"));
        c.envs(env.iter().map(|(k, v)| (k, v)));
        c
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Clicks the menu's item `word` (VALIDATOR_APP_QA_MENU).
    fn menu(&self, word: &str) {
        std::fs::write(self.dir.join("menu.txt"), word).unwrap();
        wait_for("the app reads the menu's word", Duration::from_secs(10), || {
            (!self.dir.join("menu.txt").exists()).then_some(())
        });
    }

    fn data(&self) -> PathBuf {
        self.dir.join("data")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("lad").join(NAME).join("app.log")).unwrap_or_default()
    }

    /// Fails at once, with its log, if the app has exited.
    fn alive(&mut self) {
        if let Some(status) = self.child.try_wait().unwrap() {
            panic!("the app exited ({status}); is another copy running in this session?\n{}", self.log());
        }
    }

    /// Waits for `[pid] what` in the app's log, after the line waited for
    /// before.
    fn wait_log(&mut self, what: &str) {
        let line = format!("[{}] {what}", self.pid());
        let start = Instant::now();
        loop {
            let log = self.log();
            if let Some(at) = log.get(self.read_to..).and_then(|rest| rest.find(&line)) {
                self.read_to += at + line.len();
                break;
            }
            self.alive();
            assert!(start.elapsed() < Duration::from_secs(60), "no new '{line}' in the log:\n{log}");
            std::thread::sleep(Duration::from_millis(200));
        }
        println!("log: {what}");
    }

    /// The main window, once it is on screen.
    fn main_window(&mut self) -> Win {
        let start = Instant::now();
        loop {
            self.alive();
            if let Some(w) = windows_of(self.pid()).into_iter().find(|w| w.title == NAME && w.seen()) {
                return w;
            }
            assert!(start.elapsed() < Duration::from_secs(60), "no '{NAME}' window on screen");
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Another start of the app, which must ask this one to show its
    /// window and exit.
    fn start_again(&self) {
        let mut second = Self::command(&self.dir, &self.env).spawn().expect("the second start");
        let status = wait_for("the second copy exits", Duration::from_secs(30), || second.try_wait().unwrap());
        assert!(status.success(), "{status}");
    }
}

impl Drop for App {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            // TerminateProcess on this child's own handle: by its PID.
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        // The folders go once WebView2's processes have let go of them; a
        // failed test keeps them, with the app's log.
        if !std::thread::panicking() {
            let start = Instant::now();
            while std::fs::remove_dir_all(&self.dir).is_err() && start.elapsed() < Duration::from_secs(10) {
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

/// One app at a time; sizes in the screen's pixels, as the app (per-monitor
/// DPI, its manifest) sees them.
fn one_app() -> std::sync::MutexGuard<'static, ()> {
    use windows_sys::Win32::UI::HiDpi::{SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};
    // SAFETY: a plain call; a second one fails harmlessly.
    unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    ONE_APP.lock().unwrap_or_else(|p| p.into_inner())
}

#[test]
#[cfg_attr(not(gui_tests), ignore = "starts the app's window: VALIDATOR_APP_GUI_TESTS=1 to run it")]
fn only_the_main_window_is_on_screen() {
    let _one = one_app();
    let mut app = App::start("windows", &[]);
    // The tray icon and the event loop's window come before the window.
    let main = app.main_window();
    std::thread::sleep(Duration::from_secs(1));
    let wins = windows_of(app.pid());
    println!("the app's top-level windows:");
    for w in &wins {
        println!("  {}", w.line());
    }
    let seen: Vec<&Win> = wins.iter().filter(|w| w.seen()).collect();
    assert!(
        seen.len() == 1 && seen[0].hwnd == main.hwnd,
        "only the main window may be on screen: {:#?}",
        seen.iter().map(|w| w.line()).collect::<Vec<_>>()
    );
    let alt_tab: Vec<&Win> = wins.iter().filter(|w| w.in_alt_tab()).collect();
    assert!(alt_tab.len() == 1 && alt_tab[0].hwnd == main.hwnd, "in Alt+Tab: {alt_tab:#?}");
    // Arranging only the app's own other windows that Windows reports as
    // visible: never anyone else's.
    let others: Vec<&Win> = wins.iter().filter(|w| w.visible && w.hwnd != main.hwnd).collect();
    for w in others {
        // SAFETY: a list of one window of the app.
        let (c, t) = unsafe {
            (
                CascadeWindows(std::ptr::null_mut(), 0, std::ptr::null(), 1, &w.hwnd),
                TileWindows(std::ptr::null_mut(), MDITILE_VERTICAL, std::ptr::null(), 1, &w.hwnd),
            )
        };
        let now = Win::of(w.hwnd);
        println!("arranged '{}' alone: CascadeWindows {c}, TileWindows {t}: {} -> {}", w.class, w.place(), now.place());
        assert_eq!((c, t), (0, 0));
        assert_eq!(now.rect, w.rect);
    }
    assert!(app.log().contains("helper window: Tao Thread Event Target, "), "{}", app.log());
    app.alive();
}

/// The page the web view shows, from its DevTools port (debug builds:
/// VALIDATOR_APP_QA_DEVTOOLS).
fn page_url(port: u16) -> Option<String> {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(s, "GET /json/list HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").ok()?;
    // The answer's length is in its header; the connection may stay open.
    let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
    let list: serde_json::Value = loop {
        let n = s.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        got.extend_from_slice(&buf[..n]);
        let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
        let length = String::from_utf8_lossy(&got[..end]).lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok()).flatten()
        })?;
        let body = &got[end + 4..];
        if body.len() >= length {
            break serde_json::from_slice(&body[..length]).ok()?;
        }
    };
    list.as_array()?.iter().find(|t| t["type"] == "page").and_then(|t| t["url"].as_str()).map(str::to_string)
}

fn wait_page(port: u16, what: &str, timeout: Duration, ok: impl Fn(&str) -> bool) -> String {
    let url = wait_for(what, timeout, || page_url(port).filter(|u| ok(u)));
    println!("page: {what}: {url}");
    url
}

#[test]
#[cfg_attr(not(gui_tests), ignore = "starts the app's window: VALIDATOR_APP_GUI_TESTS=1 to run it")]
fn the_event_loop_still_runs() {
    let _one = one_app();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut app = App::start("loop", &[("VALIDATOR_APP_QA_DEVTOOLS", port.to_string())]);
    app.main_window();
    app.wait_log("window: opened (the app started)");
    let pid = app.pid();
    let app_screen = |u: &str| validator_app::pages::is_app_url(u);

    // The screen follows the validator, through the poller's events.
    wait_page(port, "no validator: one of the app's screens", Duration::from_secs(60), app_screen);
    let params = node_ui::UiParams { bind: ([127, 0, 0, 1], 0).into(), lan: false, data: DataDir::new(app.data()) };
    let scenario = Scenario::parse("final").unwrap();
    let fake = node_ui::start(params, Arc::new(FakeNode::on(scenario, Machine::Pc))).unwrap();
    let page = format!("http://{}/", fake.local_addr);
    wait_page(port, "a validator started: its page", Duration::from_secs(60), |u| u.starts_with(&page));
    // Signed in, as the app (rc.10: with a second sign-in header WebView2
    // sent none, and the window was never signed in).
    // With the app's release, sent in the sign-in address on Windows.
    app.menu("js fetch('/api/v1/session').then(r => r.json()).then(j => { window.signedIn = j.authenticated + ' ' + j.app + ' ' + j.app_release; })");
    std::thread::sleep(Duration::from_secs(2));
    app.menu("js window.signedIn");
    app.wait_log(&format!(r#"QA: js: "true true {}""#, validator_app::RELEASE));
    drop(fake);
    wait_page(port, "it stopped: the app's screen again", Duration::from_secs(90), app_screen);

    // The close button: the window goes, the app stays. The first close
    // says once that the validator runs in the background (rc.10): a
    // message box with OK, marked in the app's own folder.
    let main = app.main_window();
    // SAFETY: a message to the app's own window.
    assert_ne!(unsafe { PostMessageW(main.hwnd, WM_CLOSE, 0, 0) }, 0);
    app.wait_log("window: closed (its close button)");
    app.wait_log("window: the first close, the notice that the validator runs in the background");
    let notice = wait_for("the notice", Duration::from_secs(20), || message_box(pid));
    let said = message_text(notice.hwnd);
    println!("notice: {said:?}");
    assert_eq!(
        said,
        "The validator runs in the background.\n\nClosing this window doesn't stop it. The 6529 Validator logo by the clock opens it again."
    );
    assert!(app.dir.join("lad").join(NAME).join(validator_app::window::BACKGROUND_TOLD).exists());
    // Closed as Esc or its title bar's X closes it (a posted WM_COMMAND
    // IDOK leaves a message box of one OK button open).
    // SAFETY: a message to the app's own window.
    assert_ne!(unsafe { PostMessageW(notice.hwnd, WM_CLOSE, 0, 0) }, 0);
    wait_for("the notice goes", Duration::from_secs(20), || message_box(pid).is_none().then_some(()));
    wait_for("the window goes", Duration::from_secs(20), || {
        (!windows_of(pid).iter().any(|w| w.title == NAME && w.visible)).then_some(())
    });
    app.alive();

    // Another start: through the event loop (a user event), the window
    // opens again, then comes forward.
    app.start_again();
    app.wait_log("window: opened (another start of the app)");
    app.main_window();
    app.start_again();
    app.wait_log("window: brought forward (another start of the app)");

    // The menu's items by name (the debug build's VALIDATOR_APP_QA_MENU),
    // through the code a click reaches, whatever their order in the menu.
    app.menu("open");
    app.wait_log("window: brought forward (Open 6529 Validator in the menu)");
    app.menu("log");
    app.wait_log("window: brought forward (Show the log in the menu)");
    // Quit app with no window open: only the event loop's own window's
    // paint messages end its batches then.
    let main = app.main_window();
    // SAFETY: as above.
    assert_ne!(unsafe { PostMessageW(main.hwnd, WM_CLOSE, 0, 0) }, 0);
    app.wait_log("window: closed (its close button)");
    std::thread::sleep(Duration::from_secs(2));
    app.alive();
    // Once: no notice at this close.
    assert!(message_box(pid).is_none(), "a second notice");
    assert_eq!(app.log().matches("the notice that the validator runs in the background").count(), 1);
    app.menu("quit");
    let status = wait_for("Quit app ends the app", Duration::from_secs(30), || app.child.try_wait().unwrap());
    assert!(status.success(), "{status}");
    assert!(app.log().contains(&format!("[{pid}] exit: Quit app in the menu")), "{}", app.log());
    println!("log: exit: Quit app in the menu ({status})");
}
