//! "Keep this computer awake while plugged in" (rc.27, `[node] keep_awake`,
//! on by default on a Mac or a Windows PC): while `validator run` runs, it
//! keeps the computer from sleeping on AC power, so the validator signs and
//! votes all day. Nothing in the system's settings changes: the request ends
//! when the switch goes off, on battery, and when the validator stops. The
//! screen still turns off, and a laptop's lid still puts it to sleep.
//!
//! - macOS: a child `caffeinate -s -w <the validator's process>`, a
//!   system-sleep assertion macOS honors only on AC power, which also ends
//!   when the validator does, a crash included. The power source comes
//!   from `pmset -g batt`, once a minute.
//! - Windows: a power request (`PowerCreateRequest`) set as
//!   `PowerRequestSystemRequired` while on AC power, and cleared and
//!   closed otherwise. Windows drops it when someone puts the PC to sleep
//!   (Start › Sleep, the power button, the lid), so while held it is made
//!   again once a minute: a new request set before the old one is cleared,
//!   so none is ever missing ([`Requests`]).
//! - Linux: nothing. Keeping a Linux computer awake from a service account
//!   needs a login session or a polkit rule, and the switch isn't offered.
//!
//! On a Mac, `fdesetup isactive` says whether FileVault is on (at start,
//! then hourly): after a restart such a Mac waits for a password before
//! anything starts, so the page says so. It runs without privileges.
//!
//! The thread reads the switch in config.toml every [`SWITCH_EVERY`], so
//! Settings' switch is in effect within seconds; the page reads what it
//! does in the status ([`node::Node::set_power`]).

use node_api::status::PowerView;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often config.toml's switch is read again.
pub const SWITCH_EVERY: Duration = Duration::from_secs(10);
/// How often the power source is asked (`pmset` is a process on a Mac), and
/// a Windows request is made again.
pub const POWER_EVERY: Duration = Duration::from_secs(60);
/// How often FileVault is asked again (macOS).
pub const FILEVAULT_EVERY: Duration = Duration::from_secs(3600);

/// The power source, as the system says it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Power {
    /// Running on battery now.
    pub on_battery: bool,
    /// It has a battery at all: a laptop.
    pub battery: bool,
}

/// Why the system didn't keep the computer awake: the page's words, and
/// the details for the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// One sentence for the page, in this system's name.
    pub words: String,
    /// What the system said, for the log.
    pub log: String,
}

/// What the keeper asks of the system; tests give it a fake.
pub trait System {
    /// The power source, or `None` when the system doesn't say.
    fn power(&mut self) -> Option<Power>;
    /// Keeps the computer awake from now on, or says why it can't.
    ///
    /// # Errors
    ///
    /// The system refused.
    fn hold(&mut self) -> Result<(), Refused>;
    /// Lets it sleep again.
    fn release(&mut self);
    /// Whether the hold is in place.
    ///
    /// # Errors
    ///
    /// It ended by itself since the last pass (a `caffeinate` that exited),
    /// and is no longer in place.
    fn holding(&mut self) -> Result<bool, Refused>;
    /// Makes a hold in place again, once a minute (Windows drops a request
    /// when someone puts the PC to sleep), the new one in place before the
    /// old one goes.
    ///
    /// # Errors
    ///
    /// The system refused a new one; the old one stays in place, and it is
    /// tried again at the next pass.
    fn refresh(&mut self) -> Result<(), Refused> {
        Ok(())
    }
    /// FileVault on (macOS), or `None` where the system doesn't say.
    fn filevault(&mut self) -> Option<bool>;
}

/// Whether to keep the computer awake: the switch on, and not on battery.
/// A power source the system doesn't name counts as plugged in, as a
/// desktop is.
pub fn wanted(switch: bool, power: Option<Power>) -> bool {
    switch && !power.is_some_and(|p| p.on_battery)
}

/// The keeper: [`wanted`] made so on the system, and what the page shows.
pub struct Keeper<S: System> {
    sys: S,
    view: PowerView,
    power: Option<Power>,
    power_at: Option<Instant>,
    filevault_at: Option<Instant>,
    /// The last refusal logged, so each is logged once.
    logged: Option<String>,
    /// A hold in place that couldn't be made again: tried at each pass
    /// until it is.
    remake: bool,
}

impl<S: System> Keeper<S> {
    /// A keeper that holds nothing yet.
    pub fn new(sys: S) -> Self {
        Keeper {
            sys,
            view: PowerView::default(),
            power: None,
            power_at: None,
            filevault_at: None,
            logged: None,
            remake: false,
        }
    }

    /// One pass at `now`, with the switch as config.toml has it: the power
    /// source and FileVault when due, then hold, make the hold again, or
    /// release.
    pub fn step(&mut self, switch: bool, now: Instant) {
        let asked = self.power_at.is_none_or(|t| now.duration_since(t) >= POWER_EVERY);
        if asked {
            self.power = self.sys.power();
            self.power_at = Some(now);
        }
        if self.filevault_at.is_none_or(|t| now.duration_since(t) >= FILEVAULT_EVERY) {
            if let Some(on) = self.sys.filevault() {
                self.view.filevault = on;
            }
            self.filevault_at = Some(now);
        }
        let p = self.power.unwrap_or_default();
        self.view.on_battery = p.on_battery;
        self.view.battery = p.battery;
        let want = wanted(switch, self.power);
        let held = match self.sys.holding() {
            Ok(h) => h,
            // Ended by itself while wanted: said, and made again at the
            // next pass. Unwanted, there is nothing to say.
            Err(r) if want => {
                self.remake = false;
                self.refused(r);
                return;
            }
            Err(_) => false,
        };
        if !want {
            if held {
                self.sys.release();
                tracing::info!(
                    "this computer may sleep again: {}",
                    if switch { "it runs on battery" } else { "Keep this computer awake is off" }
                );
            }
            self.view.kept_awake = false;
            self.view.problem = None;
            self.logged = None;
            self.remake = false;
            return;
        }
        let made = if held {
            if asked || self.remake {
                self.sys.refresh()
            } else {
                Ok(())
            }
        } else {
            self.sys.hold().inspect(|_| tracing::info!("keeping this computer awake while it is plugged in"))
        };
        match made {
            Ok(()) => {
                self.view.kept_awake = true;
                self.view.problem = None;
                self.logged = None;
                self.remake = false;
            }
            // Tried again at the next pass: a new hold, or, with one in
            // place, making it again.
            Err(r) => {
                self.remake = held;
                self.refused(r);
            }
        }
    }

    /// A refusal: on the page, and in the log once.
    fn refused(&mut self, r: Refused) {
        if self.logged.as_deref() != Some(r.log.as_str()) {
            tracing::warn!("this computer can't be kept awake: {}", r.log);
            self.logged = Some(r.log);
        }
        self.view.kept_awake = false;
        self.view.problem = Some(r.words);
    }

    /// What the page shows.
    pub fn view(&self) -> PowerView {
        self.view.clone()
    }

    /// The validator stops: lets the computer sleep again.
    pub fn finish(&mut self) {
        if self.sys.holding() == Ok(true) {
            self.sys.release();
        }
        self.view.kept_awake = false;
    }
}

/// `pmset -g batt`'s answer: the source it draws from now, and whether a
/// battery is listed. `None` for anything else.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_pmset(out: &str) -> Option<Power> {
    let first = out.lines().next()?;
    let source = first.split('\'').nth(1)?;
    Some(Power {
        on_battery: source == "Battery Power",
        battery: out.lines().skip(1).any(|l| l.contains("InternalBattery")),
    })
}

/// `fdesetup isactive`'s answer: `true` or `false`, else `None`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_fdesetup(out: &str) -> Option<bool> {
    match out.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// The calls behind a Windows power request (`PowerCreateRequest`,
/// `PowerSetRequest`, `PowerClearRequest`, `CloseHandle`); tests give it
/// a fake.
#[cfg_attr(not(windows), allow(dead_code))]
pub trait RequestApi {
    /// A request's handle.
    type Handle: Copy;
    /// A new request, not yet set.
    ///
    /// # Errors
    ///
    /// Windows refused.
    fn create(&mut self) -> Result<Self::Handle, Refused>;
    /// Sets it: Windows keeps the computer awake while any is set.
    ///
    /// # Errors
    ///
    /// Windows refused.
    fn set(&mut self, h: Self::Handle) -> Result<(), Refused>;
    /// Clears it.
    fn clear(&mut self, h: Self::Handle);
    /// Closes its handle.
    fn close(&mut self, h: Self::Handle);
}

/// Windows' hold: one request set while held. Made again by setting a new
/// request before the old one is cleared and closed, so at no moment is
/// none set; if Windows refuses the new one, the old one stays.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct Requests<A: RequestApi> {
    api: A,
    held: Option<A::Handle>,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl<A: RequestApi> Requests<A> {
    pub fn new(api: A) -> Self {
        Requests { api, held: None }
    }

    /// A new request, set; closed again if Windows won't set it.
    fn make(&mut self) -> Result<A::Handle, Refused> {
        let h = self.api.create()?;
        if let Err(r) = self.api.set(h) {
            self.api.close(h);
            return Err(r);
        }
        Ok(h)
    }

    /// # Errors
    ///
    /// Windows refused.
    pub fn hold(&mut self) -> Result<(), Refused> {
        if self.held.is_none() {
            self.held = Some(self.make()?);
        }
        Ok(())
    }

    pub fn release(&mut self) {
        if let Some(h) = self.held.take() {
            self.api.clear(h);
            self.api.close(h);
        }
    }

    pub fn holding(&self) -> bool {
        self.held.is_some()
    }

    /// Make before break: the new request is set before the old one is
    /// cleared.
    ///
    /// # Errors
    ///
    /// Windows refused the new one; the old one is still held.
    pub fn refresh(&mut self) -> Result<(), Refused> {
        let Some(old) = self.held else { return self.hold() };
        let new = self.make()?;
        self.api.clear(old);
        self.api.close(old);
        self.held = Some(new);
        Ok(())
    }
}

impl<A: RequestApi> Drop for Requests<A> {
    fn drop(&mut self) {
        self.release();
    }
}

/// The keep-awake thread of a running validator.
pub struct KeepAwake {
    view: Arc<Mutex<PowerView>>,
    done: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl KeepAwake {
    /// What the status reads ([`node::Node::set_power`]).
    pub fn source(&self) -> node::PowerSource {
        let view = self.view.clone();
        Arc::new(move || Some(view.lock().unwrap_or_else(|p| p.into_inner()).clone()))
    }

    /// The validator stops: the thread lets the computer sleep again and
    /// ends, before this returns.
    pub fn finish(mut self) {
        self.done.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for KeepAwake {
    /// Dropped without [`KeepAwake::finish`] (an early return): the thread
    /// lets go at its next look, within a quarter of a second.
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
    }
}

/// Starts the thread on a Mac or a Windows PC, which reads the switch in
/// `config` (config.toml) every [`SWITCH_EVERY`]; `None` elsewhere. It
/// stops with `stop` or [`KeepAwake::finish`].
pub fn start(config: PathBuf, stop: Arc<AtomicBool>) -> Option<KeepAwake> {
    let sys = os::System::new()?;
    start_with(sys, config, stop, std::env::consts::OS, SWITCH_EVERY)
}

/// [`start`] with any [`System`], on `os`, reading the switch `every`.
pub fn start_with<S: System + Send + 'static>(
    sys: S,
    config: PathBuf,
    stop: Arc<AtomicBool>,
    os: &'static str,
    every: Duration,
) -> Option<KeepAwake> {
    let view = Arc::new(Mutex::new(PowerView::default()));
    let done = Arc::new(AtomicBool::new(false));
    let (v, d) = (view.clone(), done.clone());
    let spawned = std::thread::Builder::new().name("validator-keep-awake".into()).spawn(move || {
        let mut keeper = Keeper::new(sys);
        let mut switch = false;
        let mut next = Instant::now();
        while !stop.load(Ordering::SeqCst) && !d.load(Ordering::SeqCst) {
            let now = Instant::now();
            if now >= next {
                // A file that doesn't read keeps the switch as it was.
                if let Ok(c) = node_api::Config::load(&config) {
                    switch = c.keeps_awake(os);
                }
                keeper.step(switch, now);
                *v.lock().unwrap_or_else(|p| p.into_inner()) = keeper.view();
                next = now + every;
            }
            std::thread::sleep(Duration::from_millis(250).min(every));
        }
        keeper.finish();
        *v.lock().unwrap_or_else(|p| p.into_inner()) = keeper.view();
    });
    match spawned {
        Ok(t) => Some(KeepAwake { view, done, thread: Some(t) }),
        Err(e) => {
            tracing::warn!("Keep this computer awake can't start: {e}");
            None
        }
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::{parse_fdesetup, parse_pmset, Power, Refused};
    use std::process::{Child, Command, Stdio};

    /// The page's words when macOS doesn't keep it awake.
    const WORDS: &str = "macOS didn't take the request to stay awake.";

    /// `caffeinate -s -w <pid>` while held.
    pub struct System {
        child: Option<Child>,
    }

    impl System {
        pub fn new() -> Option<Self> {
            Some(System { child: None })
        }
    }

    fn quiet(c: &mut Command) -> &mut Command {
        c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
    }

    fn refused(log: String) -> Refused {
        Refused { words: WORDS.into(), log }
    }

    impl super::System for System {
        fn power(&mut self) -> Option<Power> {
            let out = Command::new("/usr/bin/pmset").args(["-g", "batt"]).stdin(Stdio::null()).output().ok()?;
            parse_pmset(&String::from_utf8_lossy(&out.stdout))
        }

        fn hold(&mut self) -> Result<(), Refused> {
            let pid = std::process::id().to_string();
            let mut child = quiet(Command::new("/usr/bin/caffeinate").args(["-s", "-w", &pid]))
                .spawn()
                .map_err(|e| refused(format!("caffeinate didn't start ({e})")))?;
            // One that can't hold the assertion ends at once.
            std::thread::sleep(std::time::Duration::from_millis(200));
            if let Ok(Some(status)) = child.try_wait() {
                return Err(refused(format!("caffeinate ended at once ({status})")));
            }
            self.child = Some(child);
            Ok(())
        }

        fn release(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }

        fn holding(&mut self) -> Result<bool, Refused> {
            let Some(c) = self.child.as_mut() else { return Ok(false) };
            match c.try_wait() {
                Ok(None) => Ok(true),
                Ok(Some(status)) => {
                    self.child = None;
                    Err(refused(format!("caffeinate ended by itself ({status})")))
                }
                Err(e) => {
                    self.child = None;
                    Err(refused(format!("caffeinate can't be asked ({e})")))
                }
            }
        }

        fn filevault(&mut self) -> Option<bool> {
            let out = Command::new("/usr/bin/fdesetup").arg("isactive").stdin(Stdio::null()).output().ok()?;
            parse_fdesetup(&String::from_utf8_lossy(&out.stdout))
        }
    }

    impl Drop for System {
        fn drop(&mut self) {
            super::System::release(self);
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod os {
    use super::{Power, Refused};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Power::{
        GetSystemPowerStatus, PowerClearRequest, PowerCreateRequest, PowerRequestSystemRequired, PowerSetRequest,
        SYSTEM_POWER_STATUS,
    };
    use windows_sys::Win32::System::Threading::{POWER_REQUEST_CONTEXT_SIMPLE_STRING, REASON_CONTEXT};

    /// `POWER_REQUEST_CONTEXT_VERSION` (SystemServices, a feature this
    /// crate doesn't take for one constant).
    const CONTEXT_VERSION: u32 = 0;

    /// What `powercfg /requests` shows for it.
    const REASON: &str = "6529 Validator keeps this computer awake while plugged in";

    /// The page's words and the log's for the error Windows just gave.
    fn refused(what: &str) -> Refused {
        let e = std::io::Error::last_os_error();
        let code = e.raw_os_error().unwrap_or(0);
        Refused {
            words: format!("Windows didn't take the request to stay awake (Windows error {code})."),
            log: format!("{what}: {e}"),
        }
    }

    /// The calls behind [`super::Requests`]. The reason a request points
    /// to lives as long as this.
    struct Api {
        /// [`REASON`], UTF-16 and ended by a zero.
        reason: Vec<u16>,
    }

    impl super::RequestApi for Api {
        type Handle = HANDLE;

        fn create(&mut self) -> Result<HANDLE, Refused> {
            let mut ctx = REASON_CONTEXT {
                Version: CONTEXT_VERSION,
                Flags: POWER_REQUEST_CONTEXT_SIMPLE_STRING,
                ..REASON_CONTEXT::default()
            };
            ctx.Reason.SimpleReasonString = self.reason.as_mut_ptr();
            // SAFETY: `ctx` lives through the call, and the reason it
            // points to as long as any request.
            let h = unsafe { PowerCreateRequest(&ctx) };
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                return Err(refused("PowerCreateRequest"));
            }
            Ok(h)
        }

        fn set(&mut self, h: HANDLE) -> Result<(), Refused> {
            // SAFETY: a request `create` made and not yet closed.
            if unsafe { PowerSetRequest(h, PowerRequestSystemRequired) } == 0 {
                return Err(refused("PowerSetRequest"));
            }
            Ok(())
        }

        fn clear(&mut self, h: HANDLE) {
            // SAFETY: as in `set`.
            unsafe { PowerClearRequest(h, PowerRequestSystemRequired) };
        }

        fn close(&mut self, h: HANDLE) {
            // SAFETY: closed once; `Requests` forgets it here.
            unsafe { CloseHandle(h) };
        }
    }

    /// The request set while held ([`super::Requests`]), cleared and
    /// closed when the System drops.
    pub struct System {
        requests: super::Requests<Api>,
    }

    // SAFETY: the handles are kernel objects'; the thread that owns the
    // System is the only one that uses them.
    unsafe impl Send for System {}

    impl System {
        pub fn new() -> Option<Self> {
            let reason = REASON.encode_utf16().chain(std::iter::once(0)).collect();
            Some(System { requests: super::Requests::new(Api { reason }) })
        }
    }

    impl super::System for System {
        fn power(&mut self) -> Option<Power> {
            let mut s = SYSTEM_POWER_STATUS {
                ACLineStatus: 0,
                BatteryFlag: 0,
                BatteryLifePercent: 0,
                SystemStatusFlag: 0,
                BatteryLifeTime: 0,
                BatteryFullLifeTime: 0,
            };
            // SAFETY: the call fills the struct it is handed, which
            // outlives it.
            if unsafe { GetSystemPowerStatus(&mut s) } == 0 {
                return None;
            }
            Some(super::windows_power(s.ACLineStatus, s.BatteryFlag))
        }

        fn hold(&mut self) -> Result<(), Refused> {
            self.requests.hold()
        }

        fn release(&mut self) {
            self.requests.release();
        }

        fn holding(&mut self) -> Result<bool, Refused> {
            Ok(self.requests.holding())
        }

        /// Windows drops a request when someone puts the PC to sleep: a
        /// new one, set before the old one is cleared.
        fn refresh(&mut self) -> Result<(), Refused> {
            self.requests.refresh()
        }

        fn filevault(&mut self) -> Option<bool> {
            None
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod os {
    /// Nothing to hold here ([`super::start`] returns `None`).
    pub struct System;

    impl System {
        pub fn new() -> Option<Self> {
            None
        }
    }

    impl super::System for System {
        fn power(&mut self) -> Option<super::Power> {
            None
        }
        fn hold(&mut self) -> Result<(), super::Refused> {
            Err(super::Refused { words: String::new(), log: "not on this system".into() })
        }
        fn release(&mut self) {}
        fn holding(&mut self) -> Result<bool, super::Refused> {
            Ok(false)
        }
        fn filevault(&mut self) -> Option<bool> {
            None
        }
    }
}

/// `GetSystemPowerStatus`'s two fields as a [`Power`]: `ACLineStatus` 0 is
/// on battery (1 plugged in, 255 unknown); `BatteryFlag` 128 is no system
/// battery, 255 unknown.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_power(ac_line: u8, battery_flag: u8) -> Power {
    Power { on_battery: ac_line == 0, battery: battery_flag != 128 && battery_flag != 255 }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the fake system answers, and what it was asked.
    #[derive(Default)]
    struct State {
        power: Option<Power>,
        filevault: Option<bool>,
        refuse: Option<String>,
        refuse_refresh: bool,
        ended: bool,
        held: bool,
        holds: u32,
        releases: u32,
        refreshes: u32,
        power_asks: u32,
        filevault_asks: u32,
    }

    /// A system the test changes while the keeper runs, on its thread too.
    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<State>>);

    impl Fake {
        fn with(power: Option<Power>) -> Self {
            let f = Fake::default();
            f.set(|s| s.power = power);
            f
        }
        fn set(&self, change: impl FnOnce(&mut State)) {
            change(&mut self.0.lock().unwrap());
        }
        fn get<T>(&self, read: impl FnOnce(&State) -> T) -> T {
            read(&self.0.lock().unwrap())
        }
    }

    fn refusal(words: &str) -> Refused {
        Refused { words: words.into(), log: format!("log: {words}") }
    }

    impl System for Fake {
        fn power(&mut self) -> Option<Power> {
            let mut s = self.0.lock().unwrap();
            s.power_asks += 1;
            s.power
        }
        fn hold(&mut self) -> Result<(), Refused> {
            let mut s = self.0.lock().unwrap();
            if let Some(why) = &s.refuse {
                return Err(refusal(why));
            }
            s.held = true;
            s.holds += 1;
            Ok(())
        }
        fn release(&mut self) {
            let mut s = self.0.lock().unwrap();
            s.held = false;
            s.releases += 1;
        }
        fn holding(&mut self) -> Result<bool, Refused> {
            let mut s = self.0.lock().unwrap();
            if s.ended {
                s.ended = false;
                s.held = false;
                return Err(refusal("It ended by itself."));
            }
            Ok(s.held)
        }
        fn refresh(&mut self) -> Result<(), Refused> {
            let mut s = self.0.lock().unwrap();
            s.refreshes += 1;
            if s.refuse_refresh {
                // The old hold stays (make before break).
                return Err(refusal("Windows didn't take the request to stay awake (Windows error 5)."));
            }
            Ok(())
        }
        fn filevault(&mut self) -> Option<bool> {
            let mut s = self.0.lock().unwrap();
            s.filevault_asks += 1;
            s.filevault
        }
    }

    const PLUGGED: Power = Power { on_battery: false, battery: true };
    const BATTERY: Power = Power { on_battery: true, battery: true };

    #[test]
    fn awake_only_with_the_switch_on_and_not_on_battery() {
        assert!(wanted(true, Some(PLUGGED)));
        assert!(wanted(true, Some(Power::default())), "a desktop");
        assert!(wanted(true, None), "a power source the system doesn't name counts as plugged in");
        assert!(!wanted(true, Some(BATTERY)));
        assert!(!wanted(false, Some(PLUGGED)));
        assert!(!wanted(false, None));
    }

    /// The switch turned on, off and on again, and the validator stopping:
    /// held and released each time, and what the page shows.
    #[test]
    fn the_keeper_holds_while_on_and_plugged_in_and_releases_otherwise() {
        let f = Fake::with(Some(PLUGGED));
        let t0 = Instant::now();
        let mut k = Keeper::new(f.clone());
        k.step(false, t0);
        assert_eq!(k.view(), PowerView { battery: true, ..PowerView::default() }, "off: nothing held");
        k.step(true, t0 + SWITCH_EVERY);
        assert!(k.view().kept_awake && f.get(|s| s.held));
        k.step(true, t0 + 2 * SWITCH_EVERY);
        assert_eq!(f.get(|s| s.holds), 1, "held once");
        k.step(false, t0 + 3 * SWITCH_EVERY);
        assert!(!k.view().kept_awake && !f.get(|s| s.held));
        k.step(true, t0 + 4 * SWITCH_EVERY);
        assert!(f.get(|s| s.held));
        k.finish();
        assert!(!k.view().kept_awake, "the validator stops: released");
        assert_eq!(f.get(|s| (s.holds, s.releases, s.held)), (2, 2, false));
    }

    /// On battery it lets go, and holds again once plugged in, each seen
    /// when the power source is next asked, once a minute.
    #[test]
    fn on_battery_it_lets_go_and_holds_again_when_plugged_in() {
        let f = Fake::with(Some(PLUGGED));
        let t0 = Instant::now();
        let mut k = Keeper::new(f.clone());
        k.step(true, t0);
        assert!(k.view().kept_awake);
        f.set(|s| s.power = Some(BATTERY));
        k.step(true, t0 + SWITCH_EVERY);
        assert!(k.view().kept_awake, "the source is asked once a minute");
        k.step(true, t0 + POWER_EVERY);
        let v = k.view();
        assert!(!v.kept_awake && v.on_battery && v.battery && v.problem.is_none(), "{v:?}");
        assert!(!f.get(|s| s.held));
        f.set(|s| s.power = Some(PLUGGED));
        k.step(true, t0 + POWER_EVERY + SWITCH_EVERY);
        assert!(!k.view().kept_awake);
        k.step(true, t0 + 2 * POWER_EVERY);
        assert!(k.view().kept_awake && !k.view().on_battery);
        assert_eq!(f.get(|s| (s.power_asks, s.holds, s.releases)), (3, 2, 1));
    }

    /// While held, the hold is made again once a minute, when the power
    /// source is asked (Windows drops a request at a sleep someone asked
    /// for). A refusal then is said; the old hold stays, and making it again
    /// is tried at each pass until it works.
    #[test]
    fn a_hold_is_made_again_once_a_minute() {
        let f = Fake::with(Some(PLUGGED));
        let t0 = Instant::now();
        let mut k = Keeper::new(f.clone());
        k.step(true, t0);
        for i in 1..6 {
            k.step(true, t0 + i * SWITCH_EVERY);
        }
        assert_eq!(f.get(|s| s.refreshes), 0, "within the first minute");
        k.step(true, t0 + POWER_EVERY);
        k.step(true, t0 + POWER_EVERY + SWITCH_EVERY);
        k.step(true, t0 + 2 * POWER_EVERY);
        assert_eq!(f.get(|s| (s.refreshes, s.holds)), (2, 1));
        assert!(k.view().kept_awake);
        f.set(|s| s.refuse_refresh = true);
        k.step(true, t0 + 3 * POWER_EVERY);
        let v = k.view();
        assert!(!v.kept_awake);
        assert_eq!(v.problem.as_deref(), Some("Windows didn't take the request to stay awake (Windows error 5)."));
        assert!(f.get(|s| s.held), "the old hold stays");
        k.step(true, t0 + 3 * POWER_EVERY + SWITCH_EVERY);
        assert_eq!(f.get(|s| s.refreshes), 4, "tried again at the next pass");
        assert!(k.view().problem.is_some(), "said until it works");
        f.set(|s| s.refuse_refresh = false);
        k.step(true, t0 + 3 * POWER_EVERY + 2 * SWITCH_EVERY);
        assert_eq!((k.view().kept_awake, k.view().problem), (true, None));
        k.step(true, t0 + 3 * POWER_EVERY + 3 * SWITCH_EVERY);
        assert_eq!(f.get(|s| (s.refreshes, s.holds, s.releases)), (5, 1, 0), "made again, never let go");
    }

    /// A refused remake, then the switch turned off: let go, nothing said,
    /// and no remake once it is back on.
    #[test]
    fn a_refused_remake_ends_with_the_switch() {
        let f = Fake::with(Some(PLUGGED));
        let t0 = Instant::now();
        let mut k = Keeper::new(f.clone());
        k.step(true, t0);
        f.set(|s| s.refuse_refresh = true);
        k.step(true, t0 + POWER_EVERY);
        assert!(k.view().problem.is_some());
        k.step(false, t0 + POWER_EVERY + SWITCH_EVERY);
        assert_eq!((k.view().kept_awake, k.view().problem), (false, None));
        assert!(!f.get(|s| s.held));
        f.set(|s| s.refuse_refresh = false);
        k.step(true, t0 + POWER_EVERY + 2 * SWITCH_EVERY);
        assert!(k.view().kept_awake);
        assert_eq!(f.get(|s| (s.refreshes, s.holds)), (1, 2), "held anew, not remade");
    }

    /// A refused request: said on the page, tried again at each pass, and
    /// cleared once it works or the switch goes off.
    #[test]
    fn a_refused_request_is_said_and_tried_again() {
        let f = Fake::with(None);
        f.set(|s| s.refuse = Some("macOS didn't take the request to stay awake.".into()));
        let t0 = Instant::now();
        let mut k = Keeper::new(f.clone());
        k.step(true, t0);
        let v = k.view();
        assert!(!v.kept_awake);
        assert_eq!(v.problem.as_deref(), Some("macOS didn't take the request to stay awake."));
        k.step(false, t0 + SWITCH_EVERY);
        assert_eq!(k.view().problem, None, "off: nothing to say");
        k.step(true, t0 + 2 * SWITCH_EVERY);
        assert!(k.view().problem.is_some());
        f.set(|s| s.refuse = None);
        k.step(true, t0 + 3 * SWITCH_EVERY);
        assert_eq!((k.view().kept_awake, k.view().problem), (true, None));
    }

    /// A hold that ended by itself (a `caffeinate` that exited) is said,
    /// and made again at the next pass.
    #[test]
    fn a_hold_that_ended_by_itself_is_said_and_made_again() {
        let f = Fake::with(Some(Power::default()));
        let t0 = Instant::now();
        let mut k = Keeper::new(f.clone());
        k.step(true, t0);
        f.set(|s| s.ended = true);
        k.step(true, t0 + SWITCH_EVERY);
        assert_eq!(k.view().problem.as_deref(), Some("It ended by itself."));
        assert!(!k.view().kept_awake);
        k.step(true, t0 + 2 * SWITCH_EVERY);
        assert_eq!((k.view().kept_awake, k.view().problem), (true, None));
        assert_eq!(f.get(|s| s.holds), 2);
    }

    /// A hold that ended by itself as the switch goes off, or on battery:
    /// nothing to say, not even for a pass, and nothing held again.
    #[test]
    fn a_hold_that_ended_while_unwanted_says_nothing() {
        let f = Fake::with(Some(PLUGGED));
        let t0 = Instant::now();
        let mut k = Keeper::new(f.clone());
        k.step(true, t0);
        f.set(|s| s.ended = true);
        k.step(false, t0 + SWITCH_EVERY);
        assert_eq!((k.view().kept_awake, k.view().problem), (false, None));
        k.step(true, t0 + 2 * SWITCH_EVERY);
        f.set(|s| {
            s.ended = true;
            s.power = Some(BATTERY);
        });
        k.step(true, t0 + POWER_EVERY);
        assert_eq!((k.view().kept_awake, k.view().problem), (false, None));
        assert_eq!(f.get(|s| (s.holds, s.releases, s.held)), (2, 0, false), "nothing left to let go");
    }

    /// FileVault is asked at the start, then hourly; a system that doesn't
    /// say leaves it as it was.
    #[test]
    fn filevault_is_asked_hourly() {
        let f = Fake::default();
        f.set(|s| s.filevault = Some(true));
        let t0 = Instant::now();
        let mut k = Keeper::new(f.clone());
        k.step(false, t0);
        assert!(k.view().filevault);
        k.step(false, t0 + SWITCH_EVERY);
        k.step(false, t0 + FILEVAULT_EVERY - SWITCH_EVERY);
        assert_eq!(f.get(|s| s.filevault_asks), 1);
        f.set(|s| s.filevault = None);
        k.step(false, t0 + FILEVAULT_EVERY);
        assert!(k.view().filevault, "kept");
        f.set(|s| s.filevault = Some(false));
        k.step(false, t0 + 2 * FILEVAULT_EVERY);
        assert!(!k.view().filevault);
        assert_eq!(f.get(|s| s.filevault_asks), 3);
    }

    /// Waits up to two seconds for `ok`.
    fn soon(ok: impl Fn() -> bool) -> bool {
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until {
            if ok() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        ok()
    }

    /// The thread: config.toml's switch turned on and off holds and
    /// releases; a file that doesn't read keeps the switch; the status reads
    /// what it does; stop and finish both release, and finish waits.
    #[test]
    fn the_thread_follows_the_file_and_lets_go_when_the_validator_stops() {
        let dir = std::env::temp_dir().join(format!("validator-keepawake-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.toml");
        std::fs::write(&config, "[node]\nkeep_awake = true\n").unwrap();
        let f = Fake::with(Some(Power::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let every = Duration::from_millis(20);
        let a = start_with(f.clone(), config.clone(), stop.clone(), "macos", every).unwrap();
        let source = a.source();
        assert!(soon(|| f.get(|s| s.held)), "on: held");
        assert!(soon(|| source().is_some_and(|v| v.kept_awake)), "the status reads it");
        std::fs::write(&config, "[node]\nkeep_awake = false\n").unwrap();
        assert!(soon(|| !f.get(|s| s.held)), "off: released");
        std::fs::write(&config, "[node]\nkeep_awake = true\n").unwrap();
        assert!(soon(|| f.get(|s| s.held)));
        std::fs::write(&config, "[node\nnot toml").unwrap();
        std::thread::sleep(every * 5);
        assert!(f.get(|s| s.held), "a file that doesn't read keeps the switch");
        // Absent on a Mac: on.
        std::fs::write(&config, "").unwrap();
        std::thread::sleep(every * 5);
        assert!(f.get(|s| s.held), "on by default on a Mac");
        stop.store(true, Ordering::SeqCst);
        assert!(soon(|| !f.get(|s| s.held)), "the validator stops: released");
        a.finish();
        // finish releases and waits for the thread.
        let g = Fake::with(Some(Power::default()));
        let b = start_with(g.clone(), config.clone(), Arc::new(AtomicBool::new(false)), "macos", every).unwrap();
        assert!(soon(|| g.get(|s| s.held)));
        b.finish();
        assert!(!g.get(|s| s.held), "released before finish returns");
        // Dropped without finish: the thread lets go by itself.
        let h = Fake::with(Some(Power::default()));
        let dropped = start_with(h.clone(), config.clone(), Arc::new(AtomicBool::new(false)), "macos", every).unwrap();
        assert!(soon(|| h.get(|s| s.held)));
        drop(dropped);
        assert!(soon(|| h.get(|s| !s.held && s.releases == 1)));
        // Off by default on Linux, and on a devnet.
        let l = Fake::with(Some(Power::default()));
        let c = start_with(l.clone(), config.clone(), Arc::new(AtomicBool::new(false)), "linux", every).unwrap();
        std::thread::sleep(every * 5);
        assert!(!l.get(|s| s.held));
        c.finish();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pmset_and_fdesetup_answers_read() {
        let laptop_ac = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1234567)\t100%; charged; 0:00 remaining present: true\n";
        assert_eq!(parse_pmset(laptop_ac), Some(Power { on_battery: false, battery: true }));
        let laptop_bat =
            "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1234567)\t87%; discharging; 5:12 remaining present: true\n";
        assert_eq!(parse_pmset(laptop_bat), Some(Power { on_battery: true, battery: true }));
        // A Mac mini, as the CI Mac answers.
        assert_eq!(parse_pmset("Now drawing from 'AC Power'\n"), Some(Power { on_battery: false, battery: false }));
        assert_eq!(parse_pmset("Now drawing from 'UPS Power'\n"), Some(Power { on_battery: false, battery: false }));
        assert_eq!(parse_pmset(""), None);
        assert_eq!(parse_pmset("pmset: command failed\n"), None);
        assert_eq!(parse_fdesetup("true\n"), Some(true));
        assert_eq!(parse_fdesetup("false\n"), Some(false));
        assert_eq!(parse_fdesetup(""), None);
        assert_eq!(parse_fdesetup("Error: something\n"), None);
    }

    #[test]
    fn windows_power_status_reads() {
        assert_eq!(windows_power(1, 128), Power { on_battery: false, battery: false }, "a desktop");
        assert_eq!(windows_power(1, 1), Power { on_battery: false, battery: true }, "a laptop plugged in");
        assert_eq!(windows_power(0, 2), Power { on_battery: true, battery: true }, "a laptop on battery");
        assert_eq!(windows_power(255, 255), Power { on_battery: false, battery: false }, "not known");
    }

    /// The Windows calls as a test sees them: the handles open, the
    /// requests set, and how many were set after each call.
    #[derive(Default)]
    struct ApiState {
        next: u32,
        open: Vec<u32>,
        set: Vec<u32>,
        counts: Vec<usize>,
        refuse_create: bool,
        refuse_set: bool,
    }

    #[derive(Clone, Default)]
    struct FakeApi(std::rc::Rc<std::cell::RefCell<ApiState>>);

    impl RequestApi for FakeApi {
        type Handle = u32;
        fn create(&mut self) -> Result<u32, Refused> {
            let mut s = self.0.borrow_mut();
            if s.refuse_create {
                return Err(refusal("PowerCreateRequest"));
            }
            s.next += 1;
            let h = s.next;
            s.open.push(h);
            Ok(h)
        }
        fn set(&mut self, h: u32) -> Result<(), Refused> {
            let mut s = self.0.borrow_mut();
            assert!(s.open.contains(&h), "set on a closed handle");
            if s.refuse_set {
                return Err(refusal("PowerSetRequest"));
            }
            s.set.push(h);
            let n = s.set.len();
            s.counts.push(n);
            Ok(())
        }
        fn clear(&mut self, h: u32) {
            let mut s = self.0.borrow_mut();
            s.set.retain(|x| *x != h);
            let n = s.set.len();
            s.counts.push(n);
        }
        fn close(&mut self, h: u32) {
            let mut s = self.0.borrow_mut();
            assert!(s.open.contains(&h), "closed twice");
            assert!(!s.set.contains(&h), "closed while set");
            s.open.retain(|x| *x != h);
        }
    }

    /// Windows' request made again a hundred times: a new one set before
    /// the old one is cleared, so never none set, and one handle open
    /// throughout. A refused new one leaves the old one held; release and
    /// drop clear and close.
    #[test]
    fn a_windows_request_is_made_again_before_the_old_one_goes() {
        let api = FakeApi::default();
        let st = api.0.clone();
        let mut r = Requests::new(api);
        r.hold().unwrap();
        r.hold().unwrap();
        assert_eq!((st.borrow().open.len(), st.borrow().set.len()), (1, 1), "held once");
        for _ in 0..100 {
            st.borrow_mut().counts.clear();
            r.refresh().unwrap();
            let s = st.borrow();
            assert!(!s.counts.is_empty() && s.counts.iter().all(|&n| n >= 1), "never none set: {:?}", s.counts);
            assert_eq!((s.open.len(), s.set.len()), (1, 1), "one handle, none leaked");
        }
        let held = st.borrow().set.clone();
        st.borrow_mut().refuse_create = true;
        assert_eq!(r.refresh().unwrap_err().log, "log: PowerCreateRequest");
        st.borrow_mut().refuse_create = false;
        st.borrow_mut().refuse_set = true;
        assert_eq!(r.refresh().unwrap_err().log, "log: PowerSetRequest");
        assert!(r.holding());
        assert_eq!(
            (st.borrow().set.clone(), st.borrow().open.clone()),
            (held.clone(), held),
            "the old one stays, the refused one closed"
        );
        st.borrow_mut().refuse_set = false;
        r.release();
        r.release();
        assert!(!r.holding());
        assert!(st.borrow().set.is_empty() && st.borrow().open.is_empty(), "released: cleared and closed");
        st.borrow_mut().refuse_set = true;
        assert!(r.hold().is_err());
        assert!(!r.holding() && st.borrow().open.is_empty(), "a refused hold closes its handle");
        st.borrow_mut().refuse_set = false;
        r.refresh().unwrap();
        assert!(r.holding(), "a remake with nothing held holds");
        drop(r);
        assert!(st.borrow().set.is_empty() && st.borrow().open.is_empty(), "dropped: cleared and closed");
    }

    /// On Linux nothing starts, and the status gets no power view.
    #[cfg(target_os = "linux")]
    #[test]
    fn nothing_starts_on_linux() {
        assert!(start(PathBuf::from("/nonexistent/config.toml"), Arc::new(AtomicBool::new(false))).is_none());
    }
}
