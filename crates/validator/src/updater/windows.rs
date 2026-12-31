//! The updater on Windows (the .msi), run as SYSTEM by the scheduled task
//! `\6529 Validator\Update`. The task runs the updater's own copy,
//! `%ProgramFiles%\6529 Validator Updater\validator-updater.exe`, which
//! `validator service install` puts there, so the .msi's `validator.exe` is
//! free for the installer to replace. Only SYSTEM and the administrators may
//! make a folder in Program Files, so no other account can put a program
//! where the task looks. The updater's folder in `%ProgramData%` (`<U>`)
//! keeps its state, log and installers, never a program.
//!
//! It checks the Authenticode signature of its own copy of Setup.exe (6529
//! Collection LLC), runs it with no window and no restart of Windows, and
//! waits. The .msi in it stops the service, replaces the program and starts
//! the service again, or leaves it stopped while the holder's Stop is on
//! file. The .msi also closes the app in every session, and with no window
//! it doesn't open it again, so the updater opens it again, in the tray, in
//! each session where it ran.
//!
//! The way back is the Setup.exe of the release before, checked and kept in
//! `<U>\kept\back\`. The updater takes it from the first place that holds
//! that release's installer:
//!
//! 1. `<U>\kept\installed\`, where it keeps each installer it ran.
//! 2. `<U>\kept\back\` itself, which after a way back holds the release
//!    running again.
//! 3. `<data>\run\update\way-back\`, where the running validator downloads
//!    its own release's Setup.exe while that release is the newest.
//!
//! Each must have the size and SHA-256 that 6529's signed list gives the
//! file, on the updater's own copy, and 6529's signature. The validator's
//! record of its download only points to it. Going back runs the kept
//! installer the same quiet way. Windows Installer puts an earlier release
//! of the same version number back (0.1.0-rc.14 over 0.1.0-rc.15), as the
//! app's Go back does, but never a lower version number (0.1.0-rc.26 over
//! 0.27.0). Going back across such a drop uninstalls the installed release
//! first, quietly, keeping the validator's data and the updater, then
//! tries the older one, then the newer one if needed. Each try has to
//! pass the release rules ([`Windows::back_across_drop`]).
//!
//! Only the task's run, as SYSTEM, runs an installer. A run by an
//! administrator is refused before it reads or changes anything, and says
//! how to start the task's run.
//!
//! The updater's folder, and the folders it keeps things in below it, are
//! SYSTEM's and the administrators' alone: owned by them, and no other
//! account may read or change them. Another account that could open a file
//! there could hold it open, or locked, and stop the updater. The
//! validator's service may read two files, `status.json` and `result.json`,
//! which it shows. Each folder is checked through a handle on the folder
//! itself, never what a link there points to, and a folder found there
//! already is checked as one just made is. The run keeps the updater's
//! folder and `kept\` open for its whole length, and `work\` while its
//! installer runs, with handles that let nobody delete or rename them: the
//! folders checked stay the folders used. A file the validator wrote is
//! opened with no link or junction followed anywhere below its data folder
//! ([`open_below`]), and the updater asks Windows, for its whole run, not to
//! follow links that other accounts made. While the validator's data folder
//! fails the .msi's own check, nothing installs, and the status says what to
//! do.

use super::{Ctx, Log, System};
// installs_over: whether Windows Installer installs one release over
// another, node-api's rule, which the page's Go back follows too
// (Install::go_back_blocked).
use node_api::install::{self, installs_over, version_number, Install, Previous, READY_FORMAT};
use node_api::sm::auto::Installed;
use node_api::status::UpdateFile;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The name on 6529's Authenticode signature.
pub const SIGNER: &str = "6529 Collection LLC";

/// The running validator's record of its own release's Setup.exe, in
/// `<data>\run\update\` ([`install::dir`]), in the form of [`Previous`].
pub const WAY_BACK_FILE: &str = node_api::install::WAY_BACK_FILE;

/// The folder beside [`WAY_BACK_FILE`] that holds that Setup.exe.
pub const WAY_BACK_DIR: &str = node_api::install::WAY_BACK_DIR;

/// The updater's kept installers, in its folder.
const KEPT: &str = "kept";

/// The security descriptor of the updater's folder and of [`KEPT`] and
/// [`WORK`] in it: owned by the administrators, whoever makes it (an
/// administrator's own account would otherwise own a folder made from a
/// prompt opened as administrator), with its own list, none of
/// `%ProgramData%`'s (which lets every user add files), open to SYSTEM and
/// the administrators only.
pub const PRIVATE_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// The list of the two files the validator's service reads and shows
/// (`node_api::install::UPDATER_STATUS_FILE` and `UPDATER_RESULT_FILE`):
/// SYSTEM and the administrators full, the service read. Set on each file
/// after it is written; the folder's own list gives the service nothing.
fn shown_sddl(service_sid: &str) -> String {
    format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{service_sid})")
}

/// The lock that keeps one run at a time, in [`KEPT`].
const LOCK: &str = "lock";

/// The longest record the updater reads.
const MAX_RECORD: u64 = 64 * 1024;

/// The way back, the installer of the release before.
const BACK: &str = "back";

/// The installer this updater ran last.
const INSTALLED: &str = "installed";

/// Each kept folder's record ([`Previous`]), naming the release and its file.
const RECORD: &str = "kept.json";

/// The updater's own copy of the file it installs (the shell's).
const WORK: &str = "work";

/// The marker, in [`KEPT`], that lets a debug build run installers nobody
/// signed (CI's upgrade scenario `drop`, packaging/scripts/upgrade_smoke.py).
/// A release build holds none of its code.
#[cfg(debug_assertions)]
const CI_UNSIGNED: &str = "ci-unsigned";

/// The updater's own copy of the installed release's installer while it
/// goes back across a version drop ([`Windows::back_across_drop`]), run
/// again if the older release doesn't install.
const AGAIN: &str = "again";

/// How many runs of a way back may end for a passing reason, a minute
/// apart. Nothing tries a way back again later, so it waits here. A run
/// that started the .msi, which stopped the service and backed out, counts
/// toward [`BACK_TRIES`]: no more than the forward path's tries
/// (`MAX_TRIES`). A run another installation kept out started nothing and
/// counts only toward [`BACK_RUNS`].
const BACK_TRIES: u32 = 3;
/// Every run of a way back, those another installation kept out included.
const BACK_RUNS: u32 = 10;
/// All of a way back's waits together: its minutes between runs and its
/// waits for restore-service.ps1. The task stops a run after 2 hours, and
/// the same run has installed the release and watched it (up to 10
/// minutes) first.
const BACK_WAIT_BUDGET: Duration = Duration::from_secs(40 * 60);
const BACK_WAIT: Duration = Duration::from_secs(60);

/// How long the way back waits, before each run of the older release's
/// installer, for the validator's service to stop and for validator run
/// and lyrebird to end. It is the time Windows Installer gives a service
/// it stops itself (the .msi's ServiceControl with Wait: 30 seconds), and
/// the service's own wait hint while it stops: the service ends validator
/// run and every program it started within 20 seconds of the stop.
const SERVICE_STOP_WAIT: Duration = Duration::from_secs(30);
/// How often it looks.
const SERVICE_STOP_POLL: Duration = Duration::from_millis(500);

/// Tor's bridge program, which validator run starts, beside validator.exe.
const LYREBIRD_EXE: &str = "lyrebird.exe";

/// The mutex restore-service.ps1 holds while it runs (one copy at a time),
/// which a failed run's rollback starts, detached, to bring back the
/// service of the release the .msi put back.
const RESTORE_MUTEX: &str = r"Global\6529-validator-restore-service";
/// How often the way back looks for restore-service.ps1.
const RESTORE_POLL: Duration = Duration::from_secs(2);
/// The looks it gives the script to start after Setup.exe ends, when no
/// minute's wait came first (20 seconds).
const RESTORE_START_LOOKS: u32 = 10;
/// The looks one wait for the script takes at most (32 minutes: the
/// script's own limit is 30). On the way back, the waits together stay
/// within [`BACK_WAIT_BUDGET`].
const RESTORE_MAX_LOOKS: u32 = 960;

/// Burn's log files kept in the updater's folder. Each run writes its own
/// and one for the .msi, and a release can come every half day.
const KEEP_LOGS: usize = 20;

/// Runs an installer with its arguments from a working folder and waits.
/// Its exit code, or why it couldn't start.
type Runner = Box<dyn Fn(&Path, &str, &Path) -> Result<u32, String>>;

/// The name on a file's trusted Authenticode signature, or why there is
/// none ([`sys::authenticode_signer`]).
type Signer = fn(&Path) -> Result<String, String>;

/// The sessions where the program at a path runs ([`sys::app_sessions`]).
type Sessions = Box<dyn Fn(&Path) -> Vec<u32>>;

/// Opens the app at a path in a session ([`sys::open_app`]).
type Opener = Box<dyn Fn(u32, &Path) -> Result<(), String>>;

/// The app's program, beside the .msi's validator.exe.
const APP_EXE: &str = "validator-app.exe";

/// Why the validator's data folder at a path may not be trusted
/// ([`check_data_dir`]).
type DataCheck = fn(&Path) -> Result<(), String>;

/// The validator's service, started when it is stopped
/// ([`start_stopped_service`]).
type ServiceStarter = Box<dyn Fn() -> Result<ServiceCheck, String>>;

/// What the updater found of the validator's service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceCheck {
    /// It runs, or is starting.
    Running,
    /// It was stopped, and is started now.
    Started,
}

/// The updater on this computer: the .msi's validator, run as SYSTEM.
pub struct Windows {
    /// Both release keys for the snapshot taken before uninstall.
    release_trust: releases::Trust<'static>,
    /// The service's program, `...\6529 Validator\validator.exe`.
    program: PathBuf,
    /// The updater's folder, `%ProgramData%\6529-validator-updater`.
    dir: Option<PathBuf>,
    /// The validator's data folder, from the service's command line: the
    /// folder the .msi's steps run in.
    data: Option<PathBuf>,
    /// Whether this run is SYSTEM's ([`sys::system`]).
    as_system: fn() -> bool,
    /// The service's command line asks for no page (`--no-ui`).
    no_ui: bool,
    /// The updater's folder and [`KEPT`], held open for the whole run
    /// ([`hold_private`]).
    held: std::cell::RefCell<Vec<Held>>,
    /// Built from a way back's record, its service gone ([`going_back_in`]).
    from_record: bool,
    /// How a way back finished at the start of this run ended
    /// ([`Windows::finish_going_back`]): the release it went back to, and
    /// what going back to it says. The machine, which saved its state as
    /// going back before that run was cut short, asks for the same way back
    /// again ([`System::roll_back`]), which then says this.
    resumed: std::cell::RefCell<Option<(String, Result<(), String>)>>,
    /// What that finish did that the machine can't see, for the result line
    /// of a way back it waited for across a restart
    /// ([`System::take_back_note`]): the release gone back to, and the
    /// sentence. A way back asked for again says it itself instead. In
    /// memory only, as [`Windows::resumed`]: a result this run doesn't give
    /// goes without it.
    back_note: std::cell::RefCell<Option<(String, String)>>,
    /// Runs Setup.exe ([`run_process`]).
    run: Runner,
    /// Reads a signature ([`sys::authenticode_signer`]).
    signer: Signer,
    /// The wait before a way back runs again ([`BACK_WAIT`]).
    wait: Duration,
    /// Where the app runs ([`sys::app_sessions`]).
    apps: Sessions,
    /// Opens the app ([`sys::open_app`]).
    open_app: Opener,
    /// Checks the validator's data folder before an installer runs
    /// ([`check_data_dir`]).
    data_check: DataCheck,
    /// Starts the validator's service when it is stopped
    /// ([`start_stopped_service`]).
    start_service: ServiceStarter,
    /// Asks the validator's service to stop, through the Service Control
    /// Manager ([`stop_running_service`]): never `validator service stop`,
    /// which puts the holder's Stop on file.
    stop_service: Box<dyn Fn() -> Result<(), String>>,
    /// What of the validator still runs: none once the service has
    /// stopped and no validator.exe or lyrebird.exe of the install folder
    /// runs ([`service_ended`]).
    service_ended: Box<dyn Fn() -> Result<Option<String>, String>>,
    /// The longest wait for that ([`SERVICE_STOP_WAIT`]).
    stop_wait: Duration,
    /// The time between two looks ([`SERVICE_STOP_POLL`]).
    stop_poll: Duration,
    /// Whether restore-service.ps1 runs ([`sys::restore_running`]).
    restore_running: Box<dyn Fn() -> bool>,
    /// The time between two looks for it ([`RESTORE_POLL`]).
    restore_poll: Duration,
    /// The time all of a way back's waits may take ([`BACK_WAIT_BUDGET`]).
    back_budget: Duration,
    /// The product codes of the validator's installed .msi products
    /// ([`installed_products`]).
    products: Listed<String>,
    /// The version of each Setup.exe entry of the validator
    /// ([`installed_bundles`]).
    bundles: Listed<String>,
    /// The version Windows Installer records for a product
    /// ([`product_version`]).
    product_version: fn(&str) -> Option<String>,
    /// The Windows user the .msi recorded this validator was installed for
    /// ([`installed_for`]).
    installed_for: Box<dyn Fn() -> Option<String>>,
    /// Records it again ([`put_installed_for`]).
    put_installed_for: Recorder,
    /// A file of the install folder that another program holds open
    /// ([`held_file`]).
    held_files: Box<dyn Fn() -> Option<String>>,
    /// Whether the installed program is the one its release.json lists
    /// ([`listed_program`]).
    release_program: fn(&Path) -> bool,
    /// Whether Windows has no validator service ([`no_service`]).
    service_missing: fn() -> bool,
    /// When Windows last started ([`super::boot_time`]).
    boot: fn() -> u64,
    /// Wall clock for each recovery attempt and its retry delay.
    clock: Box<dyn Fn() -> u64>,
    /// Whether Windows still has file operations for its next restart in a
    /// folder, or can't say ([`renames_pending_in`]).
    pending: fn(&Path) -> bool,
    /// Whether Windows Installer has an installation under way
    /// ([`msi_in_progress`]).
    installing: fn() -> bool,
    /// Why the install folder may not be trusted, if so
    /// ([`installed_folder_refusal`]).
    folder_refusal: fn(&Path) -> Option<String>,
    /// Whether this Windows opens a path with no reparse point followed
    /// (`sys::knows_dont_reparse`, version 1803 and later).
    dont_reparse: fn() -> bool,
}

/// What Windows lists of the validator's installs, or why it can't be read.
type Listed<T> = Box<dyn Fn() -> Result<Vec<T>, String>>;

/// Records the Windows user the validator was installed for, or says why
/// it couldn't.
type Recorder = Box<dyn Fn(&str) -> Result<(), String>>;

/// The local Administrators group's own members, by SID
/// ([`sys::admin_members`]).
pub fn admin_members() -> Vec<String> {
    sys::admin_members()
}

/// `below` the folder `data` opened to read and set its owner, never
/// through a reparse point below `data`; one at the end is opened as
/// itself. `Ok(None)`: this Windows can't open so.
///
/// # Errors
///
/// It can't be opened, or a link is in the way.
pub fn open_owner_below(data: &Path, below: &Path) -> std::io::Result<Option<std::fs::File>> {
    match sys::open_owner_below(data, below) {
        Ok(f) => Ok(Some(f)),
        Err(sys::NoReparse::Unknown) => Ok(None),
        Err(sys::NoReparse::Reparse) => Err(std::io::Error::other(LINK_IN_PATH)),
        Err(sys::NoReparse::Io(e)) => Err(e),
    }
}

/// `below` the folder `data` opened to read and set its owner and its list
/// of permissions with backup intent, as [`open_owner_below`] opens it: with
/// the backup and restore privileges enabled, Windows grants that whatever
/// its list says. `Ok(None)`: this Windows can't open so.
///
/// # Errors
///
/// It can't be opened, or a link is in the way.
pub fn open_backup_below(data: &Path, below: &Path) -> std::io::Result<Option<std::fs::File>> {
    match sys::open_backup_below(data, below) {
        Ok(f) => Ok(Some(f)),
        Err(sys::NoReparse::Unknown) => Ok(None),
        Err(sys::NoReparse::Reparse) => Err(std::io::Error::other(LINK_IN_PATH)),
        Err(sys::NoReparse::Io(e)) => Err(e),
    }
}

/// Gives what `h` is open on (with `WRITE_OWNER` and `WRITE_DAC`,
/// [`open_backup_below`]) the owner and the list of `sddl`, the list as its
/// own and none inherited, through that handle, nothing passed on.
///
/// # Errors
///
/// `sddl` isn't a descriptor with both, or Windows refuses the change.
pub fn set_owner_and_list_on(h: &std::fs::File, sddl: &str) -> std::io::Result<()> {
    sys::set_security_on(h, sddl, true)
}

/// This computer's updater, when the validator's service runs the .msi's
/// program.
pub fn here() -> Option<Windows> {
    let dir = install::updater_dir_here(Install::Windows);
    let (program, data, no_ui, from_record) = match service_command_line(crate::service::SERVICE_NAME) {
        Ok(Some(line)) => {
            (msi_program(&line)?, crate::service::data_dir_arg(&line).map(PathBuf::from), no_ui(&line), false)
        }
        // No service: none is installed, or a way back across a version
        // drop was cut short after its uninstall, which its record says.
        Ok(None) => {
            let r = going_back_in(dir.as_deref()?)?;
            (r.program, Some(r.data), r.no_ui, true)
        }
        Err(why) => {
            Log::new(None).line(&format!("{why}, so the updater can't tell how this validator was installed"));
            return None;
        }
    };
    let programs = [program.clone(), program.with_file_name(LYREBIRD_EXE)];
    let install_folder = program.parent().map(Path::to_path_buf).unwrap_or_default();
    Some(Windows {
        release_trust: releases::TRUSTED,
        program,
        dir,
        data,
        as_system: sys::system,
        no_ui,
        held: std::cell::RefCell::new(Vec::new()),
        from_record,
        resumed: std::cell::RefCell::new(None),
        back_note: std::cell::RefCell::new(None),
        run: Box::new(run_process),
        signer: sys::authenticode_signer,
        wait: BACK_WAIT,
        apps: Box::new(sys::app_sessions),
        open_app: Box::new(sys::open_app),
        data_check: check_data_dir,
        start_service: Box::new(|| start_stopped_service(crate::service::SERVICE_NAME)),
        stop_service: Box::new(|| stop_running_service(crate::service::SERVICE_NAME)),
        service_ended: Box::new(move || service_ended(crate::service::SERVICE_NAME, &programs)),
        stop_wait: SERVICE_STOP_WAIT,
        stop_poll: SERVICE_STOP_POLL,
        restore_running: Box::new(sys::restore_running),
        restore_poll: RESTORE_POLL,
        back_budget: BACK_WAIT_BUDGET,
        products: Box::new(installed_products),
        bundles: Box::new(installed_bundles),
        product_version,
        installed_for: Box::new(installed_for),
        put_installed_for: Box::new(put_installed_for),
        held_files: Box::new(move || held_file(&install_folder)),
        release_program: listed_program,
        service_missing: no_service,
        boot: super::boot_time,
        clock: Box::new(unix_now),
        pending: renames_pending_in,
        installing: msi_in_progress,
        folder_refusal: installed_folder_refusal,
        dont_reparse: sys::knows_dont_reparse,
    })
}

/// The first of `processes` (each one's ID, session and program) that runs
/// one of `programs`, in words that name it: an administrator's own
/// `validator run` in a terminal then reads as what it is. Windows compares
/// paths without case.
fn still_running(processes: &[(u32, u32, PathBuf)], programs: &[PathBuf]) -> Option<String> {
    let wanted: Vec<String> = programs.iter().map(|p| p.to_string_lossy().to_lowercase()).collect();
    let (pid, session, image) =
        processes.iter().find(|(_, _, image)| wanted.contains(&image.to_string_lossy().to_lowercase()))?;
    let name = image.file_name().map_or_else(|| image.display().to_string(), |n| n.to_string_lossy().into_owned());
    Some(format!("{name} (process {pid}, session {session}) still runs outside the service"))
}

/// The sessions, other than the services' own (0), where a process runs the
/// program `app`, from each process's session and full path. Windows
/// compares paths without case.
fn sessions_running(processes: &[(u32, PathBuf)], app: &Path) -> Vec<u32> {
    let want = app.to_string_lossy().to_lowercase();
    let mut sessions: Vec<u32> = processes
        .iter()
        .filter(|(session, image)| *session != 0 && image.to_string_lossy().to_lowercase() == want)
        .map(|(session, _)| *session)
        .collect();
    sessions.sort_unstable();
    sessions.dedup();
    sessions
}

/// The sessions to open the app in again: where it ran before the
/// installer, and doesn't after it. One where it still runs (an installer
/// that never got as far as closing it) is left alone.
fn closed_in(before: &[u32], after: &[u32]) -> Vec<u32> {
    before.iter().filter(|s| !after.contains(s)).copied().collect()
}

/// The program a service's command line runs, when it is the .msi's
/// validator ([`Install::of`]). A service set up from an unpacked archive
/// updates by hand.
pub fn msi_program(command_line: &str) -> Option<PathBuf> {
    let program = PathBuf::from(crate::service::program_of(command_line)?);
    (Install::of("windows", std::env::consts::ARCH, &program) == Some(Install::Windows)).then_some(program)
}

/// The command line the Service Control Manager holds for service `name`
/// (`QueryServiceConfig`, which every account may read). `Ok(None)` when
/// Windows has no such service (1060). `crate::service`'s own query reads
/// the same with the service's state, which the updater doesn't need.
fn service_command_line(name: &str) -> Result<Option<String>, String> {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("the Service Control Manager can't be reached ({})", scm_words(&e)))?;
    let service = match manager.open_service(name, ServiceAccess::QUERY_CONFIG) {
        Ok(s) => s,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => return Ok(None),
        Err(e) => return Err(format!("the service {name} can't be read ({})", scm_words(&e))),
    };
    let config = service.query_config().map_err(|e| format!("the service {name} can't be read ({})", scm_words(&e)))?;
    Ok(Some(config.executable_path.to_string_lossy().into_owned()))
}

/// The service `name` started when the Service Control Manager says it is
/// stopped, or once it has finished stopping ([`start_once_stopped`]). A
/// start that finds it running already (1056) counts as running.
fn start_stopped_service(name: &str) -> Result<ServiceCheck, String> {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("the Service Control Manager can't be reached ({})", scm_words(&e)))?;
    let service = manager
        .open_service(name, ServiceAccess::QUERY_STATUS | ServiceAccess::START)
        .map_err(|e| format!("the service {name} can't be opened ({})", scm_words(&e)))?;
    start_once_stopped(
        &mut || service.query_status().map(|s| s.current_state).map_err(|e| scm_words(&e)),
        &mut || match service.start::<&str>(&[]) {
            Ok(()) => Ok(ServiceCheck::Started),
            Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1056) => Ok(ServiceCheck::Running),
            Err(e) => Err(scm_words(&e)),
        },
        SERVICE_STOP_WAIT,
        SERVICE_STOP_POLL,
    )
}

/// `start` once `state` says the service is stopped. One still stopping
/// (a stop the way back sent, whose wait gave up) is waited for, up to
/// `wait`, and then started: taken for running, it would finish stopping
/// and stay down until Windows restarts. Every other state (starting,
/// running) counts as running.
///
/// # Errors
///
/// The state can't be read, the start failed, or it still stops after
/// `wait`.
fn start_once_stopped(
    state: &mut dyn FnMut() -> Result<windows_service::service::ServiceState, String>,
    start: &mut dyn FnMut() -> Result<ServiceCheck, String>,
    wait: Duration,
    poll: Duration,
) -> Result<ServiceCheck, String> {
    use windows_service::service::ServiceState;
    let until = Instant::now() + wait;
    loop {
        match state()? {
            ServiceState::Stopped => return start(),
            ServiceState::StopPending if Instant::now() < until => std::thread::sleep(poll),
            ServiceState::StopPending => {
                return Err(format!("it was still stopping after {} seconds", wait.as_secs()));
            }
            _ => return Ok(ServiceCheck::Running),
        }
    }
}

/// Asks the service `name` to stop, through the Service Control Manager,
/// which writes nothing in the validator's data folder: the holder's Stop
/// stays as it was. One stopped or stopping already, or not there (1060),
/// is no failure, nor is a stop that finds it stopped (1062).
fn stop_running_service(name: &str) -> Result<(), String> {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("the Service Control Manager can't be reached ({})", scm_words(&e)))?;
    let service = match manager.open_service(name, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP) {
        Ok(s) => s,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => return Ok(()),
        Err(e) => return Err(format!("the service {name} can't be opened ({})", scm_words(&e))),
    };
    let state = service.query_status().map_err(|e| scm_words(&e))?.current_state;
    if matches!(state, ServiceState::Stopped | ServiceState::StopPending) {
        return Ok(());
    }
    match service.stop() {
        Ok(_) => Ok(()),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1062) => Ok(()),
        Err(e) => Err(scm_words(&e)),
    }
}

/// What of the validator still runs, in words: the service `name` until it
/// has stopped (or isn't there), then any process, in any session, that
/// runs one of `programs`, the install folder's validator.exe (the service
/// itself, validator run) and lyrebird.exe. None once nothing does. When
/// Windows' list of processes can't be read, the service's own state
/// decides: it reports stopped only once it has ended what it started.
fn service_ended(name: &str, programs: &[PathBuf]) -> Result<Option<String>, String> {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("the Service Control Manager can't be reached ({})", scm_words(&e)))?;
    let state = match manager.open_service(name, ServiceAccess::QUERY_STATUS) {
        Ok(s) => s.query_status().map_err(|e| scm_words(&e))?.current_state,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => ServiceState::Stopped,
        Err(e) => return Err(format!("the service {name} can't be opened ({})", scm_words(&e))),
    };
    match state {
        ServiceState::Stopped => {}
        ServiceState::StopPending => return Ok(Some("the service is still stopping".into())),
        _ => return Ok(Some("the service still runs".into())),
    }
    let names: Vec<String> =
        programs.iter().filter_map(|p| p.file_name()).map(|n| n.to_string_lossy().to_lowercase()).collect();
    Ok(sys::processes_named(&names).and_then(|found| still_running(&found, programs)))
}

/// A Windows error by its number, never its translated words
/// ([`super::io_words`]).
fn os_words(e: &std::io::Error) -> String {
    super::io_words(e)
}

fn scm_words(e: &windows_service::Error) -> String {
    match e {
        windows_service::Error::Winapi(io) => os_words(io),
        other => other.to_string(),
    }
}

// ------------------------------------------------------------- Setup.exe --

/// Setup.exe's exit code as a Win32 code. Burn returns some as HRESULTs of
/// the Win32 facility (`0x8007xxxx`).
fn win32_code(code: u32) -> u32 {
    if code & 0xFFFF_0000 == 0x8007_0000 && code & 0xFFFF != 0 {
        code & 0xFFFF
    } else {
        code
    }
}

/// An exit code as Windows' documentation lists it: decimal for a Win32
/// code, hexadecimal for any other HRESULT.
pub fn code_words(code: u32) -> String {
    let w = win32_code(code);
    if w == code && code >= 0x8000_0000 {
        format!("0x{code:08X}")
    } else {
        w.to_string()
    }
}

/// How Setup.exe ended, from its exit code, as the app's `setup_result`
/// reads Burn's codes.
pub fn setup_end(code: u32) -> Installed {
    match win32_code(code) {
        0 => Installed::Done,
        // 3010: installed once Windows restarts. 1641: Windows restarts by
        // itself to finish it, which /norestart rules out.
        3010 | 1641 => Installed::Restart,
        1618 => Installed::Later("another installation was running".into()),
        // 1602 (closed) and 1223 (canceled): with no window, only another
        // program or a shutdown of Windows stops it.
        1602 | 1223 => Installed::Retry("the installer was stopped before it finished".into()),
        // ERROR_DISK_FULL and ERROR_HANDLE_DISK_FULL, as the copy reads
        // them (super::disk_full).
        112 | 39 => Installed::RetryAfterRun(super::DISK_FULL.into()),
        // Codes a passing cause gives, tried again up to MAX_TRIES, so one
        // bad moment doesn't refuse the release for good. 1603 is the .msi's
        // one code for any failure it backed out of: a full disk, a file
        // another program held, the service slow to stop, as well as a
        // package that can't install here, which the tries then refuse.
        // 1601: Windows Installer's service couldn't be reached. 32: a
        // sharing violation. 1622: the log in the updater's folder couldn't
        // be opened. 1632: the temporary folder is full or can't be
        // written. 1619: the package couldn't be opened, as when a scanner
        // holds the copy (a damaged package is 1620). 5: access denied, as
        // when another program holds a file open. A loaded computer's: 8
        // and 14, out of memory; 1450, too few system resources; 1115,
        // Windows shutting down; 1053 and 1460, a timeout (a service slow
        // to answer). Every other code says this package can't install
        // here (1620, 1633, 1638, 1639 and the like) or isn't known, and
        // fails at once.
        1603 | 1601 | 32 | 1622 | 1632 | 1619 | 5 | 8 | 14 | 1450 | 1115 | 1053 | 1460 => {
            Installed::RetryAfterRun(format!("the installer stopped with code {}", code_words(code)))
        }
        _ => Installed::Failed(format!("the installer stopped with code {}", code_words(code))),
    }
}

/// Burn's log of a quiet run, named for `label` (the release it installs,
/// or `back-` and the release it goes back to), in the updater's folder.
pub fn setup_log(own: &Path, label: &str) -> PathBuf {
    own.join(if install::safe_name(label) { format!("setup-{label}.log") } else { "setup.log".into() })
}

/// Setup.exe's arguments: no window, no restart of Windows (3010 says when
/// one is needed), and Burn's log at `log`. A Windows path can't hold `"`,
/// so the quotes keep it whole.
pub fn setup_args(log: &Path) -> String {
    format!("/quiet /norestart /log \"{}\"", log.display())
}

/// Removes Burn's logs (`setup*.log`) in `own` but the newest `keep`.
fn prune_setup_logs(own: &Path, keep: usize) {
    let Ok(entries) = std::fs::read_dir(own) else { return };
    let mut logs: Vec<(std::time::SystemTime, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("setup") && n.ends_with(".log")))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    logs.sort_by_key(|l| std::cmp::Reverse(l.0));
    for (_, p) in logs.into_iter().skip(keep) {
        let _ = std::fs::remove_file(p);
    }
}

/// Runs `copy` with `args` from the folder `cwd` and waits, with no window.
/// The updater sets no time limit: an installer ended half way leaves
/// neither release whole, so the task's own limit is the last resort.
fn run_process(copy: &Path, args: &str, cwd: &Path) -> Result<u32, String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    let status = Command::new(copy)
        .raw_arg(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| os_words(&e))?;
    // An HRESULT is negative as the i32 Rust gives, with the same bits.
    Ok(status.code().unwrap_or(-1) as u32)
}

// ------------------------------------------------ Across a version drop --

/// The .msi's UpgradeCode, the same in every release
/// (packaging/windows/validator.wxs).
pub const MSI_UPGRADE_CODE: &str = "{DD3E16A3-8D46-455E-AFBD-F7CA11160C2F}";

/// Setup.exe's UpgradeCode, the same in every release
/// (packaging/windows/setup.wxs).
pub const BUNDLE_UPGRADE_CODE: &str = "{AE7F5F79-0140-439F-B378-42D6FDF20496}";

/// What tells the installed release's .msi that its uninstall is the first
/// half of going back (validator.wxs, `GOING_BACK`): the automatic
/// updater's task and folders stay, since the updater's own run is the one
/// uninstalling, and so does the app's Start at login. No installer owns the
/// validator's data folder.
pub const GOING_BACK: &str = "GOING_BACK=1";

/// Windows' error for a registry key that isn't there (2), as an HRESULT.
const NO_KEY: i32 = 0x8007_0002_u32 as i32;

/// Installed apps' list, in Windows' 64-bit and 32-bit views.
const UNINSTALL_KEYS: [&str; 2] = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
];

/// The 32 hex digits of a GUID written `{8-4-4-4-12}`, in capitals.
fn guid_digits(guid: &str) -> Option<String> {
    let groups: Vec<&str> = guid.strip_prefix('{')?.strip_suffix('}')?.split('-').collect();
    let shaped = groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12]);
    (shaped && groups.iter().all(|g| g.bytes().all(|b| b.is_ascii_hexdigit())))
        .then(|| groups.concat().to_ascii_uppercase())
}

/// The order Windows Installer writes a GUID's 32 digits in its registry
/// keys: each of the first three groups reversed, then each of the last
/// eight bytes with its two digits swapped. The same steps undo it.
fn swap_packed(digits: &str) -> String {
    let d: Vec<char> = digits.chars().collect();
    let mut out: String = d[..8].iter().rev().chain(d[8..12].iter().rev()).chain(d[12..16].iter().rev()).collect();
    for pair in d[16..].chunks(2) {
        out.extend(pair.iter().rev());
    }
    out
}

/// A GUID as Windows Installer's registry keys write it:
/// `{DD3E16A3-8D46-455E-AFBD-F7CA11160C2F}` is
/// `3A61E3DD64D8E554FADB7FAC1161C0F2`.
pub fn packed_guid(guid: &str) -> Option<String> {
    guid_digits(guid).map(|d| swap_packed(&d))
}

/// A GUID that Windows Installer's registry keys write packed, as
/// `{8-4-4-4-12}` ([`packed_guid`]).
pub fn unpacked_guid(packed: &str) -> Option<String> {
    if packed.len() != 32 || !packed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let d = swap_packed(&packed.to_ascii_uppercase());
    Some(format!("{{{}-{}-{}-{}-{}}}", &d[..8], &d[8..12], &d[12..16], &d[16..20], &d[20..]))
}

/// The product codes of the validator's installed .msi products, from
/// Windows Installer's own record of each UpgradeCode's products
/// (`HKLM\SOFTWARE\Classes\Installer\UpgradeCodes`), as `msiexec /x`
/// takes them. None when there is no record.
///
/// # Errors
///
/// The record can't be read.
fn installed_products() -> Result<Vec<String>, String> {
    let packed = packed_guid(MSI_UPGRADE_CODE).ok_or("the .msi's UpgradeCode isn't a GUID")?;
    let unread = |code: i32| {
        format!("Windows Installer's list of products can't be read (Windows error {})", code_words(code as u32))
    };
    let key = match windows_registry::LOCAL_MACHINE.open(format!(r"SOFTWARE\Classes\Installer\UpgradeCodes\{packed}")) {
        Ok(k) => k,
        Err(e) if e.code().0 == NO_KEY => return Ok(Vec::new()),
        Err(e) => return Err(unread(e.code().0)),
    };
    let values = key.values().map_err(|e| unread(e.code().0))?;
    Ok(values.filter_map(|(name, _)| unpacked_guid(&name)).collect())
}

/// The version of each Setup.exe entry of the validator in Installed apps
/// (Burn's `BundleVersion` beside `BundleUpgradeCode`), empty when it has
/// none. The copy Burn keeps for the entry (`BundleCachePath`, its engine
/// without the .msi) carries 6529's signature too, but the updater never
/// runs it: it runs only installers it matches to 6529's signed release
/// list by SHA-256 as well as signature, the stronger check, and that copy
/// has no entry there.
///
/// # Errors
///
/// The list can't be read.
fn installed_bundles() -> Result<Vec<String>, String> {
    let unread = |code: i32| format!("Installed apps' list can't be read (Windows error {})", code_words(code as u32));
    let mut found = Vec::new();
    for path in UNINSTALL_KEYS {
        let list = match windows_registry::LOCAL_MACHINE.open(path) {
            Ok(k) => k,
            Err(e) if e.code().0 == NO_KEY => continue,
            Err(e) => return Err(unread(e.code().0)),
        };
        for name in list.keys().map_err(|e| unread(e.code().0))? {
            let Ok(entry) = list.open(&name) else { continue };
            // Burn writes a list of codes; one code alone reads the same.
            let ours = entry
                .get_multi_string("BundleUpgradeCode")
                .or_else(|_| entry.get_string("BundleUpgradeCode").map(|c| vec![c]))
                .is_ok_and(|codes| {
                    let bare = |c: &str| c.trim_matches(['{', '}']).to_ascii_uppercase();
                    codes.iter().any(|c| bare(c) == bare(BUNDLE_UPGRADE_CODE))
                });
            if ours {
                found.push(
                    entry
                        .get_string("BundleVersion")
                        .or_else(|_| entry.get_string("DisplayVersion"))
                        .unwrap_or_default(),
                );
            }
        }
    }
    Ok(found)
}

/// The version Windows Installer records for the product `code` (its
/// entry's `DisplayVersion` in Installed apps, hidden or not).
fn product_version(code: &str) -> Option<String> {
    UNINSTALL_KEYS.iter().find_map(|path| {
        windows_registry::LOCAL_MACHINE
            .open(format!(r"{path}\{code}"))
            .and_then(|k| k.get_string("DisplayVersion"))
            .ok()
    })
}

/// Where the .msi records, for the app, the Windows user this validator was
/// installed for (validator.wxs, `InstalledFor`), which every user may read.
const APP_KEY: &str = r"SOFTWARE\6529\Validator";
const INSTALLED_FOR: &str = "InstalledFor";

/// The Windows user the .msi recorded this validator was installed for.
/// An install run as SYSTEM keeps the one recorded before it, which an
/// uninstall removes.
fn installed_for() -> Option<String> {
    let name = windows_registry::LOCAL_MACHINE.open(APP_KEY).and_then(|k| k.get_string(INSTALLED_FOR)).ok()?;
    (!name.trim().is_empty()).then_some(name)
}

/// Records `name` as the Windows user this validator was installed for, as
/// the .msi does; it goes with the release's uninstall.
///
/// # Errors
///
/// Windows refused the change.
fn put_installed_for(name: &str) -> Result<(), String> {
    windows_registry::LOCAL_MACHINE
        .create(APP_KEY)
        .and_then(|k| k.set_string(INSTALLED_FOR, name))
        .map_err(|e| format!("Windows error {}", code_words(e.code().0 as u32)))
}

/// Windows Installer's program, msiexec.exe, in Windows' own system folder
/// (beside cmd.exe, as [`crate::service::system_program`] finds it), never
/// looked up by name.
fn msiexec() -> PathBuf {
    PathBuf::from(crate::service::system_program("cmd")).with_file_name("msiexec.exe")
}

/// msiexec's arguments that uninstall the product `code` quietly, as the
/// first half of going back ([`GOING_BACK`]), with no restart of Windows,
/// its log at `log`.
pub fn uninstall_args(code: &str, log: &Path) -> String {
    format!("/x {code} /qn /norestart {GOING_BACK} /l*v \"{}\"", log.display())
}

/// The arguments the kept Setup.exe of the release installed takes to
/// remove its own entry quietly, its log at `log`: Burn removes the entry
/// of its bundle from any copy of it. [`GOING_BACK`] reaches its .msi
/// (setup.wxs), so a product Burn still found would go the way back's way.
pub fn bundle_uninstall_args(log: &Path) -> String {
    format!("/uninstall /quiet /norestart {GOING_BACK} /log \"{}\"", log.display())
}

/// Whether a Setup.exe entry's version (`0.27.0`, or `0.27.0.0`) has the
/// version number of release `now`.
fn entry_of(version: &str, now: &str) -> bool {
    let number = version_number(version).or_else(|| version.strip_suffix(".0").and_then(version_number));
    number.is_some() && number == version_number(now)
}

/// The record of a way back across a version drop under way, in [`KEPT`]
/// ([`Windows::back_across_drop`]): written right before the uninstall, and
/// removed once a release is installed again. A run cut short between the
/// two (Windows restarted, or the task's 2-hour limit) leaves nothing
/// installed and no service, so the next run takes the program and the
/// data folder from here ([`here`]) and finishes the way back
/// ([`System::finish_cut_short`]).
///
/// A contract between releases: the updater that reads it may be another
/// release's than the one that wrote it (rc.26's install replaces the
/// updater's program, and its next run reads what 0.27.0's wrote; 0.27.0
/// installed again reads rc.26's), so its name and fields stay; new fields
/// come with defaults, and none is renamed or removed.
const GOING_BACK_RECORD: &str = "going-back.json";
/// The exact signed list this way back started with. The regular list may
/// change while Windows waits for a restart or the next try.
const GOING_BACK_LIST: &str = "going-back.envelope";

/// [`GOING_BACK_RECORD`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GoingBack {
    /// The installed program, `...\6529 Validator\validator.exe`.
    pub program: PathBuf,
    /// The validator's data folder.
    pub data: PathBuf,
    /// The service's command line asked for no page (`--no-ui`).
    pub no_ui: bool,
    /// The release it goes back to.
    pub to: String,
    /// The release it uninstalls.
    pub now: String,
    /// Older updaters kept only the regular list.
    #[serde(default)]
    pub list_sha256: Option<String>,
    /// The Windows user the .msi had recorded for the app, which the
    /// uninstall removes ([`installed_for`]).
    #[serde(default)]
    pub installed_for: Option<String>,
    /// The sessions the app ran in, which the uninstall closed.
    #[serde(default)]
    pub app_sessions: Vec<u32>,
    /// When Windows had started as the way back began ([`super::boot_time`],
    /// Unix seconds): [`GoingBack::app_sessions`] are that start's only.
    #[serde(default)]
    pub boot: u64,
    /// The runs that went on with it and left nothing installed, and when
    /// the last one ended (Unix seconds): after [`BACK_OFF_RUNS`] of them,
    /// one run every [`BACK_OFF`].
    #[serde(default)]
    pub failed_runs: u32,
    #[serde(default)]
    pub last_run: u64,
}

/// The runs that may go on with a way back cut short, each leaving nothing
/// installed, before they space out to one every [`BACK_OFF`].
const BACK_OFF_RUNS: u32 = 4;
const BACK_OFF: Duration = Duration::from_secs(6 * 3600);

/// The clock's Unix seconds.
fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// [`GOING_BACK_RECORD`] at `path`, read up to [`MAX_RECORD`] bytes.
fn read_going_back(path: &Path) -> Option<GoingBack> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path).ok()?.take(MAX_RECORD).read_to_end(&mut bytes).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn list_bytes(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    let limit = releases::envelope::MAX_ENVELOPE_BYTES as u64;
    std::fs::File::open(path).ok()?.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

fn list_hash(bytes: &[u8]) -> String {
    releases::hex(&<sha2::Sha256 as sha2::Digest>::digest(bytes))
}

fn signed_list(bytes: &[u8], trust: releases::Trust<'_>) -> Option<releases::Feed> {
    let (json, sig) = releases::envelope::decode(bytes).ok()?;
    releases::Held::verify(json, sig, trust).ok().map(|h| h.feed)
}

/// Save the envelope of the list the updater just verified. Never start
/// an uninstall with a different list on disk.
fn keep_going_back_list(ctx: &Ctx<'_>, trust: releases::Trust<'_>) -> Result<String, String> {
    let bytes = list_bytes(&ctx.own.join(super::LIST_FILE))
        .filter(|b| signed_list(b, trust).as_ref() == Some(ctx.feed))
        .ok_or("the kept release list no longer matches the verified list")?;
    super::write_whole(&ctx.own.join(KEPT), GOING_BACK_LIST, &bytes)
        .map_err(|e| format!("the release list couldn't be kept for going back ({})", os_words(&e)))?;
    Ok(list_hash(&bytes))
}

/// Check both signatures again. Only the already started uninstall uses
/// this copy. With no product left there is no node to refresh the list.
fn going_back_list(own: &Path, record: &GoingBack, trust: releases::Trust<'_>) -> Option<releases::Feed> {
    let b = match &record.list_sha256 {
        Some(hash) => [own.join(KEPT).join(GOING_BACK_LIST), own.join(super::LIST_FILE)]
            .into_iter()
            .filter_map(|p| list_bytes(&p))
            .find(|b| &list_hash(b) == hash)?,
        None => list_bytes(&own.join(super::LIST_FILE))?,
    };
    signed_list(&b, trust)
}

/// The record of a way back cut short in the updater's folder `dir`, read
/// only when that folder and [`KEPT`] in it are SYSTEM's and the
/// administrators' alone ([`why_not_private`]), so no other account can have
/// written it, and only when it names the .msi's program.
pub fn going_back_in(dir: &Path) -> Option<GoingBack> {
    // A test run as neither SYSTEM nor an administrator can't make such
    // folders (make_private_dir).
    let private = |d: &Path| {
        (cfg!(test) && !sys::admin_or_system()) || sys::folder(d).is_ok_and(|f| why_not_private(&f).is_none())
    };
    let kept = dir.join(KEPT);
    if !(private(dir) && private(&kept)) {
        return None;
    }
    let r = read_going_back(&kept.join(GOING_BACK_RECORD))?;
    (Install::of("windows", std::env::consts::ARCH, &r.program) == Some(Install::Windows)).then_some(r)
}

/// The first file in the install folder `dir`, or a folder below it, that
/// another program holds open: one Windows won't open to delete while
/// sharing nothing (32, 5); or a program of the folder that runs, which
/// Windows lets be opened so, to be renamed. An uninstall leaves such a file
/// in place until Windows restarts, and the older release's installer would
/// keep it. The app is left out: the .msi closes it first.
fn held_file(dir: &Path) -> Option<String> {
    held_open(dir).or_else(|| {
        let names = ["validator.exe", "validator-setup.exe", LYREBIRD_EXE].map(String::from);
        let want = format!("{}\\", dir.to_string_lossy().trim_end_matches('\\').to_ascii_lowercase());
        let found = sys::processes_named(&names)?;
        let (pid, session, image) =
            found.into_iter().find(|(_, _, image)| image.to_string_lossy().to_ascii_lowercase().starts_with(&want))?;
        Some(format!("{} runs (process {pid}, session {session})", image.display()))
    })
}

/// [`held_file`]'s look at the files themselves.
fn held_open(dir: &Path) -> Option<String> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::DELETE;
    let mut folders = vec![dir.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else { continue };
        for e in entries.flatten() {
            let path = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() => folders.push(path),
                Ok(t) if t.is_file() && e.file_name() != APP_EXE => {
                    if let Err(err) = std::fs::OpenOptions::new().access_mode(DELETE).share_mode(0).open(&path) {
                        if matches!(err.raw_os_error(), Some(32 | 5)) {
                            return Some(format!("{} is in use ({})", path.display(), os_words(&err)));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    None
}

/// Whether `program` is the one the release.json beside it lists: a
/// release, as the node names it ([`crate::software::software_id_of`]).
fn listed_program(program: &Path) -> bool {
    crate::software::software_id_of(program, crate::software::target(), "").1 == crate::software::Kind::Release
}

/// Whether Windows still has file operations for its next restart in the
/// folder `dir` or below it (`PendingFileRenameOperations`), as an
/// uninstall that ended with 3010 leaves them for files it couldn't move
/// aside; or the list can't be read, which counts as some.
fn renames_pending_in(dir: &Path) -> bool {
    let Ok(key) = windows_registry::LOCAL_MACHINE.open(r"SYSTEM\CurrentControlSet\Control\Session Manager") else {
        return true;
    };
    match key.get_multi_string("PendingFileRenameOperations") {
        Ok(ops) => pending_in(&ops, dir),
        Err(e) => e.code().0 != NO_KEY,
    }
}

/// Whether Windows Installer has an installation under way: it keeps its
/// `InProgress` key while one runs. An uninstall a run started may still be
/// at work after the task's limit ended that run.
fn msi_in_progress() -> bool {
    windows_registry::LOCAL_MACHINE.open(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress").is_ok()
}

/// Whether one of Windows' operations for its restart (`\??\C:\...`, each
/// a path or an empty one) is in the folder `dir` or below it. Windows
/// compares paths without case.
fn pending_in(ops: &[String], dir: &Path) -> bool {
    let want = format!("{}\\", dir.to_string_lossy().trim_end_matches('\\').to_ascii_lowercase());
    ops.iter().any(|op| op.trim_start_matches(r"\??\").to_ascii_lowercase().starts_with(&want))
}

/// Whether Windows has no validator service (1060).
fn no_service() -> bool {
    matches!(service_command_line(crate::service::SERVICE_NAME), Ok(None))
}

/// The reason in an installer's end, or what it did.
fn end_words(end: Installed) -> String {
    match end {
        Installed::Done => "it installed".into(),
        Installed::Restart => "it finishes when Windows restarts".into(),
        Installed::Later(w)
        | Installed::Retry(w)
        | Installed::RetryAfterRun(w)
        | Installed::Failed(w)
        | Installed::Broken(w) => w,
    }
}

// ------------------------------------------------------------ The way back --

/// Why the installer of the release installed can't run, going back across
/// a version drop ([`Windows::installer_again`]).
enum Again {
    /// None usable is kept ([`node_api::sm::auto::NO_INSTALLER_KEPT`]).
    Unusable(String),
    /// It can't run now, in the way back's words.
    NotNow(String),
}

impl Again {
    fn words(self) -> String {
        match self {
            Again::Unusable(w) | Again::NotNow(w) => w,
        }
    }
}

/// The installer of `now` kept in `<U>\kept\installed\` and its file, as
/// far as can be checked without copying it: its record names exactly
/// `now`, the file 6529's list names, and the file is
/// there, of that size.
///
/// # Errors
///
/// Why it isn't usable.
fn kept_again(ctx: &Ctx<'_>, now: &str) -> Result<(PathBuf, UpdateFile), String> {
    let dir = ctx.own.join(KEPT).join(INSTALLED);
    settle(&dir);
    let r = read_record(&dir.join(RECORD)).ok_or("the updater kept no installer of it")?;
    if r.version != now {
        return Err(format!("the installer the updater kept is of {}", r.version));
    }
    if ctx.listed_file(Install::Windows, now).as_ref() != Some(&r.file) {
        return Err(format!("the one kept isn't the installer of {} that 6529's release list names", r.version));
    }
    let path = dir.join(&r.file.name);
    if !std::fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() == r.file.size) {
        return Err("the one kept is damaged or missing".into());
    }
    Ok((path, r.file))
}

/// Where the way back comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// `<U>\kept\installed\`, the installer this updater ran last.
    Installed,
    /// `<U>\kept\back\`, the way back kept before.
    Back,
    /// `<data>\run\update\way-back\`, the running validator's download.
    Node,
}

impl Source {
    fn dir(self, own: &Path, data_root: &Path) -> PathBuf {
        match self {
            Source::Installed => own.join(KEPT).join(INSTALLED),
            Source::Back => own.join(KEPT).join(BACK),
            Source::Node => install::dir(data_root).join(WAY_BACK_DIR),
        }
    }

    fn words(self) -> &'static str {
        match self {
            Source::Installed => "the updater's last installer",
            Source::Back => "the way back kept before",
            Source::Node => "the validator's download",
        }
    }
}

/// The sources whose record names release `from` with exactly the file
/// 6529's list gives it (`listed`), in the order tried. The records only
/// point to a file, which is checked again.
pub fn way_back_order(
    from: &str,
    listed: &UpdateFile,
    installed: Option<&Previous>,
    back: Option<&Previous>,
    node: Option<&Previous>,
) -> Vec<Source> {
    let names = |r: Option<&Previous>| r.is_some_and(|r| r.version == from && r.file == *listed);
    [(Source::Installed, installed), (Source::Back, back), (Source::Node, node)]
        .into_iter()
        .filter(|(_, r)| names(*r))
        .map(|(s, _)| s)
        .collect()
}

/// A kept folder's record, in the updater's own folder, read up to
/// [`MAX_RECORD`] bytes.
fn read_record(path: &Path) -> Option<Previous> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path).ok()?.take(MAX_RECORD).read_to_end(&mut bytes).ok()?;
    Previous::parse(&bytes).ok()
}

/// The validator's [`WAY_BACK_FILE`] in its data folder `data_root`, read
/// as every file the validator writes is ([`super::read_node_file`]).
fn read_node_record(data_root: &Path) -> Option<Previous> {
    let path = install::dir(data_root).join(WAY_BACK_FILE);
    Previous::parse(&super::read_node_file(data_root, &path, MAX_RECORD).ok()?).ok()
}

/// Opens the installer of source `s` at `path` for its copy: the
/// validator's download as every file it writes ([`super::open_node_file`]),
/// one of the updater's own as it is.
fn open_source(s: Source, data_root: &Path, path: &Path) -> Result<std::fs::File, String> {
    let opened = match s {
        Source::Node => super::open_node_file(data_root, path),
        Source::Installed | Source::Back => std::fs::File::open(path),
    };
    opened.map_err(|e| format!("it can't be read ({})", os_words(&e)))
}

/// Makes [`KEPT`] in `own`, or checks the one there ([`make_private_dir`]).
fn make_kept(own: &Path) -> Result<PathBuf, String> {
    let kept = own.join(KEPT);
    make_private_dir(&kept)?;
    Ok(kept)
}

/// Makes the folder `dir`, whose parent exists, with [`PRIVATE_SDDL`] in
/// one call: the updater's own copies of files ([`WORK`], the folders in
/// [`KEPT`]), which no other account needs to open. Then it checks the
/// folder through a handle on it ([`hold_private`]), whether it was just
/// made or was there already: one another account made, or a link, is
/// refused and left as it is.
///
/// # Errors
///
/// It can't be made, or the one there isn't SYSTEM's and the
/// administrators' alone.
pub fn make_private_dir(dir: &Path) -> Result<(), String> {
    // Only SYSTEM or an administrator may name the administrators as the
    // owner. The updater always runs as SYSTEM (`own_dir`); its tests may
    // run as neither.
    if cfg!(test) && !sys::admin_or_system() {
        return match std::fs::create_dir(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                Err(format!("{} couldn't be made ({})", dir.display(), os_words(&e)))
            }
            _ => Ok(()),
        };
    }
    sys::make_dir(dir, PRIVATE_SDDL)?;
    hold_private(dir).map(drop)
}

/// A folder of the updater's, open while it is used. The handle reads the
/// folder and shares no delete, so while it is open nobody can delete or
/// rename the folder: the path stays the folder that was checked through
/// it. Files in it can still be made, renamed and removed.
pub struct Held {
    _handle: Option<std::fs::File>,
}

/// Opens the updater's folder `dir` ([`Held`]) and checks it through that
/// handle: a plain folder, SYSTEM's and the administrators' alone
/// ([`why_not_private`]).
///
/// # Errors
///
/// It can't be opened, or it fails the check; the words name the repair.
fn hold_private(dir: &Path) -> Result<Held, String> {
    // A test run as neither SYSTEM nor an administrator can't make such a
    // folder (make_private_dir).
    if cfg!(test) && !sys::admin_or_system() {
        return Ok(Held { _handle: None });
    }
    let handle = sys::open_dir(dir, true)
        .map_err(|e| format!("{} can't be read ({}). {FOLDER_FIX}", dir.display(), os_words(&e)))?;
    let f = sys::folder_of(&handle, dir).map_err(|e| format!("{e}. {FOLDER_FIX}"))?;
    match why_not_private(&f) {
        Some(why) => Err(format!("{} {why}, so the updater doesn't use it. {FOLDER_FIX}", dir.display())),
        None => Ok(Held { _handle: Some(handle) }),
    }
}

/// Waits, for at most `within`, until no run of the updater holds its lock
/// at `lock` (`System::lock_file`, in [`KEPT`] in the updater's folder),
/// nor holds those two folders open ([`Held`]), which it lets go of just
/// after the lock: `validator service remove-updater` removes the
/// updater's folder only then. A run uses the folders only once they pass
/// its checks, so in folders that fail them, or aren't there, no run holds
/// anything, and nothing in them is opened: they may be another account's,
/// with a link in them. No lock file, no lock. The lock file is opened as
/// itself, never what a link there points to.
///
/// # Errors
///
/// A run still holds the lock or a folder, or the lock can't be read.
pub fn wait_unlocked(lock: &Path, within: Duration) -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT};
    let kept = lock.parent().unwrap_or(lock);
    let own = kept.parent().unwrap_or(kept);
    // A test run as neither SYSTEM nor an administrator can't make such
    // folders (make_private_dir).
    let used = |dir: &Path| {
        (cfg!(test) && !sys::admin_or_system()) || sys::folder(dir).is_ok_and(|f| why_not_private(&f).is_none())
    };
    if !(used(own) && used(kept)) {
        return Ok(());
    }
    let until = std::time::Instant::now() + within;
    let wait = |what: &Path| {
        if std::time::Instant::now() >= until {
            return Err(format!(
                "a run of the updater still holds {} after {} seconds",
                what.display(),
                within.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(500));
        Ok(())
    };
    loop {
        let f = match std::fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(lock) {
            // 2 and 3: no such file, or no such folder.
            Err(e) if matches!(e.raw_os_error(), Some(2 | 3)) => break,
            Err(e) => return Err(format!("{} can't be read ({})", lock.display(), os_words(&e))),
            Ok(f) => f,
        };
        if f.try_lock().is_ok() {
            break;
        }
        drop(f);
        wait(lock)?;
    }
    // A folder a run holds can't be opened to be deleted (32, in use).
    for dir in [kept, own] {
        while std::fs::OpenOptions::new()
            .access_mode(DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)
            .is_err_and(|e| e.raw_os_error() == Some(32))
        {
            wait(dir)?;
        }
    }
    Ok(())
}

/// Puts `dest` back from `dest.old` when a run was cut short between the
/// two renames of [`replace_dir`], so the way back it held isn't lost.
fn settle(dest: &Path) {
    let old = dest.with_extension("old");
    if std::fs::symlink_metadata(dest).is_err() && std::fs::symlink_metadata(&old).is_ok() {
        let _ = std::fs::rename(&old, dest);
    }
}

fn write_record(dir: &Path, version: &str, file: &UpdateFile) -> Result<(), String> {
    let r = Previous { format: READY_FORMAT, version: version.into(), file: file.clone() };
    let bytes = serde_json::to_vec_pretty(&r).map_err(|e| format!("its record couldn't be written ({e})"))?;
    super::write_whole(dir, RECORD, &bytes).map_err(|e| format!("its record couldn't be written ({})", os_words(&e)))
}

/// A rename of a folder that tries again for up to 30 seconds while another
/// program holds a file in it (5, 32). A scanner of new files does, while
/// it reads a fresh installer.
fn rename_patiently(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match std::fs::rename(from, to) {
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32)) && tries < 60 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(500));
            }
            done => return done,
        }
    }
}

/// Puts the folder `staged` in place of `dest` whole. The folder before
/// stays until the new one is in place.
fn replace_dir(staged: &Path, dest: &Path) -> Result<(), String> {
    settle(dest);
    let old = dest.with_extension("old");
    let _ = std::fs::remove_dir_all(&old);
    if std::fs::symlink_metadata(dest).is_ok() {
        rename_patiently(dest, &old)
            .map_err(|e| format!("{} couldn't be moved aside ({})", dest.display(), os_words(&e)))?;
    }
    if let Err(e) = rename_patiently(staged, dest) {
        let _ = std::fs::rename(&old, dest);
        return Err(format!("{} couldn't be put in place ({})", dest.display(), os_words(&e)));
    }
    let _ = std::fs::remove_dir_all(&old);
    Ok(())
}

/// Copies the open file `src` into the folder `staged`, checks the copy's
/// size and SHA-256 against `file` and with `check` (Authenticode), and
/// records it as release `version`'s.
fn stage(
    src: std::fs::File,
    staged: &Path,
    version: &str,
    file: &UpdateFile,
    check: &dyn Fn(&Path) -> Result<(), String>,
) -> Result<(), String> {
    // The validator writes its download, so a file of another size fails
    // here, before any copy: the size of the file opened, not of a path.
    let len = src.metadata().map_err(|e| format!("it can't be read ({})", os_words(&e)))?.len();
    if len != file.size {
        return Err(format!("it has {len} bytes, not the {} that 6529's release list gives", file.size));
    }
    let copy = super::copy_checked(src, staged, &file.name, file.size, &file.sha256)?;
    check(&copy)?;
    write_record(staged, version, file)
}

/// Keeps the installer of `from` in `<U>\kept\back\`, from the first source
/// of [`way_back_order`] whose copy passes the checks, and says which.
/// `listed` is `from`'s file as 6529's list gives it.
///
/// # Errors
///
/// Why none could be kept. The way back kept before, if any, stays.
pub fn keep_back(
    own: &Path,
    data_root: &Path,
    from: &str,
    listed: &UpdateFile,
    check: &dyn Fn(&Path) -> Result<(), String>,
    log: &Log,
) -> Result<Source, String> {
    let kept = own.join(KEPT);
    settle(&kept.join(INSTALLED));
    settle(&kept.join(BACK));
    let order = way_back_order(
        from,
        listed,
        read_record(&kept.join(INSTALLED).join(RECORD)).as_ref(),
        read_record(&kept.join(BACK).join(RECORD)).as_ref(),
        read_node_record(data_root).as_ref(),
    );
    if order.is_empty() {
        return Err(format!("no installer of {from} is kept on this computer, and the validator hasn't downloaded it"));
    }
    let staged = make_kept(own)?.join("back.new");
    let mut why = String::new();
    for s in order {
        let path = s.dir(own, data_root).join(&listed.name);
        match open_source(s, data_root, &path).and_then(|src| stage(src, &staged, from, listed, check)) {
            Ok(()) => {
                replace_dir(&staged, &kept.join(BACK))?;
                return Ok(s);
            }
            Err(e) => {
                log.line(&format!("{} can't be the way back to {from}: {e}", s.words()));
                why = e;
            }
        }
    }
    let _ = std::fs::remove_dir_all(&staged);
    Err(why)
}

/// After an install of release `to` from the checked `copy`, keeps it in
/// `<U>\kept\installed\` as the way back of the next update, so that one
/// needs no download.
///
/// # Errors
///
/// Why it isn't kept.
pub fn keep_installed(own: &Path, copy: &Path, to: &str, file: &UpdateFile) -> Result<(), String> {
    let kept = make_kept(own)?;
    let staged = kept.join("installed.new");
    let src = std::fs::File::open(copy).map_err(|e| format!("{} can't be read ({})", copy.display(), os_words(&e)))?;
    super::copy_checked(src, &staged, &file.name, file.size, &file.sha256)?;
    write_record(&staged, to, file)?;
    replace_dir(&staged, &kept.join(INSTALLED))
}

/// The kept installer of `to` and its file, for going back. `listed` is
/// `to`'s file in the list checked this run, when it still names one.
///
/// # Errors
///
/// No installer of `to` is kept, or it isn't the one the list names.
pub fn kept_back(own: &Path, to: &str, listed: Option<&UpdateFile>) -> Result<(PathBuf, UpdateFile), String> {
    let dir = own.join(KEPT).join(BACK);
    settle(&dir);
    let r = read_record(&dir.join(RECORD)).ok_or_else(|| format!("no installer of {to} is kept on this computer"))?;
    if r.version != to {
        return Err(format!("the installer kept on this computer is for {}, not {to}", r.version));
    }
    if listed != Some(&r.file) {
        return Err(format!("the installer of {to} kept on this computer isn't the one 6529's release list names"));
    }
    Ok((dir.join(&r.file.name), r.file))
}

// ------------------------------------------------------------ Its folder --

/// Who a folder's owner or an entry of its list names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// SYSTEM.
    System,
    /// The administrators.
    Admins,
    /// Windows' installer service (`NT SERVICE\TrustedInstaller`), which
    /// Program Files lets change every folder in it.
    Installer,
    /// The creator of what is made in the folder (`CREATOR OWNER`), an entry
    /// for what is made in it, never the folder itself.
    Creator,
    /// Any other account or group.
    Other,
}

impl Who {
    /// SYSTEM or the administrators.
    pub fn admin(self) -> bool {
        matches!(self, Who::System | Who::Admins)
    }
}

/// `NT SERVICE\TrustedInstaller`'s SID, the same on every Windows (the
/// SHA-1 of its name).
const TRUSTED_INSTALLER_SID: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// An entry of a folder's list of permissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// Allows the rights `mask` to `who`.
    Allow(u32, Who),
    /// Denies something, which never lets anyone in.
    Deny,
    /// A kind this check doesn't read, which might allow anything.
    Unknown,
}

/// A folder as Windows describes it, read without following a link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folder {
    /// A folder, not a link or a file.
    pub plain: bool,
    /// Its owner, who may always change its list.
    pub owner: Who,
    /// Its list; `None` when it has none, which lets everyone in.
    pub list: Option<Vec<Entry>>,
}

/// The rights that change a folder or what it holds.
const CHANGE: u32 = {
    use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE};
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, WRITE_DAC,
        WRITE_OWNER,
    };
    FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_DELETE_CHILD
        | FILE_WRITE_ATTRIBUTES
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_ALL
        | GENERIC_WRITE
};

/// Why the updater may not keep anything in `f`, if so. Its owner may
/// always change its list, so it must be SYSTEM or the administrators.
pub fn why_not_used(f: &Folder) -> Option<&'static str> {
    if !f.plain {
        return Some("isn't a plain folder");
    }
    if !f.owner.admin() {
        return Some("isn't owned by SYSTEM or the administrators");
    }
    let Some(list) = &f.list else { return Some("has no list of permissions, so every account may change it") };
    let opens = |e: &Entry| match e {
        Entry::Allow(mask, who) => !who.admin() && mask & CHANGE != 0,
        Entry::Deny => false,
        Entry::Unknown => true,
    };
    list.iter().any(opens).then_some("lets accounts other than SYSTEM and the administrators change it")
}

/// Why `f` isn't SYSTEM's and the administrators' alone, if so: as
/// [`why_not_used`], and no other account may open anything in it either.
/// One that could hold a file there open, or locked, could stop the
/// updater, or read the copy of a file it made.
pub fn why_not_private(f: &Folder) -> Option<&'static str> {
    if let Some(why) = why_not_used(f) {
        return Some(why);
    }
    let opens = |e: &Entry| match e {
        Entry::Allow(_, who) => !who.admin(),
        Entry::Deny => false,
        Entry::Unknown => true,
    };
    f.list.iter().flatten().any(opens).then_some("lets accounts other than SYSTEM and the administrators open it")
}

/// The .msi's own check of the validator's data folder at `root` as its
/// install leaves it (`crate::service::check_installed_data_dir`), which
/// the installer's steps run in as SYSTEM: a plain folder that SYSTEM or
/// the administrators own, that no other account may change and the
/// service may not delete or rename, with no link, and nothing another
/// account owns, directly in it; `logs` and `run` in it each the
/// administrators', never empty. The validator's service, which may change
/// everything else in it, could have put a link there.
///
/// # Errors
///
/// The .msi's own words: why it refuses the folder, and the fix.
fn check_data_dir(root: &Path) -> Result<(), String> {
    let dir = root.to_string_lossy();
    // As SYSTEM: what an administrator's own account owns there, and no
    // other account may change, is the administrators' first.
    if sys::system() {
        // What it couldn't give, the check says, after the folder's own
        // refusal, whose fix comes first.
        for line in &crate::service::adopt_admins_own(&dir).lines {
            Log::new(install::updater_dir_here(Install::Windows).as_deref()).line(line);
        }
    }
    crate::service::check_installed_data_dir(&dir)
}

/// Why an install or a way back waits, in the result's words, while the
/// validator's data folder fails [`check_data_dir`]. The log has the .msi's
/// own words.
pub const DATA_DIR_WAITS: &str = "the validator's data folder fails the installer's check";

/// Why a way back stops while the validator's data folder fails
/// [`check_data_dir`]: nothing tries it again, so the words say where the
/// fix is.
pub const DATA_DIR_STOPS_BACK: &str =
    "the validator's data folder fails the installer's check (validator service install --dry-run says what to \
     change)";

/// The status's line while the validator's data folder at `root` fails
/// [`check_data_dir`]. The .msi refuses such a folder too, so running it
/// again fixes nothing until the folder is fixed. Its dry run, as an
/// administrator, gives the .msi's own words for the folder as it is: what
/// is wrong, and the command that fixes it.
pub fn data_dir_blocked_line(root: &Path) -> String {
    format!(
        "The validator's data folder fails the 6529 Validator installer's check, so updates don't install by \
         themselves. To see what to change, run validator service install --dry-run --data-dir \"{}\" in \
         PowerShell opened as administrator.",
        root.display()
    )
}

/// Why a run that isn't SYSTEM's stops before it reads or changes anything:
/// only the task's run, as SYSTEM, may run an installer.
pub fn only_system_line() -> String {
    let task = crate::service::UPDATER_TASK;
    format!(
        "The updater installs releases, so only SYSTEM runs it, from the scheduled task {task}. To start a run \
         now, in PowerShell opened as administrator: schtasks /Run /TN \"{task}\""
    )
}

/// Why an installer doesn't run in a run that isn't SYSTEM's, for the log.
const ONLY_SYSTEM: &str = "only the scheduled task's run, as SYSTEM, runs an installer";

/// The updater's folder at `dir`, made by `validator service install` (the
/// .msi, as SYSTEM) before anything goes in it: [`own_dir_at`].
///
/// # Errors
///
/// As [`own_dir_at`].
pub fn make_updater_dir(dir: &Path) -> Result<(), String> {
    own_dir_at(dir)
}

/// Lets the validator's service read the file at `path` in the updater's
/// folder ([`shown_sddl`]), after each write: the folder's own list gives
/// it nothing.
///
/// # Errors
///
/// Windows refused the new list.
pub fn shown_to_validator(path: &Path) -> std::io::Result<()> {
    // The list gives the file to SYSTEM and the administrators: a test run
    // as neither couldn't write or read it again (`make_private_dir`).
    if cfg!(test) && !sys::admin_or_system() {
        return Ok(());
    }
    sys::set_list(path, &shown_sddl(&crate::service::service_sid(crate::service::SERVICE_NAME)))
}

/// The folder of the updater's own program
/// (`crate::service::windows_updater_program_dir`): owned by the
/// administrators, with its own list: SYSTEM and the administrators full,
/// Users read and run. None of Program Files' entries: they include ones
/// the check refuses (the creator's, TrustedInstaller's), and a later
/// change to Program Files' list would reach this folder too.
const PROGRAM_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

/// The folder of the updater's own program at `dir`, made by `validator
/// service install` with [`PROGRAM_SDDL`] in one call, or the one there
/// checked ([`why_not_used`]: every account may read it).
///
/// # Errors
///
/// It can't be made, or another account could change it.
pub fn make_program_dir(dir: &Path) -> Result<(), String> {
    checked_dir(dir, PROGRAM_SDDL, &[], why_not_used)
}

/// Why the folder of the installed program at `folder` (`...\6529
/// Validator`) may not be trusted, if so ([`why_not_installed`]): the
/// updater's copy of the program comes from it, and the task runs that
/// copy as SYSTEM. In Program Files only SYSTEM, the administrators and
/// Windows' installer service may change it; an .msi installed on another
/// drive takes that drive's list, which may let every user change it.
pub fn installed_folder_refusal(folder: &Path) -> Option<String> {
    let why = sys::folder(folder).map_or(Some("can't be read"), |f| why_not_installed(&f))?;
    Some(format!(
        "{} {why}, so the automatic updater doesn't take its program from it. To have updates install by \
         themselves, uninstall 6529 Validator and install it again in its own folder in Program Files.",
        folder.display()
    ))
}

/// Why the folder the .msi installed the program in may not be trusted, if
/// so: as [`why_not_used`], but with the entries Program Files gives every
/// folder made in it, Windows' installer service's (TrustedInstaller) and
/// the creator's, which only SYSTEM, the administrators and that service
/// can be there.
pub fn why_not_installed(f: &Folder) -> Option<&'static str> {
    let ours = |who: Who| matches!(who, Who::System | Who::Admins | Who::Installer);
    if !f.plain {
        return Some("isn't a plain folder");
    }
    if !ours(f.owner) {
        return Some("isn't owned by SYSTEM, the administrators or Windows' installer");
    }
    let Some(list) = &f.list else { return Some("has no list of permissions, so every account may change it") };
    let opens = |e: &Entry| match e {
        Entry::Allow(mask, who) => !(ours(*who) || *who == Who::Creator) && mask & CHANGE != 0,
        Entry::Deny => false,
        Entry::Unknown => true,
    };
    list.iter()
        .any(opens)
        .then_some("lets accounts other than SYSTEM, the administrators and Windows' installer change it")
}

/// Whether the folders the updater checks at the start of each run would
/// stop it, as far as an account that is neither SYSTEM nor an
/// administrator can tell (the validator's service, for its page): the
/// folder of the updater's program ([`why_not_used`]), the installed
/// program's ([`why_not_installed`]), and the updater's own folder, which
/// only SYSTEM and the administrators may open, so one this account can
/// read at all fails ([`why_not_private`]); one it can't read is left to
/// the updater. A folder that isn't there says nothing.
pub fn folders_stop_updater(program_dir: &Path, installed_dir: &Path, own: &Path) -> Option<StopFolder> {
    let fails =
        |p: &Path, check: fn(&Folder) -> Option<&'static str>| sys::folder(p).is_ok_and(|f| check(&f).is_some());
    if fails(installed_dir, why_not_installed) {
        Some(StopFolder::Installed)
    } else if fails(program_dir, why_not_used) || fails(own, why_not_private) {
        Some(StopFolder::Updater)
    } else {
        None
    }
}

/// Which folder would stop the updater ([`folders_stop_updater`]), for the
/// step that fixes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopFolder {
    /// The installed program's: install it again in its own folder in
    /// Program Files ([`installed_folder_refusal`]).
    Installed,
    /// The updater's program folder or its own: remove the updater, then
    /// install again.
    Updater,
}

/// The command that deletes the updater's task, by its path, with
/// Windows' own schtasks.exe.
pub fn task_removal() -> Vec<String> {
    let schtasks = crate::service::system_program("schtasks");
    [schtasks.as_str(), "/Delete", "/TN", crate::service::UPDATER_TASK, "/F"].iter().map(|a| a.to_string()).collect()
}

/// Whether the service's command line asks for no page (`--no-ui`).
pub fn no_ui(command_line: &str) -> bool {
    command_line.split_whitespace().any(|w| w == "--no-ui")
}

/// Whether this process runs as SYSTEM, from its token.
pub fn running_as_system() -> bool {
    sys::system()
}

/// Asks Windows never to follow, in this process, a link (a junction) that
/// no administrator made: the redirection trust policy, enforced. For each
/// run of this program as SYSTEM that reads or changes what the validator's
/// service may write: the updater, and `validator service` as the .msi runs
/// it. Windows without that policy (before Windows 11 and Server 2022, or
/// switched off) says so, and the checks of each file stay the guard.
///
/// # Errors
///
/// This Windows has no such policy, in a line for the log.
pub fn trust_only_admins_links() -> Result<(), String> {
    sys::trust_only_admins_links()
        .map_err(|e| format!("this Windows can't refuse links other accounts made (Windows error {e})"))
}

/// A file the validator's service wrote, as Windows describes the file
/// opened ([`check_node_file`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeFile {
    /// A link (any reparse point), opened as itself.
    pub link: bool,
    /// Its names: a second one is a hard link to a file elsewhere.
    pub names: u32,
    /// Its full path, as Windows resolves it.
    pub path: String,
    /// The validator's data folder's, the same way.
    pub folder: String,
    /// Its owner.
    pub owner: Owner,
}

/// Who owns a file the updater reads in the validator's data folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// The validator's service, which writes it.
    Service,
    /// SYSTEM, the administrators, or the account the updater runs as,
    /// which may read its own files anyway: the .msi's `validator init`, as
    /// SYSTEM, writes `config.toml`.
    Updater,
    /// Any other account.
    Other,
}

/// Whether `path` is inside `folder`, both full paths as Windows resolves
/// them, which compares them without case.
fn inside(folder: &str, path: &str) -> bool {
    let (folder, path) = (folder.to_lowercase(), path.to_lowercase());
    let folder = folder.trim_end_matches('\\');
    path.len() > folder.len() && path.starts_with(folder) && path[folder.len()..].starts_with('\\')
}

/// Why the updater may not read `f` as a file the validator's service
/// wrote, if so.
pub fn why_not_node_file(f: &NodeFile) -> Option<&'static str> {
    if f.link {
        return Some("a link");
    }
    if f.names != 1 {
        return Some("a file with more than one name");
    }
    if !inside(&f.folder, &f.path) {
        return Some("outside the validator's data folder");
    }
    (f.owner == Owner::Other).then_some("owned by another account")
}

/// The checks of a file the validator's service wrote, on the open file
/// (`super::open_node_file`), as SYSTEM reads it. The service may change
/// everything in its data folder `data`: a link there, or higher up in the
/// path, could lead SYSTEM to a file only SYSTEM may read, or a hard link
/// could give such a file a second name there. Windows without the
/// redirection trust policy ([`trust_only_admins_links`]) follows such
/// links.
///
/// # Errors
///
/// The file isn't one the updater may read, or Windows can't say.
pub fn check_node_file(data: &Path, file: &std::fs::File) -> std::io::Result<()> {
    let service = crate::service::service_sid(crate::service::SERVICE_NAME);
    let seen = sys::node_file(data, file, &service)?;
    why_not_node_file(&seen).map_or(Ok(()), |why| Err(std::io::Error::other(why)))
}

/// Why a file of the validator's isn't read when a link or a junction lies
/// in its path below the data folder ([`open_below`]).
pub const LINK_IN_PATH: &str = "a link or a junction in its path";

/// Opens `path`, a file in the validator's data folder `data`, to read it
/// with no reparse point followed below `data`: a link or a junction
/// anywhere in the path, made by any account, is refused, not followed.
/// On Windows 10 version 1803 and later, the data folder itself must be a
/// plain directory. Windows opens the path below it relative to that same
/// handle and stops at the first reparse point (`OBJ_DONT_REPARSE`).
/// The redirection trust policy on Windows 11 and Server 2022 only refuses
/// the links no administrator made. The open lends a pipe SYSTEM's identity
/// for identification only.
/// A Windows older than that, by the version it gives, opens with
/// `fallback`, which opens a link itself, and the checks of the file opened
/// stay the guard ([`check_node_file`]). On a newer one, any failure of the
/// open is an error, never a fallback.
///
/// # Errors
///
/// It can't be opened; [`LINK_IN_PATH`]; `path` isn't below `data`.
pub fn open_below(data: &Path, path: &Path, fallback: &std::fs::OpenOptions) -> std::io::Result<std::fs::File> {
    use std::path::Component;
    let outside = || std::io::Error::other("outside the validator's data folder");
    let below = path.strip_prefix(data).map_err(|_| outside())?;
    if below.as_os_str().is_empty() || below.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(outside());
    }
    match sys::open_no_reparse(data, below) {
        Err(sys::NoReparse::Unknown) => fallback.open(path),
        Err(sys::NoReparse::Reparse) => Err(std::io::Error::other(LINK_IN_PATH)),
        Err(sys::NoReparse::Io(e)) => Err(e),
        Ok(f) => Ok(f),
    }
}

/// Makes the file `below` the validator's data folder `data` anew, with
/// the security descriptor `sddl` in the same call and `text` in it, no
/// link or junction followed below `data` (`crate::service::Step::KeepFile`).
/// Refused on a Windows before 10 version 1803, which the installer doesn't
/// support.
///
/// # Errors
///
/// It can't be made, a link lies in the path, or this Windows can't tell.
pub fn make_file_below(data: &Path, below: &Path, sddl: &str, text: &[u8]) -> Result<(), String> {
    let at = || data.join(below).display().to_string();
    match sys::make_file_below(data, below, sddl, text) {
        Ok(()) => Ok(()),
        Err(sys::NoReparse::Reparse) => Err(format!("{} isn't made: {LINK_IN_PATH}", at())),
        Err(sys::NoReparse::Unknown) => Err(format!(
            "{} isn't made: this Windows can't refuse links in its path (Windows 10 version 1803 and later can)",
            at()
        )),
        Err(sys::NoReparse::Io(e)) => Err(format!("{} couldn't be made ({})", at(), os_words(&e))),
    }
}

/// Writes `bytes` as `name` (config.toml, `System::put_config`) directly in
/// the validator's data folder `data`, whole, with no link or junction
/// followed: a new file there, which takes the folder's inherited entries
/// (the service's grants, as config.toml has them), then renamed over
/// `name` through its handle. A link at `name` is replaced, never followed.
/// Refused on a Windows before 10 version 1803, which the installer
/// doesn't support.
///
/// # Errors
///
/// It can't be written, a link lies in the way, or this Windows can't tell.
pub fn put_in_data(data: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    if !install::safe_name(name) {
        return Err(format!("{name} isn't a plain file name"));
    }
    match sys::replace_in(data, name, bytes) {
        Ok(()) => Ok(()),
        Err(sys::NoReparse::Reparse) => Err(format!("{name} isn't put back: {LINK_IN_PATH}")),
        Err(sys::NoReparse::Unknown) => Err(super::CANT_PUT_BACK.into()),
        Err(sys::NoReparse::Io(e)) => Err(format!("{name} couldn't be put back ({})", os_words(&e))),
    }
}

/// What to do about an updater's folder that fails its check:
/// `remove-updater` deletes the task first, so nothing runs while the
/// folder goes, then the folders, and the installer sets them up again.
const FOLDER_FIX: &str = "In PowerShell opened as administrator, run validator service remove-updater, then run \
                          the 6529 Validator installer again.";

/// Makes the updater's folder `dir` with [`PRIVATE_SDDL`] when it is
/// missing, and checks it on every run ([`why_not_private`]), with
/// [`KEPT`], [`WORK`] and [`AGAIN`] below it. It changes nothing that
/// exists: another run may hold the lock and be using them.
///
/// # Errors
///
/// It can't be made, or the updater may not use it or a folder below it.
fn own_dir_at(dir: &Path) -> Result<(), String> {
    checked_dir(dir, PRIVATE_SDDL, &[KEPT, WORK, AGAIN], why_not_private)
}

/// [`own_dir_at`]'s check of the updater's folder `dir` itself, for the
/// firewall's step (crate::firewall), which keeps its memory and log there:
/// made private when missing, else refused unless SYSTEM's and the
/// administrators' alone.
///
/// # Errors
///
/// It can't be made, or isn't SYSTEM's and the administrators' alone.
pub fn check_own_dir(dir: &Path) -> Result<(), String> {
    checked_dir(dir, PRIVATE_SDDL, &[], why_not_private)
}

/// Makes the folder `dir` with the descriptor `sddl` when it is missing,
/// then checks it, and each folder of `below` in it that exists, with
/// `check`. It changes nothing that exists.
///
/// # Errors
///
/// It can't be made, or one of them fails the check.
fn checked_dir(
    dir: &Path,
    sddl: &str,
    below: &[&str],
    check: fn(&Folder) -> Option<&'static str>,
) -> Result<(), String> {
    let fix = FOLDER_FIX;
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => sys::make_dir(dir, sddl)?,
        Err(e) => return Err(format!("{} can't be read ({}). {fix}", dir.display(), os_words(&e))),
        Ok(_) => {}
    }
    let paths = std::iter::once(dir.to_path_buf()).chain(below.iter().map(|b| dir.join(b)));
    for path in paths {
        if path != dir && std::fs::symlink_metadata(&path).is_err() {
            continue;
        }
        let folder = sys::folder(&path).map_err(|e| format!("{e}. {fix}"))?;
        if let Some(why) = check(&folder) {
            return Err(format!("{} {why}, so the updater doesn't use it. {fix}", path.display()));
        }
    }
    Ok(())
}

/// The version number in `release.json` beside the installed program
/// (`0.1.0`), which the .msi carries as its own.
fn installed_version_number(program: &Path) -> Option<String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    let path = program.parent()?.join("release.json");
    std::fs::File::open(path).ok()?.take(MAX_RECORD).read_to_end(&mut bytes).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    v.get("version")?.as_str().map(str::to_string)
}

/// Whether `a` and `b` are one file, as Windows resolves them.
fn same_file(a: &Path, b: &Path) -> bool {
    matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}

/// The signer's name as a line may carry it: no control characters, at
/// most 80 characters.
fn plain(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(80).collect()
}

/// 6529's Authenticode signature on the file at `path`
/// ([`sys::authenticode_signer`]); not checked in a test-feed build, whose
/// programs aren't signed.
///
/// # Errors
///
/// Why the file isn't 6529's.
pub fn signed_by_6529_at(path: &Path) -> Result<(), String> {
    if releases::TEST_FEED {
        return Ok(());
    }
    signed_by_6529(sys::authenticode_signer(path)).map_err(|e| format!("{}: {e}", path.display()))
}

/// 6529's signature, from what Windows says of the file.
fn signed_by_6529(signer: Result<String, String>) -> Result<(), String> {
    match signer? {
        n if n == SIGNER => Ok(()),
        n => Err(format!("the installer is signed by {}, not {SIGNER}", plain(&n))),
    }
}

/// Why an installer doesn't run now ([`Windows::ready_to_run`]).
#[derive(Debug, PartialEq, Eq)]
enum NotNow {
    /// Nothing counts against the release: a later run may install it.
    Later(String),
    /// The validator's data folder fails the .msi's check: a later run
    /// may install once it is fixed, as the status says.
    DataDir,
    /// A step of the updater's own failed: it counts as a try.
    Retry(String),
}

impl NotNow {
    /// The words of a way back that stops here, which end it: for the data
    /// folder, with where the fix is, since its line can't say.
    fn back_words(self) -> String {
        match self {
            NotNow::Later(w) | NotNow::Retry(w) => w,
            NotNow::DataDir => DATA_DIR_STOPS_BACK.into(),
        }
    }
}

impl From<NotNow> for Installed {
    fn from(n: NotNow) -> Installed {
        match n {
            NotNow::Later(w) => Installed::Later(w),
            NotNow::DataDir => Installed::Later(DATA_DIR_WAITS.into()),
            NotNow::Retry(w) => Installed::Retry(w),
        }
    }
}

impl Windows {
    fn check_file(&self, copy: &Path) -> Result<(), String> {
        // CI's upgrade scenario `drop` runs this updater, built for debug,
        // with installers nobody signed: only in a debug build, and only
        // when an administrator put the marker in the updater's own folder.
        #[cfg(debug_assertions)]
        if self.dir.as_ref().is_some_and(|d| d.join(KEPT).join(CI_UNSIGNED).is_file()) {
            Log::new(self.dir.as_deref()).line(&format!(
                "This is a debug build with {CI_UNSIGNED} in the updater's folder, so the Authenticode signature of \
                 {} isn't checked.",
                copy.display()
            ));
            return Ok(());
        }
        if releases::TEST_FEED {
            Log::new(self.dir.as_deref()).line(&format!(
                "This is a test-feed build, so the Authenticode signature of {} isn't checked.",
                copy.display()
            ));
            return Ok(());
        }
        signed_by_6529((self.signer)(copy))
    }

    /// Right before an installer runs: the validator's data folder
    /// (`--data-dir`) passes the .msi's own check ([`check_data_dir`]). The
    /// .msi's steps run there as SYSTEM. Each run's status already reports
    /// a folder that fails it (`blocked`); this catches one changed since.
    ///
    /// # Errors
    ///
    /// [`NotNow::DataDir`]; the log has the .msi's own words.
    fn data_dir_trusted(&self, ctx: &Ctx<'_>) -> Result<(), NotNow> {
        (self.data_check)(ctx.data.root()).map_err(|why| {
            ctx.log.line(&format!("{why}. No installer runs."));
            NotNow::DataDir
        })
    }

    /// The last checks before the installer `copy` runs: this run is
    /// SYSTEM's, the validator's data folder passes the .msi's check, and
    /// the folder of the copy is still the updater's alone. That folder is
    /// held open until the [`Held`] returned is dropped, after the
    /// installer ends.
    ///
    /// # Errors
    ///
    /// Why the installer doesn't run; the log says more.
    fn ready_to_run(&self, ctx: &Ctx<'_>, copy: &Path) -> Result<Held, NotNow> {
        if !(self.as_system)() {
            ctx.log.line(&format!("no installer runs: {ONLY_SYSTEM}"));
            return Err(NotNow::Later(ONLY_SYSTEM.into()));
        }
        self.data_dir_trusted(ctx)?;
        let folder = copy.parent().unwrap_or(copy);
        hold_private(folder).map_err(|why| {
            ctx.log.line(&why);
            NotNow::Retry("the folder of the updater's copy of the installer failed its check".into())
        })
    }

    /// Runs the checked installer `copy` quietly, its log named for
    /// `label`, and waits. Its exit code.
    fn run_quiet(&self, ctx: &Ctx<'_>, copy: &Path, label: &str, to: &str) -> Result<u32, NotNow> {
        let (log, own) = (ctx.log, ctx.own);
        prune_setup_logs(own, KEEP_LOGS);
        let args = setup_args(&setup_log(own, label));
        let app = self.program.with_file_name(APP_EXE);
        let before = (self.apps)(&app);
        (ctx.check_launch)(to).map_err(NotNow::Later)?;
        log.line(&format!("running \"{}\" {args}", copy.display()));
        let code = (self.run)(copy, &args, own)
            .map_err(|why| NotNow::Retry(format!("the installer couldn't start ({why})")))?;
        // Both forms when Burn gave an HRESULT: support looks up either.
        let raw = if win32_code(code) == code { String::new() } else { format!(" (0x{code:08X})") };
        log.line(&format!("the installer ended with code {}{raw}", code_words(code)));
        self.open_app_again(log, &app, &before);
        Ok(code)
    }

    /// After Setup.exe ran and didn't install: the .msi put the release
    /// before back, and its rollback starts the service again unless the
    /// holder's Stop is on file. A passing failure is checked only at its
    /// last try, so the updater looks now, and starts a service it finds
    /// stopped, as it does on Linux after dpkg backs out. Never over the
    /// holder's Stop, or one it can't read.
    fn service_after_backing_out(&self, ctx: &Ctx<'_>, from: &str) {
        self.start_unless_held(ctx, from, "was stopped after the installer, so it is started");
    }

    /// The service of the release `from` started when Windows says it is
    /// stopped, and said with `started` when it is; never over the holder's
    /// Stop, or one that can't be read.
    fn start_unless_held(&self, ctx: &Ctx<'_>, from: &str, started: &str) {
        if !ctx.still_installed(&format!("the start of {from}'s service")) {
            return;
        }
        if !self.holder_lets_it_run(ctx) {
            return;
        }
        ctx.log.line(&match (self.start_service)() {
            Ok(ServiceCheck::Running) => format!("{from}'s service runs"),
            Ok(ServiceCheck::Started) => format!("{from}'s service {started}"),
            Err(e) => format!("{from}'s service couldn't be started ({e})"),
        });
    }

    /// Whether the holder's Stop is off file, so the updater may stop and
    /// start the validator's service; when it isn't, the log says why the
    /// service is left as it is.
    fn holder_lets_it_run(&self, ctx: &Ctx<'_>) -> bool {
        match super::stopped_on_file(ctx.data) {
            Some(false) => true,
            Some(true) => {
                ctx.log.line("the validator stays stopped, as the holder left it");
                false
            }
            None => {
                ctx.log.line("the holder's Stop can't be read, so the validator's service is left as it is");
                false
            }
        }
    }

    /// Before each run of a way back's installer (`step`, in the log's
    /// words, and `because`, why it needs the validator stopped): the
    /// validator's service stopped and its programs ended, waited for up to
    /// [`SERVICE_STOP_WAIT`] and never past `deadline`. An older release's
    /// installer can ask Windows to close the programs that hold its files,
    /// and over a running validator it stops with 1601 at every run. The
    /// stop puts nothing on file. With the holder's Stop on file the
    /// service is stopped already, and nothing is stopped.
    ///
    /// # Errors
    ///
    /// The stop failed, or the service and its programs hadn't ended in
    /// time: this run doesn't start the installer.
    fn stop_before_way_back(
        &self,
        ctx: &Ctx<'_>,
        to: &str,
        step: &str,
        because: &str,
        deadline: Instant,
    ) -> Result<(), String> {
        if !self.holder_lets_it_run(ctx) {
            return Ok(());
        }
        let not_run = |why: String| {
            ctx.log.line(&format!("{why}, so {step} doesn't run this time"));
            Err(why)
        };
        // A stop whose wait the deadline would cut short could leave the
        // service stopping as the way back ends: nothing is stopped then.
        if deadline.saturating_duration_since(Instant::now()) < self.stop_wait {
            return not_run(format!(
                "there's no time left to stop the validator before going back to {to} runs out of time"
            ));
        }
        ctx.log.line(&format!("the validator's service is stopped before {step} runs: {because}"));
        if let Err(e) = (self.stop_service)() {
            return not_run(format!("the validator's service couldn't be stopped ({e})"));
        }
        let until = Instant::now() + self.stop_wait;
        loop {
            let left = match (self.service_ended)() {
                Ok(None) => {
                    ctx.log.line("the validator's service has stopped, and validator run and lyrebird have ended");
                    return Ok(());
                }
                Ok(Some(left)) => left,
                Err(e) => return not_run(format!("the validator's service can't be read ({e})")),
            };
            if Instant::now() >= until {
                return not_run(format!(
                    "the validator didn't stop within {} seconds ({left})",
                    self.stop_wait.as_secs()
                ));
            }
            std::thread::sleep(self.stop_poll);
        }
    }

    /// Waits until the rollback's restore-service.ps1 has finished, first
    /// giving it `start` looks to appear: the rollback of a failed run
    /// starts it detached as Setup.exe ends, and it then makes the service
    /// of the release put back. A next run of Setup.exe, or the updater's
    /// own start of the service, never overlaps it. `false` when it still
    /// runs after [`RESTORE_MAX_LOOKS`] or at `deadline`: said, and left.
    fn wait_for_restore(&self, log: &Log, start: u32, deadline: Instant) -> bool {
        let (mut seen, mut looks) = (false, 0);
        while looks < RESTORE_MAX_LOOKS && Instant::now() < deadline {
            looks += 1;
            if (self.restore_running)() {
                seen = true;
            } else if seen {
                log.line("the rollback's restore-service.ps1 has finished");
                return true;
            } else if looks >= start {
                return true;
            }
            std::thread::sleep(self.restore_poll);
        }
        // Out of looks or of time, perhaps before the first look (a long
        // sleep, a machine suspended): one more look decides.
        if (self.restore_running)() {
            log.line("the rollback's restore-service.ps1 still runs; nothing waits for it any longer");
            return false;
        }
        if seen {
            log.line("the rollback's restore-service.ps1 has finished");
        }
        true
    }

    /// After a run of a way back that didn't go back: the release it was
    /// leaving is still installed, and its service, which the run stopped
    /// first ([`Windows::stop_before_way_back`]), is started again, so the
    /// validator runs while the way back waits, and after its last run.
    /// When the run backed out, the .msi's rollback starts
    /// restore-service.ps1: the start comes once that is done, giving it
    /// [`RESTORE_START_LOOKS`] to appear, and at once when it still runs at
    /// `deadline`. Whether the script, if any, has finished.
    fn after_a_run_back(&self, ctx: &Ctx<'_>, leaving: &str, backed_out: bool, deadline: Instant) -> bool {
        let finished = !backed_out || self.wait_for_restore(ctx.log, RESTORE_START_LOOKS, deadline);
        self.start_unless_held(ctx, leaving, "is started again");
        finished
    }

    /// The .msi closes the app in every session before it replaces files,
    /// and opens it again only after an install with its window. So the
    /// updater opens it again, in the tray as at sign-in, in each session
    /// where it ran before the installer and doesn't now: the release
    /// installed, or the one before when the installer failed.
    fn open_app_again(&self, log: &Log, app: &Path, before: &[u32]) {
        if before.is_empty() {
            return;
        }
        for session in closed_in(before, &(self.apps)(app)) {
            match (self.open_app)(session, app) {
                Ok(()) => log.line(&format!("the app is open again in session {session}")),
                Err(e) => log.line(&format!("the app couldn't be opened again in session {session} ({e})")),
            }
        }
    }

    /// Runs `program` with `args` until it ends for no passing cause, as a
    /// way back runs its installer: after another installation or a
    /// passing failure, again a minute later, up to [`BACK_RUNS`] runs, of
    /// which [`BACK_TRIES`] ran and failed, while its waits stay within
    /// `deadline`. A full disk, which a minute won't free, isn't run again.
    /// `destination` is the release to install after this step or by it.
    /// `what` names it in the log. A release
    /// installed by hand meanwhile ([`Ctx::still`]) ends it before a run,
    /// with [`node_api::sm::auto::BY_HAND`]. How its last run ended.
    fn run_patiently(
        &self,
        ctx: &Ctx<'_>,
        program: &Path,
        args: &str,
        what: &str,
        destination: &str,
        deadline: Instant,
    ) -> Installed {
        let (mut runs, mut failed) = (0, 0);
        loop {
            let end = self.run_once(ctx, program, args, what, destination, setup_end);
            runs += 1;
            let why = match &end {
                Installed::Later(why) if why == node_api::sm::auto::BY_HAND => return end,
                Installed::Later(why) => why.clone(),
                Installed::Retry(why) | Installed::RetryAfterRun(why) => {
                    failed += 1;
                    why.clone()
                }
                _ => return end,
            };
            if runs >= BACK_RUNS
                || failed >= BACK_TRIES
                || why == super::DISK_FULL
                || Instant::now() + self.wait > deadline
            {
                return end;
            }
            ctx.log.line(&format!("{what} runs again in a minute: {why}"));
            std::thread::sleep(self.wait);
        }
    }

    /// One run of `program` ([`Windows::run_patiently`]), unless a release
    /// was installed by hand meanwhile or the destination is no longer allowed.
    fn run_once(
        &self,
        ctx: &Ctx<'_>,
        program: &Path,
        args: &str,
        what: &str,
        destination: &str,
        end_of: fn(u32) -> Installed,
    ) -> Installed {
        if !ctx.still_installed(what) {
            return Installed::Later(node_api::sm::auto::BY_HAND.into());
        }
        if let Err(why) = (ctx.check_launch)(destination) {
            return Installed::Failed(why);
        }
        ctx.log.line(&format!("running \"{}\" {args}", program.display()));
        match (self.run)(program, args, ctx.own) {
            Err(why) => Installed::Failed(format!("{what} couldn't start ({why})")),
            Ok(code) => {
                ctx.log.line(&format!("{what} ended with code {}", code_words(code)));
                end_of(code)
            }
        }
    }

    /// After an install that followed the uninstall going back: the Windows
    /// user the .msi recorded for the app before it (`before`), recorded
    /// again when the install left none.
    fn installed_for_again(&self, log: &Log, before: Option<&str>) {
        let Some(name) = before else { return };
        if (self.installed_for)().is_some() {
            return;
        }
        log.line(&match (self.put_installed_for)(name) {
            Ok(()) => "the Windows user this validator was installed for is recorded again".to_string(),
            Err(e) => format!("the Windows user this validator was installed for couldn't be recorded again ({e})"),
        });
    }

    /// Whether a release of the validator is still installed: Windows
    /// Installer lists a product of it. A list that can't be read says no:
    /// a program file may be one an uninstall left until the restart, and
    /// the way back's record stays ([`Windows::forget_going_back`]).
    fn still_a_product(&self) -> bool {
        matches!((self.products)(), Ok(p) if !p.is_empty())
    }

    /// Uninstalls `now`, the release installed, quietly, as the first half
    /// of going back across a version drop: each of the validator's .msi
    /// products by its product code, with [`GOING_BACK`]. Check `to` before
    /// each uninstall, even when the list marks `now` unsafe.
    /// The .msi stops and deletes the service
    /// and removes the program and its entry; the validator's data folder,
    /// the updater and the app's Start at login stay.
    ///
    /// It runs msiexec once: a passing end (another installation, or a
    /// failure a passing cause gives) sets `passing`, and the way back
    /// starts the validator again and tries again a minute later
    /// ([`Windows::back_across_drop`]). `restart` is set when Windows
    /// finishes the uninstall at its next restart (3010). Setup.exe's
    /// entries go only once Windows Installer lists no product of it.
    ///
    /// # Errors
    ///
    /// Why a step stopped, or what of it is still there after them all.
    fn uninstall_for_going_back(
        &self,
        ctx: &Ctx<'_>,
        to: &str,
        now: &str,
        restart: &mut bool,
        passing: &mut bool,
    ) -> Result<(), String> {
        use node_api::sm::auto::BY_HAND;
        // 1605: no such product, gone already.
        let uninstalled = |code: u32| if code == 1605 { Installed::Done } else { setup_end(code) };
        let stopped = |end: Installed| end_words(end).replace("the installer stopped", "the uninstall stopped");
        let log = setup_log(ctx.own, &format!("uninstall-{now}"));
        for code in (self.products)()? {
            // Asked again before each run: a product of another version
            // listed since is never uninstalled.
            match (self.product_version)(&code) {
                Some(v) if entry_of(&v, now) => {}
                v => {
                    let v = v.unwrap_or_else(|| "no version".into());
                    return Err(format!(
                        "the product Windows Installer lists is of {v}, not {now}, so it isn't uninstalled"
                    ));
                }
            }
            let what = format!("the uninstall of {now} (product {code})");
            match self.run_once(ctx, &msiexec(), &uninstall_args(&code, &log), &what, to, uninstalled) {
                Installed::Done => ctx.log.line(&format!("{what} is done")),
                Installed::Restart => {
                    ctx.log.line(&format!("{what} finishes when Windows restarts: a file of it was held"));
                    *restart = true;
                }
                Installed::Later(why) if why == BY_HAND => return Err(why),
                Installed::RetryAfterRun(why) if why == super::DISK_FULL => return Err(why),
                end @ (Installed::Later(_) | Installed::Retry(_) | Installed::RetryAfterRun(_)) => {
                    *passing = true;
                    return Err(stopped(end));
                }
                end => return Err(stopped(end)),
            }
        }
        let plural = |n: usize, one: &str, more: &str| format!("{n} {}", if n == 1 { one } else { more });
        // What Windows Installer lists decides, whatever msiexec said.
        let left = (self.products)()?.len();
        if left > 0 {
            return Err(format!(
                "after its uninstall, Windows Installer still lists {} of it",
                plural(left, "product", "products")
            ));
        }
        Ok(())
    }

    /// Removes the Setup.exe entry of `now` in Installed apps, which an
    /// older release's Setup.exe stops at, by running `setup`, the kept and
    /// checked Setup.exe of `now`: Burn removes its bundle's entry from any
    /// copy, and with the .msi gone, only the entry and Burn's cached copy
    /// go. The copy Burn keeps for the entry, signed by 6529 too, never runs:
    /// the updater runs only installers it matches to 6529's signed release
    /// list by SHA-256 as well as signature, and that copy has no entry
    /// there. An entry of another version isn't removed. Nor does `setup`
    /// run while Windows Installer lists a product of the validator, asked
    /// again before every run: the bundle would uninstall it too, with
    /// [`GOING_BACK`] only from 0.27.0 on.
    ///
    /// # Errors
    ///
    /// Why it couldn't be removed; [`node_api::sm::auto::BY_HAND`] when a
    /// product was listed again before a run.
    fn remove_entries(
        &self,
        ctx: &Ctx<'_>,
        to: &str,
        now: &str,
        setup: &Path,
        deadline: Instant,
    ) -> Result<(), String> {
        // Never while Windows Installer lists a product of the validator, or
        // its list can't be read: an entry's program would uninstall that
        // product without GOING_BACK, and its RemoveUpdater and ForgetLogin
        // would remove the updater, its kept installers and the app's Start
        // at login.
        if !(self.products)()?.is_empty() {
            return Err(format!(
                "{now}'s Setup.exe entry isn't removed while Windows Installer lists a product of the validator"
            ));
        }
        // Asked again right before every run of an entry's program, the run
        // a minute later too: a product listed again meanwhile, as the
        // holder's install by hand lists one, ends the removal (BY_HAND).
        let none = || (ctx.still)() && matches!((self.products)(), Ok(p) if p.is_empty());
        let ctx = Ctx { still: &none, ..*ctx };
        let entries = (self.bundles)()?;
        if entries.is_empty() {
            return Ok(());
        }
        if let Some(other) = entries.iter().find(|v| !entry_of(v, now)) {
            return Err(format!("Installed apps lists a Setup.exe entry of version {other:?}, not of {now}"));
        }
        let log = setup_log(ctx.own, &format!("uninstall-setup-{now}"));
        let what = format!("the removal of {now}'s Setup.exe entry");
        match self.run_patiently(&ctx, setup, &bundle_uninstall_args(&log), &what, to, deadline) {
            Installed::Done | Installed::Restart => {
                let left = (self.bundles)()?.len();
                if left > 0 {
                    let entries = if left == 1 { "entry" } else { "entries" };
                    return Err(format!("after its uninstall, Windows still lists {left} Setup.exe {entries} of it"));
                }
                ctx.log.line(&format!("{what} is done"));
                Ok(())
            }
            Installed::Later(why) if why == node_api::sm::auto::BY_HAND => Err(why),
            end => Err(end_words(end).replace("the installer stopped", "the removal stopped")),
        }
    }

    /// After the release installed came back from a late failure of its
    /// uninstall: its service made again when Windows has none, as the
    /// .msi's own step makes it (validator.wxs, ServiceInstall). Windows
    /// Installer puts the program back, but not a service a step made.
    fn service_back(&self, ctx: &Ctx<'_>) {
        if !(self.service_missing)() {
            return;
        }
        let setup = self.program.with_file_name("validator-setup.exe");
        if let Some(why) = self.program.parent().and_then(self.folder_refusal) {
            ctx.log.line(&format!("the validator's service is missing, and isn't made again: {why}"));
            return;
        }
        let args = format!(
            "service install --binary \"{}\" --data-dir \"{}\"",
            self.program.display(),
            ctx.data.root().display()
        );
        ctx.log.line(&format!(
            "the validator's service is missing after the uninstall backed out: {} makes it again",
            setup.display()
        ));
        match (self.run)(&setup, &args, ctx.own) {
            Ok(0) => ctx.log.line("the validator's service is made again"),
            Ok(code) => ctx.log.line(&format!("making the service again ended with code {}", code_words(code))),
            Err(e) => ctx.log.line(&format!("the service couldn't be made again ({e})")),
        }
    }

    /// The record of this way back ([`GOING_BACK_RECORD`]), written whole.
    ///
    /// # Errors
    ///
    /// It couldn't be written: nothing is uninstalled without it.
    fn write_going_back(&self, ctx: &Ctx<'_>, r: &GoingBack) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(r).map_err(|e| format!("its record couldn't be written ({e})"))?;
        super::write_whole(&ctx.own.join(KEPT), GOING_BACK_RECORD, &bytes)
            .map_err(|e| format!("its record couldn't be written ({})", os_words(&e)))
    }

    /// The record of a way back removed, once a release is installed again
    /// with its service, and Windows Installer has no installation under
    /// way: an uninstall a run cut short started could still remove it.
    fn forget_going_back(&self, own: &Path) {
        if self.still_a_product()
            && !(self.service_missing)()
            && !(self.installing)()
            && std::fs::remove_file(own.join(KEPT).join(GOING_BACK_RECORD)).is_ok()
        {
            let _ = std::fs::remove_file(own.join(KEPT).join(GOING_BACK_LIST));
            let _ = std::fs::remove_file(own.join(super::RECOVERY_POLICY));
        }
    }

    /// After `to` installed over nothing: its validator.exe is the program
    /// its release.json lists. One Windows kept from the release
    /// uninstalled (a held file, put in place at a restart) would run
    /// beside `to`'s release.json.
    ///
    /// # Errors
    ///
    /// It isn't: [`node_api::sm::auto::FILE_LEFT`], whose line says what to
    /// do.
    fn installed_whole(&self, ctx: &Ctx<'_>, to: &str) -> Result<(), String> {
        if (self.release_program)(&self.program) {
            return Ok(());
        }
        ctx.log.line(&format!(
            "{to} is installed, but {} isn't the program its release.json lists: Windows kept another file there",
            self.program.display()
        ));
        Err(node_api::sm::auto::FILE_LEFT.into())
    }

    /// Installs `version` from the installer the updater kept of it in
    /// `folder` of [`KEPT`] ([`BACK`] or [`INSTALLED`]), copied and
    /// checked as every installer it runs, its log named for `label`.
    /// `Ok(true)` when Windows finishes it at its next restart.
    ///
    /// # Errors
    ///
    /// Why it didn't install.
    fn install_kept(
        &self,
        ctx: &Ctx<'_>,
        version: &str,
        folder: &str,
        label: &str,
        deadline: Instant,
    ) -> Result<bool, String> {
        let dir = ctx.own.join(KEPT).join(folder);
        settle(&dir);
        // Windows Installer compares numbers. The signed list names the
        // exact release, distinguishing a pre-release with the same numbers.
        let r = read_record(&dir.join(RECORD))
            .filter(|r| r.version == version)
            .ok_or_else(|| format!("no installer of {version} is kept on this computer"))?;
        if ctx.listed_file(Install::Windows, &r.version).as_ref() != Some(&r.file) {
            return Err(format!("6529's release list doesn't allow this installer of {version}"));
        }
        let copy = std::fs::File::open(dir.join(&r.file.name))
            .map_err(|e| os_words(&e))
            .and_then(|src| super::copy_checked(src, &ctx.own.join(WORK), &r.file.name, r.file.size, &r.file.sha256))
            .map_err(|e| format!("the installer of {version} kept on this computer is damaged or missing ({e})"))?;
        self.check_file(&copy)?;
        let _held = self.ready_to_run(ctx, &copy).map_err(NotNow::back_words)?;
        let args = setup_args(&setup_log(ctx.own, label));
        match self.run_patiently(ctx, &copy, &args, &format!("the installer of {version}"), version, deadline) {
            Installed::Done => Ok(false),
            Installed::Restart => Ok(true),
            end => Err(end_words(end)),
        }
    }

    /// The signed snapshot names the files. A later list can rule one
    /// out, and the chain can change while Windows Installer is busy.
    /// Keep both refusals for this attempt even if the validator's copy
    /// of the newer list disappears before a retry or a fallback.
    fn recovery_check<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        trust: releases::Trust<'a>,
        to: &'a str,
        now: &'a str,
    ) -> impl Fn(&str) -> Result<(), String> + 'a {
        let allowed = std::cell::Cell::new((true, true));
        move |destination: &str| {
            let choices = super::recovery_choices(ctx, trust, to, now, (self.clock)());
            let (previous, removed) = allowed.get();
            let previous = previous && choices.previous;
            let removed = removed && choices.removed;
            allowed.set((previous, removed));
            if destination == to {
                if !previous && !trust.allows_release(to) {
                    return Err(super::build_refusal(to));
                }
                if !previous
                    || ctx.listed_file(Install::Windows, to).is_none()
                    || ctx.listed_file(Install::Windows, now).is_none()
                {
                    return Err(format!("6529's release list doesn't allow finishing the way back from {now} to {to}"));
                }
            } else if destination != now || !removed {
                return Err(format!("the release rules don't allow {destination}"));
            }
            Ok(())
        }
    }

    /// Finishes a way back across a version drop that a run cut short
    /// after its uninstall ([`GOING_BACK_RECORD`]). Nothing runs while
    /// Windows Installer is at work, which may be that uninstall still, or
    /// its list of products can't be read, nor while Windows' operations for
    /// its restart are in the install folder:
    /// an installer would keep the files they remove. With a release
    /// installed, its service is made again if Windows lost it, and the
    /// record goes. With none, any Setup.exe entry left is removed, then `to`
    /// is installed, or `now` when `to` doesn't install; while neither
    /// does, runs go on with it, after [`BACK_OFF_RUNS`] only one every
    /// [`BACK_OFF`].
    fn finish_going_back(&self, own: &Path, data: &node_api::DataDir, log: &Log, trust: releases::Trust<'_>) {
        let path = own.join(KEPT).join(GOING_BACK_RECORD);
        let Some(mut r) = read_going_back(&path) else { return };
        let Some(list) = going_back_list(own, &r, trust) else {
            log.line("going back waits for the signed release list that the uninstall started with");
            return;
        };
        let still = || !self.still_a_product();
        let ctx = Ctx { data, own, feed: &list, log, still: &still, check_launch: &super::no_launch };
        let (to, now) = (r.to.clone(), r.now.clone());
        let (to, now) = (to.as_str(), now.as_str());
        if (self.installing)() {
            log.line(&format!("going back from {now} to {to} waits: Windows Installer is at work"));
            return;
        }
        match (self.products)() {
            Ok(products) if products.is_empty() => {}
            Ok(_) => {
                self.service_back(&ctx);
                // `to` itself, whole (installed by hand, or by a run Windows
                // ended after its install): the way back to it is done.
                let back = installed_version_number(&self.program)
                    .is_some_and(|v| version_number(&v).is_some() && version_number(&v) == version_number(to));
                if back && (self.release_program)(&self.program) {
                    log.line(&format!("going back from {now} to {to} is done: {to} is installed"));
                    *self.resumed.borrow_mut() = Some((to.to_string(), Ok(())));
                }
                self.forget_going_back(own);
                return;
            }
            // Nothing runs on a list unread: it may hold the release.
            Err(why) => {
                log.line(&format!("going back from {now} to {to} waits: {why}"));
                return;
            }
        }
        if self.program.parent().is_some_and(self.pending) {
            log.line(&format!(
                "going back from {now} to {to} waits for Windows to restart, which removes the last files of {now}"
            ));
            return;
        }
        let since = (self.clock)().saturating_sub(r.last_run);
        if r.failed_runs >= BACK_OFF_RUNS && since < BACK_OFF.as_secs() {
            log.line(&format!(
                "going back from {now} to {to}: nothing is installed after {} runs, so a run tries again every {} \
                 hours",
                r.failed_runs,
                BACK_OFF.as_secs() / 3600
            ));
            return;
        }
        // The app's sessions are of the start of Windows it ran in.
        let sessions =
            if r.boot != 0 && (self.boot)().abs_diff(r.boot) < 120 { r.app_sessions.clone() } else { Vec::new() };
        let app = self.program.with_file_name(APP_EXE);
        let give_back = || {
            self.open_app_again(log, &app, &sessions);
            self.installed_for_again(log, r.installed_for.as_deref());
        };
        log.line(&format!(
            "going back from {now} to {to} was cut short after {now}'s uninstall, and nothing is installed: this run \
             finishes it"
        ));
        let deadline = Instant::now() + self.back_budget;
        let at_restart = |v: &str| format!("{v} is installed, and Windows finishes it when it restarts");
        // An entry of `now` left: `to`'s Setup.exe would stop at it, and
        // `now`'s own installs over it. The kept installer of `now` removes it.
        let check_launch = self.recovery_check(&ctx, trust, to, now);
        let ctx = Ctx { check_launch: &check_launch, ..ctx };
        let entry_gone = || -> Result<(), String> {
            check_launch(to)?;
            if (self.bundles)()?.is_empty() {
                return Ok(());
            }
            let (setup, _held) = self.installer_again(&ctx, now).map_err(Again::words)?;
            self.remove_entries(&ctx, to, now, &setup, deadline)
        };
        let to_end = entry_gone().and_then(|()| self.install_kept(&ctx, to, BACK, &format!("back-{to}"), deadline));
        let outcome = match to_end {
            // When it isn't whole, the check says so.
            Ok(false) => {
                give_back();
                let whole = self.installed_whole(&ctx, to);
                if whole.is_ok() {
                    log.line(&format!("{to} is installed"));
                } else {
                    let note = node_api::sm::auto::file_left_line(to, now);
                    *self.back_note.borrow_mut() = Some((to.to_string(), note));
                }
                Some(whole)
            }
            Ok(true) => {
                give_back();
                log.line(&at_restart(to));
                Some(Err(node_api::sm::auto::RESTART_TO_GO_BACK.into()))
            }
            // A release installed by hand meanwhile: nothing more runs.
            Err(why) if why == node_api::sm::auto::BY_HAND => Some(Err(why)),
            Err(why) if check_launch(now).is_err() => {
                log.line(&format!(
                    "{to} isn't installed ({why}). The release rules also rule out {now}. \
                     Keep your data folder and run the current verified installer from 6529.io/validator."
                ));
                None
            }
            Err(why) => {
                log.line(&format!("{to} isn't installed ({why}): installing {now} again"));
                let deadline = Instant::now() + self.back_budget;
                match self.install_kept(&ctx, now, INSTALLED, &format!("again-{now}"), deadline) {
                    Ok(restart) => {
                        give_back();
                        log.line(&if restart { at_restart(now) } else { format!("{now} is installed again") });
                        let again = if restart {
                            format!("Windows installs {now} again when it restarts")
                        } else {
                            format!("{now} is installed again")
                        };
                        let note =
                            format!("{to} didn't install when the updater finished going back ({why}), so {again}.");
                        *self.back_note.borrow_mut() = Some((to.to_string(), note));
                        Some(Err(why))
                    }
                    Err(again) => {
                        log.line(&format!(
                            "{again}: nothing is installed, and the next run tries again. \
                             To repair it now, keep your data folder and run the current verified installer from 6529.io/validator."
                        ));
                        None
                    }
                }
            }
        };
        if outcome.is_none() {
            r.failed_runs = r.failed_runs.saturating_add(1);
            r.last_run = (self.clock)();
            if let Err(e) = self.write_going_back(&ctx, &r) {
                log.line(&e);
            }
        }
        *self.resumed.borrow_mut() = outcome.map(|r| (to.to_string(), r));
        self.forget_going_back(own);
    }

    /// The updater's checked copy of the installer of `now`, the release
    /// installed, in [`AGAIN`], its folder held: the installer it kept when
    /// it installed that release ([`INSTALLED`]), only when 6529's list
    /// names this same file for it.
    ///
    /// # Errors
    ///
    /// None is kept for `now`, or the copy fails its checks.
    fn installer_again(&self, ctx: &Ctx<'_>, now: &str) -> Result<(PathBuf, Held), Again> {
        let (src, file) = kept_again(ctx, now).map_err(Again::Unusable)?;
        let copy = std::fs::File::open(&src)
            .map_err(|e| os_words(&e))
            .and_then(|src| super::copy_checked(src, &ctx.own.join(AGAIN), &file.name, file.size, &file.sha256))
            .map_err(|e| Again::Unusable(format!("the one kept is damaged or missing ({e})")))?;
        self.check_file(&copy).map_err(Again::Unusable)?;
        let held = self.ready_to_run(ctx, &copy).map_err(|n| Again::NotNow(n.back_words()))?;
        Ok((copy, held))
    }

    /// Goes back to `to`, whose checked installer is `copy`, over `now`, a
    /// higher version number. Windows Installer never puts a lower one over
    /// it, so `to`'s Setup.exe alone would stop at once. In order, each step
    /// in the log:
    ///
    /// 1. The installer of `now` that the updater kept when it installed it
    ///    is checked and copied ([`Windows::installer_again`]). Without it
    ///    nothing changes, since `now` couldn't be put back.
    /// 2. The validator's service is stopped, and no file of the install
    ///    folder is held by another program ([`Windows::ready_to_uninstall`]).
    /// 3. The way back's record is written ([`GOING_BACK_RECORD`]), so a run
    ///    cut short from here is finished by the next one.
    /// 4. `now` is uninstalled quietly ([`Windows::uninstall_for_going_back`]):
    ///    its program, its service and its entries go; the validator's data
    ///    folder, the updater and the app's Start at login stay. When it is
    ///    still installed after that, it stays, and its service starts again.
    ///    When Windows finishes the uninstall at its restart, `to` is
    ///    installed after the restart, from the record.
    /// 5. `to` is installed, run again after a passing cause as every way
    ///    back is ([`Windows::run_patiently`]), and its validator.exe must be
    ///    the one its release.json lists.
    /// 6. When `to` didn't install, try `now` from that copy if it still
    ///    meets the release rules. If neither can run, keep the record
    ///    and tell the holder how to repair the install.
    ///
    /// The app, which the uninstall closes, opens again where it ran. A
    /// release installed by hand meanwhile ([`Ctx::still`]) ends it: nothing
    /// is installed over that.
    ///
    /// # Errors
    ///
    /// Why it didn't go back, as [`System::roll_back`] says it.
    fn back_across_drop(
        &self,
        ctx: &Ctx<'_>,
        to: &str,
        now: &str,
        copy: &Path,
        deadline: Instant,
    ) -> Result<(), String> {
        use node_api::sm::auto::{BY_HAND, RESTART_TO_GO_BACK};
        let log = ctx.log;
        log.line(&format!(
            "{now} has a higher version number than {to}, which Windows Installer never puts over it: {now} is \
             uninstalled first, keeping the validator's data, then {to} is installed"
        ));
        // Without it nothing changes: it removes `now`'s Setup.exe entry, and
        // puts `now` back if `to` doesn't install.
        let (again, _held) = self.installer_again(ctx, now).map_err(|a| match a {
            Again::Unusable(why) => {
                log.line(&format!("{now} isn't uninstalled: its kept installer can't be used ({why})"));
                node_api::sm::auto::NO_INSTALLER_KEPT.to_string()
            }
            Again::NotNow(why) => why,
        })?;
        log.line(&format!("the installer of {now} is kept, to put it back if {to} doesn't install"));
        // Read before anything changes: a list that can't be read now
        // couldn't say later what is installed. One product of `now` is what
        // this uninstalls, and Setup.exe entries of `now` alone are removed.
        let products = (self.products)()?;
        if products.len() != 1 {
            return Err(format!(
                "Windows Installer lists {} products of the validator, and the updater uninstalls only one, so \
                 {now} isn't uninstalled",
                products.len()
            ));
        }
        match (self.product_version)(&products[0]) {
            Some(v) if entry_of(&v, now) => {}
            v => {
                let v = v.unwrap_or_else(|| "no version".into());
                return Err(format!(
                    "the product Windows Installer lists is of {v}, not {now}, so it isn't uninstalled"
                ));
            }
        }
        if let Some(other) = (self.bundles)()?.into_iter().find(|v| !entry_of(v, now)) {
            return Err(format!(
                "Installed apps lists a Setup.exe entry of version {other:?}, not of {now}, so {now} isn't uninstalled"
            ));
        }
        // What the uninstall closes or removes, given back after an install:
        // the app, open again where it ran, and the Windows user the .msi
        // recorded for it, which an install run as SYSTEM keeps only from
        // the release it replaces.
        let app = self.program.with_file_name(APP_EXE);
        let (before, user) = ((self.apps)(&app), (self.installed_for)());
        let give_back = || {
            self.open_app_again(log, &app, &before);
            self.installed_for_again(log, user.as_deref());
        };
        // From here a run cut short leaves its record for the next one.
        let mut record = GoingBack {
            program: self.program.clone(),
            data: ctx.data.root().to_path_buf(),
            no_ui: self.no_ui,
            to: to.into(),
            now: now.into(),
            list_sha256: None,
            installed_for: user.clone(),
            app_sessions: before.clone(),
            boot: (self.boot)(),
            failed_runs: 0,
            last_run: 0,
        };
        let check_launch = self.recovery_check(ctx, self.release_trust, to, now);
        let recovery = Ctx { check_launch: &check_launch, ..*ctx };
        // Before removing the product, the destination needs both the
        // ordinary rollback checks and the exact installer saved for it.
        // A newer list can keep its software ID but change the Windows file.
        let check_uninstall = |v: &str| {
            (ctx.check_launch)(v)?;
            check_launch(v)
        };
        let uninstall = Ctx { check_launch: &check_uninstall, ..*ctx };
        let mut runs = 0;
        let (uninstalled, restart) = loop {
            self.ready_to_uninstall(&uninstall, to, now, deadline)?;
            runs += 1;
            keep_going_back_list(ctx, self.release_trust)
                .and_then(|hash| {
                    record.list_sha256 = Some(hash);
                    self.write_going_back(ctx, &record)
                })
                .inspect_err(|_| self.start_unless_held(ctx, now, "is started again"))?;
            let (mut restart, mut passing) = (false, false);
            let r = self
                .uninstall_for_going_back(&uninstall, to, now, &mut restart, &mut passing)
                .and_then(|()| self.remove_entries(&recovery, to, now, &again, deadline));
            // Nothing uninstalled, for a passing cause: the validator runs
            // while it waits, as on every way back.
            let again = passing && self.still_a_product() && runs < BACK_RUNS && Instant::now() + self.wait <= deadline;
            match r {
                Err(why) if again => {
                    self.service_back(ctx);
                    self.start_unless_held(ctx, now, "is started again");
                    self.forget_going_back(ctx.own);
                    log.line(&format!("going back to {to} waits a minute: {why}"));
                    std::thread::sleep(self.wait);
                }
                r => break (r, restart),
            }
        };
        // Files Windows removes at its restart left in the install folder:
        // an install of `to` would keep them. It waits for the restart, and
        // the record has a run after it finish then.
        if restart && !self.still_a_product() && self.program.parent().is_some_and(self.pending) {
            log.line(&format!(
                "{now} is uninstalled, and Windows removes its last files when it restarts: {to} is installed after \
                 the restart"
            ));
            return Err(RESTART_TO_GO_BACK.into());
        }
        let why = match uninstalled {
            // The service was stopped for the uninstall: it runs again,
            // unless the holder's own install is what ended this.
            Err(why) if why == BY_HAND => {
                self.start_unless_held(ctx, now, "is started again");
                self.forget_going_back(ctx.own);
                return Err(why);
            }
            Err(why) if self.still_a_product() => {
                log.line(&format!("{now} couldn't be uninstalled ({why}), so it stays installed"));
                self.service_back(ctx);
                self.start_unless_held(ctx, now, "is started again");
                give_back();
                self.forget_going_back(ctx.own);
                return Err(why);
            }
            Err(why) => {
                log.line(&format!("{now}'s uninstall didn't finish ({why}): installing {now} again"));
                why
            }
            Ok(()) => {
                log.line(&format!("{now} is uninstalled; the validator's data folder is kept"));
                let args = setup_args(&setup_log(ctx.own, &format!("back-{to}")));
                let end = self.run_patiently(&recovery, copy, &args, &format!("the installer of {to}"), to, deadline);
                self.forget_going_back(ctx.own);
                match end {
                    Installed::Done => {
                        give_back();
                        let _ = std::fs::remove_file(&again);
                        let whole = self.installed_whole(ctx, to);
                        if whole.is_ok() {
                            log.line(&format!("{to} is installed"));
                        }
                        return whole;
                    }
                    Installed::Restart => {
                        log.line(&format!("going back to {to} finishes when Windows restarts"));
                        give_back();
                        let _ = std::fs::remove_file(&again);
                        return Err(RESTART_TO_GO_BACK.into());
                    }
                    Installed::Later(why) if why == BY_HAND => return Err(why),
                    end => {
                        let why = end_words(end);
                        log.line(&format!("{to} didn't install ({why}): installing {now} again"));
                        why
                    }
                }
            }
        };
        // Its own time for waits, past the older release's tries.
        let deadline = Instant::now() + self.back_budget;
        let args = setup_args(&setup_log(ctx.own, &format!("again-{now}")));
        let end = self.run_patiently(&recovery, &again, &args, &format!("the installer of {now}"), now, deadline);
        self.forget_going_back(ctx.own);
        match end {
            Installed::Done | Installed::Restart => {
                log.line(&format!("{now} is installed again"));
                give_back();
                let _ = std::fs::remove_file(&again);
                Err(why)
            }
            Installed::Later(by_hand) if by_hand == BY_HAND => Err(by_hand),
            end => {
                let again_why = end_words(end);
                log.line(&format!(
                    "{now} couldn't be installed again ({again_why}), so the validator isn't installed. \
                     Keep your data folder and run the current verified installer from 6529.io/validator."
                ));
                Err(format!("{why}; {now} couldn't be installed again ({again_why})"))
            }
        }
    }

    /// Before the uninstall: the holder's install by hand ([`Ctx::still`]),
    /// then the validator's service stopped ([`Windows::stop_before_way_back`])
    /// and no file of the install folder held by another program
    /// ([`held_file`]), which an uninstall leaves until Windows restarts.
    /// Either is a passing cause: the service starts again, and it is tried
    /// again a minute later, up to [`BACK_RUNS`] runs within `deadline`.
    ///
    /// # Errors
    ///
    /// The holder installed a release by hand, or it didn't get there in
    /// time: nothing is uninstalled, and the validator runs.
    fn ready_to_uninstall(&self, ctx: &Ctx<'_>, to: &str, now: &str, deadline: Instant) -> Result<(), String> {
        let mut runs = 0;
        loop {
            if !ctx.still_installed(&format!("the uninstall of {now}")) {
                return Err(node_api::sm::auto::BY_HAND.into());
            }
            (ctx.check_launch)(to)?;
            runs += 1;
            let step = format!("the uninstall of {now}");
            let because = "a file the validator holds would stay until Windows restarts";
            let stopped = self.stop_before_way_back(ctx, to, &step, because, deadline);
            let ready = stopped.and_then(|()| match (self.held_files)() {
                Some(held) => {
                    let why = format!("{held}, so {now} isn't uninstalled this time");
                    ctx.log.line(&why);
                    Err(why)
                }
                None => Ok(()),
            });
            let Err(why) = ready else { return Ok(()) };
            self.start_unless_held(ctx, now, "is started again");
            if runs >= BACK_RUNS || Instant::now() + self.wait > deadline {
                return Err(why);
            }
            ctx.log.line(&format!("going back to {to} waits a minute: {why}"));
            std::thread::sleep(self.wait);
        }
    }
}

impl System for Windows {
    fn install(&self) -> Install {
        Install::Windows
    }

    fn asked_back_refusal(&self) -> Option<String> {
        // Only from version 1803 does Windows open the node's request
        // without following a link anywhere in its path (open_below).
        (!(self.dont_reparse)()).then(|| "this Windows is older than version 1803".to_string())
    }

    fn back_ready(&self, ctx: &Ctx<'_>, installed: &str) -> Option<String> {
        let r = read_record(&ctx.own.join(KEPT).join(BACK).join(RECORD))?;
        if installs_over(&r.version, installed) {
            return None;
        }
        // Both installers as this run's list names them, there whole.
        let listed = ctx.listed_file(Install::Windows, &r.version)?;
        let (path, file) = kept_back(ctx.own, &r.version, Some(&listed)).ok()?;
        std::fs::metadata(&path).ok().filter(|m| m.is_file() && m.len() == file.size)?;
        kept_again(ctx, installed).ok()?;
        Some(r.version)
    }

    fn installed_since(&self) -> Option<u64> {
        // Its NTFS change time when later: a program put in place again
        // within 15 seconds of the one before, as an upgrade's is, keeps
        // that file's creation time (NTFS tunneling), never its change time.
        // Any later change to validator.exe moves it too, its attributes or
        // its permissions as well: a request asked before that is refused,
        // saying when, and the holder asks again.
        let made = std::fs::metadata(&self.program).ok()?.created().ok()?;
        let made = made.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        Some(sys::changed_at(&self.program).map_or(made, |c| c.max(made)))
    }

    fn take_back_note(&self) -> Option<(String, String)> {
        self.back_note.borrow_mut().take()
    }

    fn go_back_refusal(&self, ctx: &Ctx<'_>, to: &str) -> Option<String> {
        // Only SYSTEM's run goes back, and a way back finished at the start
        // of this run says so itself (roll_back).
        if !(self.as_system)() || self.resumed.borrow().as_ref().is_some_and(|(v, _)| v == to) {
            return None;
        }
        let now = installed_version_number(&self.program).filter(|now| !installs_over(to, now))?;
        // The line names the folder of `to`'s installer: only when it is there.
        let (back, file) = kept_back(ctx.own, to, ctx.listed_file(Install::Windows, to).as_ref()).ok()?;
        if !std::fs::metadata(&back).is_ok_and(|m| m.is_file() && m.len() == file.size) {
            return None;
        }
        let why = kept_again(ctx, &now).err()?;
        let line = format!("{now} isn't uninstalled, and nothing changes: its kept installer can't be used ({why})");
        ctx.log.line(&line);
        Some(node_api::sm::auto::NO_INSTALLER_KEPT.into())
    }

    fn installed_program(&self) -> PathBuf {
        self.program.clone()
    }

    fn own_dir(&self) -> Result<PathBuf, String> {
        // Setup.exe runs only as SYSTEM, from the task. An administrator's
        // run stops here, before it reads or changes anything, and says how
        // to start the task's run.
        if !(self.as_system)() {
            return Err(only_system_line());
        }
        // The validator's files are written by its service, whose account
        // could leave a link among them to a file only SYSTEM may read.
        // Windows can refuse to follow a link no administrator made, for the
        // whole of this process. A Windows without that setting says so in
        // the log, and the checks of each file stay the guard.
        let links = trust_only_admins_links();
        let dir = self.dir.clone().ok_or("Windows names no ProgramData folder, so the updater has no folder.")?;
        // The installer replaces the .msi's program, so the updater never
        // runs from it. The task runs the updater's own copy.
        let exe =
            std::env::current_exe().map_err(|e| format!("this program's path can't be read ({})", os_words(&e)))?;
        if same_file(&exe, &self.program) {
            return Err(format!(
                "This is the installed validator.exe, which the installer replaces. Run the updater's own copy \
                 instead, with the same arguments: {}",
                crate::service::windows_updater_exe()
            ));
        }
        // The task runs this program as SYSTEM: from a folder another
        // account could change, it could be anything next time.
        if let Some(folder) = exe.parent() {
            let why = sys::folder(folder).map_or(Some("can't be read"), |f| why_not_used(&f));
            if let Some(why) = why {
                return Err(format!("{} {why}, so the updater doesn't run from it. {FOLDER_FIX}", folder.display()));
            }
        }
        // The installed program's folder too: its release.json names the
        // installed release, and `service install` copies its program here.
        // An .msi installed elsewhere than Program Files takes that drive's
        // list, which may let any user change it. None there: a way back
        // across a version drop cut short after its uninstall, which the
        // run finishes ([`Windows::finish_going_back`]).
        if let Some(folder) = self.program.parent().filter(|f| !self.from_record || f.exists()) {
            if let Some(why) = installed_folder_refusal(folder) {
                return Err(why);
            }
        }
        own_dir_at(&dir)?;
        // Held, and checked through the handles held, for the whole run:
        // nobody can delete or rename the folder, or kept\ in it, while the
        // run works on their paths, so the folders checked here stay the
        // folders used. An uninstall ends the run and waits for it before it
        // removes them (crate::service::plan_remove_updater).
        let own = hold_private(&dir)?;
        let kept = hold_private(&make_kept(&dir)?)?;
        self.held.borrow_mut().extend([own, kept]);
        if let Err(e) = links {
            Log::new(Some(&dir)).line(&e);
        }
        Ok(dir)
    }

    fn lock_file(&self, own: &Path) -> PathBuf {
        own.join(KEPT).join(LOCK)
    }

    /// A way back across a version drop cut short after its uninstall
    /// ([`Windows::finish_going_back`]).
    fn finish_cut_short(&self, own: &Path, data: &node_api::DataDir, log: &Log, trust: releases::Trust<'_>) {
        self.finish_going_back(own, data, log, trust);
    }

    /// The service's command line, read when the updater starts.
    fn service_without_page(&self) -> bool {
        self.no_ui
    }

    /// The task goes (`schtasks /Delete`, by its path, matched by exit
    /// code alone). Two folders stay: the program's, from which it runs
    /// now (Windows doesn't delete a program that runs), and the updater's
    /// own. The release installed has no command that removes them;
    /// installing 0.1.0-rc.14 or later sets the updater up again in them,
    /// and an administrator may delete both now.
    fn remove_self(&self) -> Vec<String> {
        let task = crate::service::UPDATER_TASK;
        let gone = match crate::service::run_bounded(&task_removal(), Duration::from_secs(60)) {
            Ok((0, _, _)) => format!("its task {task} is deleted, so it doesn't run again"),
            Ok((code, _, _)) => format!("its task {task} couldn't be deleted (schtasks ended with {code})"),
            Err(e) => format!("its task {task} couldn't be deleted ({e})"),
        };
        vec![
            gone,
            format!(
                "two folders stay: {}, from which it runs now, and {}. Installing 0.1.0-rc.14 or later sets the \
                 updater up again in them; to remove them now, delete both folders as administrator",
                crate::service::windows_updater_program_dir(),
                crate::service::windows_updater_dir()
            ),
        ]
    }

    /// While the validator's data folder fails the .msi's own check
    /// ([`check_data_dir`]), nothing installs, and the status says what to
    /// do ([`data_dir_blocked_line`]). Checked on every run.
    fn blocked(&self) -> Option<String> {
        let root = self.data.as_deref()?;
        let why = (self.data_check)(root).err()?;
        Log::new(self.dir.as_deref()).line(&format!("{why}. Nothing installs until it is fixed."));
        Some(data_dir_blocked_line(root))
    }

    /// config.toml back as it was, before the release gone back to's
    /// Setup.exe runs ([`put_in_data`]). Its list is the folder's inherited
    /// one, as config.toml's is; `_owner` is Unix's.
    /// Windows puts config.toml back ([`put_in_data`]); a Windows before 10
    /// version 1803 says [`super::CANT_PUT_BACK`] when it tries.
    fn puts_config(&self) -> bool {
        true
    }

    fn put_config(&self, data: &Path, bytes: &[u8], _owner: Option<(u32, u32, u32)>) -> Result<(), String> {
        // As before any installer: only SYSTEM's run, and only into a data
        // folder that passes the .msi's own check.
        if !(self.as_system)() {
            return Err(ONLY_SYSTEM.into());
        }
        if let Err(why) = (self.data_check)(data) {
            Log::new(self.dir.as_deref()).line(&format!("{why}. config.toml isn't put back."));
            return Err(DATA_DIR_STOPS_BACK.into());
        }
        put_in_data(data, "config.toml", bytes)
    }

    fn check_release(&self, copy: &Path, _: &str) -> Result<(), String> {
        self.check_file(copy)
    }

    fn keep_way_back(&self, ctx: &Ctx<'_>, from: &str) -> Result<(), String> {
        let listed = ctx
            .listed_file(Install::Windows, from)
            .ok_or_else(|| format!("6529's release list names no installer of {from}"))?;
        let s = keep_back(ctx.own, ctx.data.root(), from, &listed, &|p: &Path| self.check_file(p), ctx.log)?;
        ctx.log.line(&format!("the way back to {from} is kept: {} ({})", listed.name, s.words()));
        Ok(())
    }

    fn install_file(&self, ctx: &Ctx<'_>, copy: &Path, from: &str, to: &str) -> Installed {
        if !installs_over(from, to) {
            ctx.log.line(&format!(
                "{to} has a higher version number than {from}, which Windows Installer never puts back over it: going \
                 back to {from} after this install uninstalls {to} first, keeping the validator's data"
            ));
        }
        let held = match self.ready_to_run(ctx, copy) {
            Ok(held) => held,
            Err(not_now) => return not_now.into(),
        };
        // What is installed, again, right before Setup.exe: an install by
        // hand that ended since the run's own look is never installed over.
        if !ctx.still_installed(&format!("the installer of {to}")) {
            return Installed::Later(node_api::sm::auto::BY_HAND.into());
        }
        let end = match self.run_quiet(ctx, copy, to, to) {
            Err(not_now) => not_now.into(),
            Ok(code) => {
                let end = setup_end(code);
                if matches!(end, Installed::Retry(_) | Installed::RetryAfterRun(_) | Installed::Failed(_)) {
                    // After the rollback's restore-service.ps1, as on the
                    // way back; a single wait, within its own limit.
                    self.wait_for_restore(
                        ctx.log,
                        RESTORE_START_LOOKS,
                        Instant::now() + RESTORE_POLL * RESTORE_MAX_LOOKS,
                    );
                    self.service_after_backing_out(ctx, from);
                }
                end
            }
        };
        drop(held);
        // After 3010 too: the release that runs once Windows restarts is
        // this one, so its installer is the next update's way back.
        if matches!(end, Installed::Done | Installed::Restart) {
            let kept = ctx
                .listed_file(Install::Windows, to)
                .ok_or_else(|| format!("6529's release list names no installer of {to}"))
                .and_then(|f| keep_installed(ctx.own, copy, to, &f));
            match kept {
                Ok(()) => ctx.log.line(&format!("the installer of {to} is kept for the next update's way back")),
                Err(e) => ctx.log.line(&format!("the installer of {to} isn't kept for the next update: {e}")),
            }
        }
        end
    }

    fn roll_back(&self, ctx: &Ctx<'_>, to: &str) -> Result<(), String> {
        // Before anything is copied: only SYSTEM's run goes back.
        if !(self.as_system)() {
            ctx.log.line(&format!("{to} isn't put back by this run: {ONLY_SYSTEM}"));
            return Err(ONLY_SYSTEM.into());
        }
        // Finished at the start of this run, after a run cut short: said, and
        // nothing runs again over it.
        let resumed = self.resumed.borrow_mut().take().filter(|(v, _)| v == to);
        if let Some((_, r)) = resumed {
            ctx.log.line(&format!("going back to {to} was finished at the start of this run"));
            self.back_note.borrow_mut().take();
            return r;
        }
        let (src, file) = kept_back(ctx.own, to, ctx.listed_file(Install::Windows, to).as_ref())?;
        // A higher version number installed: uninstalled first.
        let across = installed_version_number(&self.program).filter(|now| !installs_over(to, now));
        let copy = std::fs::File::open(&src)
            .map_err(|e| os_words(&e))
            .and_then(|src| super::copy_checked(src, &ctx.own.join(WORK), &file.name, file.size, &file.sha256));
        let copy = copy.map_err(|e| {
            ctx.log.line(&format!("the installer of {to} kept on this computer: {e}"));
            format!("the installer of {to} kept on this computer is damaged or missing")
        })?;
        self.check_file(&copy)?;
        // The folder of the copy stays held while every try runs.
        let _held = self.ready_to_run(ctx, &copy).map_err(NotNow::back_words)?;
        if let Some(now) = across {
            return self.back_across_drop(ctx, to, &now, &copy, Instant::now() + self.back_budget);
        }
        let label = format!("back-{to}");
        let what = format!("the installer of {to}");
        // The release this way back leaves, in the log's words: whatever is
        // installed now. The kept record of the updater's last install
        // isn't it after an install that was cut short.
        let leaving = "the installed release";
        let by_hand = || Err(node_api::sm::auto::BY_HAND.into());
        // Runs so far, and those that started the .msi and backed out.
        let (mut runs, mut backed_out) = (0, 0);
        // One budget for every wait of this way back (BACK_WAIT_BUDGET).
        let deadline = Instant::now() + self.back_budget;
        let out_of_time = |why: &str| {
            ctx.log.line(&format!(
                "going back to {to} runs no more: its waits would pass {} minutes ({why})",
                self.back_budget.as_secs() / 60
            ));
        };
        // The program as a file before a wait: the same release installed
        // again by hand meanwhile is a new file.
        let mut waited: Option<Option<String>> = None;
        loop {
            // Every try: the minute's wait after another installation may
            // be the holder's own install, which this never goes back over.
            if !ctx.still_installed(&what) {
                return by_hand();
            }
            if waited.take().is_some_and(|before| super::program_file_of(&self.program) != before) {
                ctx.log.line(&format!("{} was installed again meanwhile: {what} doesn't run", self.program.display()));
                return by_hand();
            }
            (ctx.check_launch)(to)?;
            // Before every run: a run's rollback, and the updater after a
            // run that didn't go back, start the service again. A service
            // that doesn't stop in time ends this run for a passing reason,
            // and the installer doesn't start.
            let because = "an older release's installer can fail while the validator runs";
            let (end, ran) = match self.stop_before_way_back(ctx, to, &what, because, deadline) {
                Err(why) => (Installed::Retry(why), false),
                Ok(()) => match self.run_quiet(ctx, &copy, &label, to) {
                    Ok(code) => (setup_end(code), true),
                    Err(not_now) => (Installed::Failed(not_now.back_words()), false),
                },
            };
            runs += 1;
            // Any other end, from the holder's install that ended meanwhile:
            // said as such, not as a failure.
            if !matches!(end, Installed::Done | Installed::Restart) && !ctx.still_installed(&what) {
                return by_hand();
            }
            // Setup.exe ran and backed out: the .msi put back the release
            // this way back was leaving, as after a failed install. Another
            // installation (Later) kept the .msi from starting at all.
            let this_backed_out =
                ran && matches!(end, Installed::Retry(_) | Installed::RetryAfterRun(_) | Installed::Failed(_));
            if this_backed_out {
                backed_out += 1;
            }
            match end {
                Installed::Done => return Ok(()),
                // The release before is installed, and Windows puts it in
                // place at its next restart: the new one runs until then.
                Installed::Restart => {
                    ctx.log.line(&format!("going back to {to} finishes when Windows restarts"));
                    return Err(node_api::sm::auto::RESTART_TO_GO_BACK.into());
                }
                // Going back is the safety path: a code a passing cause gives
                // is tried again too, but a full disk, which a minute won't
                // free.
                Installed::Retry(why) | Installed::Later(why) | Installed::RetryAfterRun(why)
                    if runs < BACK_RUNS && backed_out < BACK_TRIES && why != super::DISK_FULL =>
                {
                    waited = Some(super::program_file_of(&self.program));
                    // The validator runs while the way back waits.
                    let finished = self.after_a_run_back(ctx, leaving, this_backed_out, deadline);
                    if !finished || Instant::now() + self.wait > deadline {
                        out_of_time(&why);
                        return Err(why);
                    }
                    ctx.log.line(&format!("going back to {to} waits a minute: {why}"));
                    std::thread::sleep(self.wait);
                }
                // The last run: nothing tries this way back again, so the
                // release left in place runs, as the forward path leaves it.
                Installed::Retry(why)
                | Installed::RetryAfterRun(why)
                | Installed::Later(why)
                | Installed::Failed(why)
                | Installed::Broken(why) => {
                    self.after_a_run_back(ctx, leaving, this_backed_out, deadline);
                    return Err(why);
                }
            }
        }
    }
}

pub use sys::file_index;

/// Windows' own calls, typed: the token, the folder's security descriptor,
/// the Authenticode signature, and a file's NTFS index. The only unsafe
/// code of the updater on Windows; each call says what it relies on.
#[allow(unsafe_code)]
mod sys {
    use super::{Entry, Folder, Who};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        LocalFree, ERROR_ALREADY_EXISTS, TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, GetAce, IsWellKnownSid, WinBuiltinAdministratorsSid,
        WinLocalSystemSid, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, WELL_KNOWN_SID_TYPE,
    };
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSEnumerateProcessesW, WTSFreeMemory, WTS_CURRENT_SERVER_HANDLE, WTS_PROCESS_INFOW,
    };

    /// The two kinds of list entry the updater's folder has (winnt.h).
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }

    fn last_error() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    /// The SIDs, as text, of the accounts and groups directly in the local
    /// Administrators group. The group is found by its SID, never by its
    /// name, which is this Windows' language's. A domain group in it counts
    /// as itself: its own members aren't asked of a domain controller, so a
    /// file one of them owns is still refused. Empty when Windows can't
    /// say: then only SYSTEM and the group itself count.
    pub fn admin_members() -> Vec<String> {
        use windows_sys::Win32::NetworkManagement::NetManagement::{
            NERR_Success, NetApiBufferFree, NetLocalGroupGetMembers, LOCALGROUP_MEMBERS_INFO_0, MAX_PREFERRED_LENGTH,
        };
        use windows_sys::Win32::Security::{LookupAccountSidW, SID_NAME_USE};
        // A u32 buffer, so the SID's sub-authorities are aligned.
        let mut sid = [0u32; SECURITY_MAX_SID_SIZE.div_ceil(4) as usize];
        let mut size = SECURITY_MAX_SID_SIZE;
        let psid: PSID = sid.as_mut_ptr().cast();
        let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
        let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
        let mut kind: SID_NAME_USE = 0;
        // SAFETY: `sid` holds SECURITY_MAX_SID_SIZE bytes, as `size` says;
        // `name` and `domain` hold the u16s their lengths say, and Windows
        // ends each with a NUL when it succeeds.
        let named = unsafe {
            CreateWellKnownSid(WinBuiltinAdministratorsSid, null_mut(), psid, &mut size) != 0
                && LookupAccountSidW(
                    null(),
                    psid,
                    name.as_mut_ptr(),
                    &mut name_len,
                    domain.as_mut_ptr(),
                    &mut domain_len,
                    &mut kind,
                ) != 0
        };
        if !named {
            return Vec::new();
        }
        let mut buf: *mut u8 = null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        // SAFETY: `name` is the group's name, NUL-ended; Windows allocates
        // `buf` with `read` LOCALGROUP_MEMBERS_INFO_0 entries (all of them,
        // with no limit asked), each SID inside it, and it is freed once.
        unsafe {
            let rc = NetLocalGroupGetMembers(
                null(),
                name.as_ptr(),
                0,
                &mut buf,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                null_mut(),
            );
            let members = if rc == NERR_Success && !buf.is_null() {
                std::slice::from_raw_parts(buf.cast::<LOCALGROUP_MEMBERS_INFO_0>(), read as usize)
                    .iter()
                    .filter(|m| !m.lgrmi0_sid.is_null())
                    .filter_map(|m| sid_string(m.lgrmi0_sid))
                    .collect()
            } else {
                Vec::new()
            };
            if !buf.is_null() {
                NetApiBufferFree(buf.cast());
            }
            members
        }
    }

    /// `sid` as text (`S-1-5-...`).
    ///
    /// # Safety
    ///
    /// `sid` is a valid SID.
    unsafe fn sid_string(sid: PSID) -> Option<String> {
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        let mut text = null_mut();
        // SAFETY: the caller's; `text` is allocated by Windows, read to its
        // NUL and freed once.
        unsafe {
            let named = ConvertSidToStringSidW(sid, &mut text) != 0 && !text.is_null();
            let s = named.then(|| wide_text(text));
            if !text.is_null() {
                LocalFree(text.cast());
            }
            s
        }
    }

    /// Whether the well-known SID `kind` is enabled in this process's
    /// token. An administrator's token without its full rights (no
    /// elevation) holds Administrators for denying only, so it isn't.
    fn member(kind: WELL_KNOWN_SID_TYPE) -> bool {
        // A u32 buffer, so the SID's sub-authorities are aligned.
        let mut sid = [0u32; SECURITY_MAX_SID_SIZE.div_ceil(4) as usize];
        let mut size = SECURITY_MAX_SID_SIZE;
        let mut is = 0;
        let psid: PSID = sid.as_mut_ptr().cast();
        // SAFETY: `sid` holds SECURITY_MAX_SID_SIZE bytes, as `size` says;
        // a null token is this process's own.
        unsafe {
            CreateWellKnownSid(kind, null_mut(), psid, &mut size) != 0
                && CheckTokenMembership(null_mut(), psid, &mut is) != 0
                && is != 0
        }
    }

    /// Whether this process runs as SYSTEM, or as an administrator with
    /// full rights (a prompt opened as administrator).
    pub fn admin_or_system() -> bool {
        member(WinLocalSystemSid) || member(WinBuiltinAdministratorsSid)
    }

    /// Whether this process runs as SYSTEM.
    pub fn system() -> bool {
        member(WinLocalSystemSid)
    }

    /// Whether restore-service.ps1 runs: it holds the mutex
    /// [`super::RESTORE_MUTEX`] for as long as it runs, and runs as SYSTEM
    /// ([`admins_mutex`]).
    pub fn restore_running() -> bool {
        admins_mutex(super::RESTORE_MUTEX)
    }

    /// Whether a mutex of `name` exists that SYSTEM or the administrators
    /// own: a program holds it. Any account may make a mutex of that name
    /// first; one another account owns, one this run may not open to read
    /// its owner, and another kind of object of that name don't count.
    pub fn admins_mutex(name: &str) -> bool {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Security::Authorization::SE_KERNEL_OBJECT;
        use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
        use windows_sys::Win32::System::Threading::{OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};
        let name = wide(OsStr::new(name));
        // SAFETY: `name` is NUL-terminated; a handle Windows returns is
        // closed below.
        let h = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE | READ_CONTROL, 0, name.as_ptr()) };
        if h.is_null() {
            return false;
        }
        let (mut owner, mut sd): (PSID, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
        // SAFETY: `h` is open with READ_CONTROL; `owner` points into `sd`,
        // which Windows allocates and which is freed after its last use.
        let rc = unsafe {
            GetSecurityInfo(
                h,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        // SAFETY: `owner` is the SID inside `sd`, read before `sd` is freed.
        let admins = rc == 0 && !owner.is_null() && unsafe { who(owner) }.admin();
        // SAFETY: `sd` came from GetSecurityInfo (null when it failed), and
        // `h` from OpenMutexW; each is let go of once.
        unsafe {
            if !sd.is_null() {
                LocalFree(sd);
            }
            CloseHandle(h);
        }
        admins
    }

    /// A mutex of `name`, held until the value is dropped, as a script
    /// holds one while it runs (tests only).
    #[cfg(test)]
    pub struct HeldMutex(windows_sys::Win32::Foundation::HANDLE);

    #[cfg(test)]
    impl HeldMutex {
        /// A mutex of `name` with the security descriptor `sddl` (its
        /// owner), or an event of that name with `event`.
        pub fn new(name: &str, sddl: &str, event: bool) -> Option<HeldMutex> {
            use windows_sys::Win32::System::Threading::{CreateEventW, CreateMutexW};
            let (name, text) = (wide(OsStr::new(name)), wide(OsStr::new(sddl)));
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            // SAFETY: `text` is NUL-terminated; Windows allocates `sd`, freed
            // below, after the call that reads it.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                )
            } == 0
            {
                return None;
            }
            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            // SAFETY: `name` is NUL-terminated; `sa` points at `sd`, alive
            // until it is freed after the call.
            let h = unsafe {
                if event {
                    CreateEventW(&sa, 1, 0, name.as_ptr())
                } else {
                    CreateMutexW(&sa, 1, name.as_ptr())
                }
            };
            // SAFETY: `sd` came from the conversion above.
            unsafe { LocalFree(sd) };
            (!h.is_null()).then_some(HeldMutex(h))
        }

        /// This process's account, as a SID string.
        pub fn own_sid() -> Option<String> {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
            use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
            let (mut token, mut buf, mut len) = (null_mut(), [0u64; 64], 0u32);
            // SAFETY: as own_account: the token opened and closed here, the
            // SID read inside `buf`.
            unsafe {
                if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                    return None;
                }
                let read =
                    GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut len)
                        != 0;
                CloseHandle(token);
                if read {
                    sid_string((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid)
                } else {
                    None
                }
            }
        }
    }

    #[cfg(test)]
    impl Drop for HeldMutex {
        fn drop(&mut self) {
            // SAFETY: the handle CreateMutexW returned, closed once.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }

    /// The text of a NUL-terminated wide string.
    ///
    /// # Safety
    ///
    /// `p` points at a NUL-terminated wide string.
    unsafe fn wide_text(p: *const u16) -> String {
        // SAFETY: the caller's.
        unsafe {
            let len = (0..).take_while(|&i| *p.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
        }
    }

    /// The full path of process `pid`'s program, when this process may ask.
    fn image_of(pid: u32) -> Option<std::path::PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: the handle is opened and closed here; `buf` holds `size`
        // wide characters, and Windows says how many it wrote.
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut size = buf.len() as u32;
            let read = QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut size) != 0;
            CloseHandle(process);
            read.then(|| std::ffi::OsString::from_wide(&buf[..size as usize]).into())
        }
    }

    /// Even an empty Rust slice needs a non-null pointer.
    pub(super) fn process_list_available(ok: i32, info: *const WTS_PROCESS_INFOW) -> bool {
        ok != 0 && !info.is_null()
    }

    /// The sessions, other than the services' own, where a process runs the
    /// program at `app`: Windows' list of processes with each one's
    /// session, then the full path of those with the program's name.
    pub fn app_sessions(app: &Path) -> Vec<u32> {
        let Some(name) = app.file_name().map(|n| n.to_string_lossy().to_lowercase()) else { return Vec::new() };
        let mut info: *mut WTS_PROCESS_INFOW = null_mut();
        let mut count = 0u32;
        // SAFETY: both output pointers are valid. We free the returned buffer below.
        let ok = unsafe { WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut count) };
        if !process_list_available(ok, info) {
            return Vec::new();
        }
        let mut found = Vec::new();
        // SAFETY: `info` holds `count` entries until it is freed; each name
        // is NUL-terminated.
        unsafe {
            for p in std::slice::from_raw_parts(info, count as usize) {
                if p.SessionId == 0 || p.pProcessName.is_null() || wide_text(p.pProcessName).to_lowercase() != name {
                    continue;
                }
                if let Some(image) = image_of(p.ProcessId) {
                    found.push((p.SessionId, image));
                }
            }
            WTSFreeMemory(info.cast());
        }
        super::sessions_running(&found, app)
    }

    /// Every process, in any session, whose program has one of `names`
    /// (lower case): its ID, its session and its program's full path, from
    /// Windows' list of processes. None when the list can't be read.
    pub fn processes_named(names: &[String]) -> Option<Vec<(u32, u32, std::path::PathBuf)>> {
        let mut info: *mut WTS_PROCESS_INFOW = null_mut();
        let mut count = 0u32;
        // SAFETY: both output pointers are valid. We free the returned buffer below.
        let ok = unsafe { WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut count) };
        if !process_list_available(ok, info) {
            return None;
        }
        let mut found = Vec::new();
        // SAFETY: `info` holds `count` entries until it is freed; each name
        // is NUL-terminated.
        unsafe {
            for p in std::slice::from_raw_parts(info, count as usize) {
                if p.pProcessName.is_null() || !names.contains(&wide_text(p.pProcessName).to_lowercase()) {
                    continue;
                }
                if let Some(image) = image_of(p.ProcessId) {
                    found.push((p.ProcessId, p.SessionId, image));
                }
            }
            WTSFreeMemory(info.cast());
        }
        Some(found)
    }

    /// Starts `"app" --background` in session `session` as the user signed
    /// in there, with that user's own environment, on that session's
    /// desktop: the app as it starts at sign-in, in the tray. Only SYSTEM
    /// may take a session's user token. It leaves the updater's job when it
    /// may, so the end of the task's run doesn't end the app.
    pub fn open_app(session: u32, app: &Path) -> Result<(), String> {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
        use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
        use windows_sys::Win32::System::Threading::{
            CreateProcessAsUserW, CREATE_BREAKAWAY_FROM_JOB, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
            STARTUPINFOW,
        };
        let mut token: HANDLE = null_mut();
        // SAFETY: Windows fills `token`, closed below.
        if unsafe { WTSQueryUserToken(session, &mut token) } == 0 {
            return Err(format!("the session's user can't be read (Windows error {})", last_error()));
        }
        let mut env = null_mut();
        // SAFETY: `token` is open; Windows allocates `env`, freed below.
        if unsafe { CreateEnvironmentBlock(&mut env, token, 0) } == 0 {
            let e = last_error();
            // SAFETY: opened above.
            unsafe { CloseHandle(token) };
            return Err(format!("the user's environment can't be read (Windows error {e})"));
        }
        let program = wide(app.as_os_str());
        let folder = wide(app.parent().unwrap_or(app).as_os_str());
        let mut desktop = wide(OsStr::new(r"winsta0\default"));
        let mut start = |flags: u32| {
            // CreateProcessAsUserW may write to the command line it is given.
            let mut line = wide(OsStr::new(&format!("\"{}\" --background", app.display())));
            // SAFETY: zeroed is a valid STARTUPINFOW and PROCESS_INFORMATION.
            let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
            si.cb = size_of::<STARTUPINFOW>() as u32;
            si.lpDesktop = desktop.as_mut_ptr();
            // SAFETY: as above.
            let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: every string is NUL-terminated and lives through the
            // call; `env` is the user's Unicode environment.
            let started = unsafe {
                CreateProcessAsUserW(
                    token,
                    program.as_ptr(),
                    line.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    flags | CREATE_UNICODE_ENVIRONMENT,
                    env,
                    folder.as_ptr(),
                    &si,
                    &mut pi,
                ) != 0
            };
            if started {
                // SAFETY: the handles CreateProcessAsUserW opened, closed once.
                unsafe {
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
                Ok(())
            } else {
                Err(last_error())
            }
        };
        // A job that allows no breakaway refuses the flag (5): then inside it.
        let started = match start(CREATE_BREAKAWAY_FROM_JOB) {
            Err(5) => start(0),
            other => other,
        };
        // SAFETY: allocated and opened above, freed and closed once.
        unsafe {
            DestroyEnvironmentBlock(env);
            CloseHandle(token);
        }
        started.map_err(|e| format!("Windows error {e}"))
    }

    /// Asks Windows never to follow, in this process, a link (a junction)
    /// that no administrator made: the redirection trust policy, enforced.
    /// The Windows error when this Windows has no such policy.
    pub fn trust_only_admins_links() -> Result<(), i32> {
        use windows_sys::Win32::System::Threading::{ProcessRedirectionTrustPolicy, SetProcessMitigationPolicy};
        // PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY is four bytes of
        // flags; bit 0 is EnforceRedirectionTrust.
        let flags: u32 = 1;
        // SAFETY: the buffer is the policy's four bytes, read during the call.
        let set = unsafe { SetProcessMitigationPolicy(ProcessRedirectionTrustPolicy, (&raw const flags).cast(), 4) };
        if set != 0 {
            Ok(())
        } else {
            Err(last_error())
        }
    }

    /// Creates the folder `dir`, whose parent exists, with the security
    /// descriptor `sddl` in the same call, so nothing can be put in it
    /// before its list applies. A folder made meanwhile is left for the
    /// caller's checks.
    pub fn make_dir(dir: &Path, sddl: &str) -> Result<(), String> {
        let text = wide(OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `text` is NUL-terminated; on success Windows allocates
        // `sd`, freed below.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut())
        } == 0
        {
            return Err(format!("the folder's permissions couldn't be built (Windows error {})", last_error()));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let path = wide(dir.as_os_str());
        // SAFETY: `path` is NUL-terminated; `sa` points at `sd`, alive
        // until it is freed after this call.
        let made = unsafe { windows_sys::Win32::Storage::FileSystem::CreateDirectoryW(path.as_ptr(), &sa) } != 0;
        let err = if made { 0 } else { last_error() };
        // SAFETY: `sd` came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(sd) };
        if made || err == ERROR_ALREADY_EXISTS as i32 {
            Ok(())
        } else {
            Err(format!("{} couldn't be made (Windows error {err})", dir.display()))
        }
    }

    /// The full path of the file or folder open at `handle`, as Windows
    /// resolves it (`\\?\C:\...`): every link in the path followed.
    fn final_path(handle: windows_sys::Win32::Foundation::HANDLE) -> std::io::Result<String> {
        use windows_sys::Win32::Storage::FileSystem::{
            GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, VOLUME_NAME_DOS,
        };
        let mut buf = vec![0u16; 512];
        for _ in 0..3 {
            // SAFETY: `handle` is open; `buf` holds `buf.len()` wide
            // characters, as said.
            let n = unsafe {
                GetFinalPathNameByHandleW(
                    handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
                )
            } as usize;
            match n {
                0 => return Err(std::io::Error::last_os_error()),
                // Written, without its NUL.
                n if n < buf.len() => return Ok(String::from_utf16_lossy(&buf[..n])),
                // Too small: the size it needs, with its NUL.
                n => buf.resize(n, 0),
            }
        }
        Err(std::io::Error::other("a path that keeps growing"))
    }

    /// Whether `sid` is the account this process runs as, from its token.
    ///
    /// # Safety
    ///
    /// `sid` points at a valid SID.
    unsafe fn own_account(sid: PSID) -> bool {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Security::{EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token = null_mut();
        // u64s, so the TOKEN_USER Windows writes at the start is aligned;
        // 512 bytes hold it and the largest SID.
        let mut buf = [0u64; 64];
        let mut len = 0u32;
        // SAFETY: the token is opened and closed here; `buf` holds the
        // bytes said; the SID read lies inside `buf`; `sid` is the caller's.
        unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let read =
                GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut len) != 0;
            CloseHandle(token);
            read && EqualSid((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid, sid) != 0
        }
    }

    /// Who owns the file open at `handle`: the validator's service (its
    /// SID `service`), SYSTEM, the administrators or the updater's own
    /// account, or another account.
    fn owner_of(handle: windows_sys::Win32::Foundation::HANDLE, service: &str) -> std::io::Result<super::Owner> {
        let (mut owner, mut sd): (PSID, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
        // SAFETY: `handle` is open with READ_CONTROL (a read); `owner`
        // points into `sd`, which Windows allocates and which is freed after
        // the last use of `owner`.
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc as i32));
        }
        // SAFETY: `owner` is the SID inside `sd`; `text` is allocated by
        // Windows, read to its NUL and freed once.
        let found = unsafe {
            if owner.is_null() {
                super::Owner::Other
            } else if who(owner).admin() || own_account(owner) {
                super::Owner::Updater
            } else {
                match sid_string(owner) {
                    Some(s) if s == service => super::Owner::Service,
                    _ => super::Owner::Other,
                }
            }
        };
        // SAFETY: `sd` came from GetSecurityInfo.
        unsafe { LocalFree(sd) };
        Ok(found)
    }

    /// The file open as `file`, which the validator's service (SID
    /// `service`) wrote in its data folder `data`, as Windows describes it:
    /// a link or not, its names, its full path and the folder's, and its
    /// owner.
    pub fn node_file(data: &Path, file: &std::fs::File, service: &str) -> std::io::Result<super::NodeFile> {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
        };
        let handle = file.as_raw_handle();
        // SAFETY: zeroed is a valid BY_HANDLE_FILE_INFORMATION, which
        // Windows fills from the open handle.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // The data folder as Windows resolves it, links followed: so is the
        // file's path, and a link anywhere in it takes it elsewhere.
        let folder = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(data)?;
        Ok(super::NodeFile {
            link: info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
            names: info.nNumberOfLinks,
            path: final_path(handle)?,
            folder: final_path(folder.as_raw_handle())?,
            owner: owner_of(handle, service)?,
        })
    }

    /// `path`'s NTFS file index: a file made again under the same name gets
    /// another, though NTFS gives it the old one's creation time within 15
    /// seconds ([`crate::updater::program_file_of`] reads that time).
    pub fn file_index(path: &Path) -> Option<u64> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem as fs;
        let f = std::fs::OpenOptions::new()
            .access_mode(fs::FILE_READ_ATTRIBUTES)
            .custom_flags(fs::FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .ok()?;
        // SAFETY: zeroed is a valid BY_HANDLE_FILE_INFORMATION, which
        // Windows fills from the open handle.
        let mut info: fs::BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let read = unsafe { fs::GetFileInformationByHandle(f.as_raw_handle(), &mut info) } != 0;
        read.then(|| (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow))
    }

    /// When `path` last changed as a file (its NTFS change time), in Unix
    /// seconds: set when the file is made, and by each change after (its
    /// data, its attributes, its permissions), so a file made again under
    /// the same name within 15 seconds, which keeps the old one's creation
    /// time (NTFS tunneling), never keeps this.
    pub fn changed_at(path: &Path) -> Option<u64> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem as fs;
        // FILETIME's ticks (100 ns) in a second, and its seconds from 1601
        // to 1970.
        const TICKS: u64 = 10_000_000;
        const TO_UNIX: u64 = 11_644_473_600;
        let f = std::fs::OpenOptions::new()
            .access_mode(fs::FILE_READ_ATTRIBUTES)
            .custom_flags(fs::FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .ok()?;
        // SAFETY: zeroed is a valid FILE_BASIC_INFO, which Windows fills
        // from the open handle, given its size.
        let mut info: fs::FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
        let size = u32::try_from(std::mem::size_of::<fs::FILE_BASIC_INFO>()).ok()?;
        // SAFETY: as above.
        let read = unsafe {
            fs::GetFileInformationByHandleEx(f.as_raw_handle(), fs::FileBasicInfo, (&raw mut info).cast(), size)
        } != 0;
        let ticks = u64::try_from(info.ChangeTime).ok().filter(|_| read)?;
        (ticks / TICKS).checked_sub(TO_UNIX)
    }

    /// Whether this Windows knows `OBJ_DONT_REPARSE`: Windows 10 version
    /// 1803 (build 17134) and later, from the version Windows gives
    /// (`RtlGetVersion`, which no manifest changes). Asked once.
    pub fn knows_dont_reparse() -> bool {
        use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
        use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;
        static KNOWS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *KNOWS.get_or_init(|| {
            let mut v =
                OSVERSIONINFOW { dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32, ..Default::default() };
            // SAFETY: `v` is the structure its size says, which Windows fills.
            let read = unsafe { RtlGetVersion(&mut v) } >= 0;
            read && (v.dwMajorVersion, v.dwBuildNumber) >= (10, 17134)
        })
    }

    /// Why [`open_no_reparse`] opened nothing.
    #[derive(Debug)]
    pub enum NoReparse {
        /// This Windows doesn't know `OBJ_DONT_REPARSE` (before Windows 10
        /// version 1803).
        Unknown,
        /// A reparse point (a link, a junction, a mount point) lies in the
        /// path.
        Reparse,
        /// Any other failure.
        Io(std::io::Error),
    }

    /// Opens the file `below` the folder `data` to read it: the folder
    /// first, then `below` relative to it with `OBJ_DONT_REPARSE`, so
    /// Windows ends the open at the first reparse point in `below`, the
    /// file's own too (`FILE_OPEN_REPARSE_POINT` opens that one as itself,
    /// never what it names). A file only. The open lends a pipe SYSTEM's
    /// identity for identification only.
    /// `below` the folder `data`, a file or a folder, opened to read and
    /// set its owner, with no reparse point followed below `data` and one
    /// at the end opened as itself.
    pub fn open_owner_below(data: &Path, below: &Path) -> Result<std::fs::File, NoReparse> {
        use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
        use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE, WRITE_OWNER};
        let access = READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        nt_create(data, below, access, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT, null())
    }

    /// [`super::open_backup_below`].
    pub fn open_backup_below(data: &Path, below: &Path) -> Result<std::fs::File, NoReparse> {
        use windows_sys::Wdk::Storage::FileSystem::{
            FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
        };
        let access = READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        let options = FILE_OPEN_FOR_BACKUP_INTENT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT;
        nt_create(data, below, access, FILE_OPEN, options, null())
    }

    /// The list of `sddl`, protected, and with `owner` its owner too, set on
    /// `h` (SetKernelObjectSecurity: nothing passed on).
    pub fn set_security_on(h: &std::fs::File, sddl: &str, owner: bool) -> std::io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Security::{SetKernelObjectSecurity, PROTECTED_DACL_SECURITY_INFORMATION};
        let text = wide(OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `text` is NUL-terminated; on success Windows allocates
        // `sd`, freed below.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut())
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `h` stays open through the call; `sd` is the descriptor
        // made above, with its list (and, with `owner`, its owner).
        let ok = unsafe {
            SetKernelObjectSecurity(
                h.as_raw_handle(),
                DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION
                    | if owner { OWNER_SECURITY_INFORMATION } else { 0 },
                sd,
            )
        };
        let e = std::io::Error::last_os_error();
        // SAFETY: `sd` came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(sd) };
        if ok == 0 {
            Err(e)
        } else {
            Ok(())
        }
    }

    pub fn open_no_reparse(data: &Path, below: &Path) -> Result<std::fs::File, NoReparse> {
        use windows_sys::Wdk::Storage::FileSystem::{
            FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
        };
        use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
        let options = FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT;
        nt_create(data, below, FILE_GENERIC_READ, FILE_OPEN, options, null())
    }

    /// Makes the file `below` the folder `data` anew with the security
    /// descriptor `sddl` in the same call, no reparse point followed below
    /// `data`, and writes `text` in it. One there already, whoever made it,
    /// is deleted first: SYSTEM and the administrators may delete anything
    /// in a folder they have full control of.
    pub fn make_file_below(data: &Path, below: &Path, sddl: &str, text: &[u8]) -> Result<(), NoReparse> {
        use std::io::Write;
        use windows_sys::Wdk::Storage::FileSystem::{
            FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
            FILE_SYNCHRONOUS_IO_NONALERT,
        };
        use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;
        use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_WRITE, SYNCHRONIZE};
        let words = wide(OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `words` is NUL-terminated; on success Windows allocates
        // `sd`, freed below.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(words.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut())
        } == 0
        {
            return Err(NoReparse::Io(std::io::Error::last_os_error()));
        }
        let options = FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT;
        let create = || nt_create(data, below, FILE_GENERIC_WRITE, FILE_CREATE, options, sd.cast_const().cast());
        let made = match create() {
            // One SYSTEM's and the administrators' alone, not a link, stays:
            // never a moment with no file there.
            Err(NoReparse::Io(e))
                if e.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) && admins_file_below(data, below) =>
            {
                // SAFETY: as below.
                unsafe { LocalFree(sd) };
                return Ok(());
            }
            Err(NoReparse::Io(e)) if e.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) => {
                // Opened as itself and deleted when closed, then made anew.
                match nt_create(data, below, DELETE | SYNCHRONIZE, FILE_OPEN, options | FILE_DELETE_ON_CLOSE, null()) {
                    Ok(old) => {
                        drop(old);
                        create()
                    }
                    Err(e) => Err(e),
                }
            }
            other => other,
        };
        // SAFETY: `sd` came from ConvertStringSecurityDescriptorToSecurityDescriptorW,
        // and nothing uses it after the creates above.
        unsafe { LocalFree(sd) };
        let mut f = made?;
        f.write_all(text).and_then(|()| f.sync_all()).map_err(NoReparse::Io)
    }

    /// Whether the file `below` the folder `data` is a plain file, not a
    /// link, that SYSTEM or the administrators own and only they may open,
    /// read with no reparse point followed below `data`.
    fn admins_file_below(data: &Path, below: &Path) -> bool {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Wdk::Storage::FileSystem::{
            FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_READ_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE,
        };
        let options = FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT;
        let Ok(f) =
            nt_create(data, below, READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_OPEN, options, null())
        else {
            return false;
        };
        let plain = f.metadata().is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0);
        plain
            && folder_of(&f, &data.join(below)).is_ok_and(|found| {
                found.owner.admin()
                    && found.list.is_some_and(|l| {
                        l.iter().all(|e| match e {
                            Entry::Allow(_, who) => who.admin(),
                            Entry::Deny => true,
                            Entry::Unknown => false,
                        })
                    })
            })
    }

    /// Writes `bytes` as the file `name` directly in the folder `data`,
    /// whole. The folder is opened once, as itself, never what a link there
    /// points to, and must be a plain folder; that one handle serves both
    /// steps. A new file beside `name`, made with no reparse point followed
    /// ([`nt_create_in`]), takes the folder's inherited entries, as every
    /// file made there does; then it is renamed over `name` through its own
    /// handle, relative to the folder's ([`rename_over`]). A link at `name`
    /// is replaced, never followed; a folder there stops it. The new file
    /// is deleted when anything fails.
    pub fn replace_in(data: &Path, name: &str, bytes: &[u8]) -> Result<(), NoReparse> {
        use std::io::Write;
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Wdk::Storage::FileSystem::{
            FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_TRAVERSE, SYNCHRONIZE,
        };
        if !knows_dont_reparse() {
            return Err(NoReparse::Unknown);
        }
        let folder = std::fs::OpenOptions::new()
            .access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(data)
            .map_err(NoReparse::Io)?;
        let a = folder.metadata().map_err(NoReparse::Io)?.file_attributes();
        if a & FILE_ATTRIBUTE_REPARSE_POINT != 0 || a & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(NoReparse::Reparse);
        }
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let new = format!(".{name}.{}.{stamp}.new", std::process::id());
        let options = FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT;
        // Shared with nobody: no other program may open, lock or move the
        // new file before it takes its name.
        let mut f =
            nt_create_in(&folder, Path::new(&new), FILE_GENERIC_WRITE | DELETE, 0, FILE_CREATE, options, null())?;
        let done = f
            .write_all(bytes)
            .and_then(|()| f.sync_all())
            .and_then(|()| rename_over(&f, &folder, name))
            .map_err(NoReparse::Io);
        if done.is_err() {
            delete_open(&f);
        }
        done
    }

    /// Renames the file open as `f` (with DELETE) to `name` in the folder
    /// open as `folder`, replacing what is there. POSIX semantics, so a
    /// file another program has open, even read-only, is replaced
    /// (`FileRenameInformationEx`; without its read-only flag before
    /// Windows 10 1809, and the plain rename before 1709). Tried again for
    /// up to five seconds while Windows says no (5) or in use (32): a
    /// scanner reading the file.
    fn rename_over(f: &std::fs::File, folder: &std::fs::File, name: &str) -> std::io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Wdk::Storage::FileSystem::{
            FileRenameInformation, NtSetInformationFile, FILE_RENAME_INFORMATION,
        };
        use windows_sys::Win32::Foundation::{
            RtlNtStatusToDosError, STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED,
        };
        use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
        // winternl.h: FileRenameInformationEx and its flags.
        const RENAME_EX: i32 = 65;
        const REPLACE_IF_EXISTS: u32 = 0x1;
        const POSIX_SEMANTICS: u32 = 0x2;
        const IGNORE_READONLY_ATTRIBUTE: u32 = 0x40;
        let wide: Vec<u16> = OsStr::new(name).encode_wide().collect();
        let size = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName) + wide.len() * 2;
        let rename = |class: i32, flags: u32| {
            // FILE_RENAME_INFORMATION with the name, relative to the
            // folder's handle, after its head, in u64s so it is aligned.
            // The plain rename's first byte, ReplaceIfExists, is flags' 1.
            let mut buf = vec![0u64; size.div_ceil(8) + 1];
            let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
            // SAFETY: `buf` holds more than `size` bytes, aligned for
            // FILE_RENAME_INFORMATION; the name is copied after its head,
            // inside `buf`.
            unsafe {
                (*info).Anonymous.Flags = flags;
                (*info).RootDirectory = folder.as_raw_handle();
                (*info).FileNameLength = (wide.len() * 2) as u32;
                std::ptr::copy_nonoverlapping(wide.as_ptr(), (&raw mut (*info).FileName).cast::<u16>(), wide.len());
            }
            let mut io = IO_STATUS_BLOCK::default();
            // SAFETY: `f` is open with DELETE, `info` is `size` bytes, and
            // the folder's handle stays open through the call.
            unsafe { NtSetInformationFile(f.as_raw_handle(), &mut io, info.cast(), size as u32, class) }
        };
        let mut tries = 0;
        loop {
            let mut status = rename(RENAME_EX, REPLACE_IF_EXISTS | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE);
            if status == STATUS_INVALID_PARAMETER {
                status = rename(RENAME_EX, REPLACE_IF_EXISTS | POSIX_SEMANTICS);
            }
            if matches!(status, STATUS_INVALID_PARAMETER | STATUS_INVALID_INFO_CLASS | STATUS_NOT_SUPPORTED) {
                status = rename(FileRenameInformation, REPLACE_IF_EXISTS);
            }
            if status >= 0 {
                return Ok(());
            }
            // SAFETY: a plain lookup of the status's Win32 code.
            let code = unsafe { RtlNtStatusToDosError(status) } as i32;
            if matches!(code, 5 | 32) && tries < 20 {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(250));
                continue;
            }
            return Err(std::io::Error::from_raw_os_error(code));
        }
    }

    /// Deletes the file open as `f` (with DELETE): POSIX semantics and
    /// whatever its read-only flag says (`FileDispositionInfoEx`), else the
    /// plain way.
    fn delete_open(f: &std::fs::File) {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FileDispositionInfo, FileDispositionInfoEx, SetFileInformationByHandle, FILE_DISPOSITION_INFO,
            FILE_DISPOSITION_INFO_EX,
        };
        // winbase.h: FILE_DISPOSITION_FLAG_DELETE, _POSIX_SEMANTICS and
        // _IGNORE_READONLY_ATTRIBUTE.
        let ex = FILE_DISPOSITION_INFO_EX { Flags: 0x1 | 0x2 | 0x10 };
        // SAFETY: `f` is open with DELETE; each structure is the size given.
        let gone = unsafe {
            SetFileInformationByHandle(
                f.as_raw_handle(),
                FileDispositionInfoEx,
                (&raw const ex).cast(),
                size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
            )
        } != 0;
        if !gone {
            let plain = FILE_DISPOSITION_INFO { DeleteFile: true };
            // SAFETY: as above.
            unsafe {
                SetFileInformationByHandle(
                    f.as_raw_handle(),
                    FileDispositionInfo,
                    (&raw const plain).cast(),
                    size_of::<FILE_DISPOSITION_INFO>() as u32,
                )
            };
        }
    }

    fn check_data_root(attributes: u32) -> Result<(), NoReparse> {
        use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT};
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 || attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(NoReparse::Reparse);
        }
        Ok(())
    }

    #[test]
    fn data_root_requires_a_plain_directory() {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        };
        let dir = FILE_ATTRIBUTE_DIRECTORY;
        assert!(check_data_root(dir).is_ok());
        assert!(check_data_root(dir | FILE_ATTRIBUTE_HIDDEN).is_ok());
        for attributes in [FILE_ATTRIBUTE_NORMAL, dir | FILE_ATTRIBUTE_REPARSE_POINT] {
            assert!(matches!(check_data_root(attributes), Err(NoReparse::Reparse)));
        }
    }

    /// `NtCreateFile` of `below`, relative to the checked handle of
    /// `data`. With `OBJ_DONT_REPARSE`, Windows ends the open at the first
    /// reparse point in `below`. `FILE_OPEN_REPARSE_POINT` in `options`
    /// opens a reparse point at the end as itself. `sd`, when not null, is
    /// the security descriptor of a file made. The open lends a pipe
    /// SYSTEM's identity for identification only.
    fn nt_create(
        data: &Path,
        below: &Path,
        access: u32,
        disposition: u32,
        options: u32,
        sd: *const windows_sys::Win32::Security::SECURITY_DESCRIPTOR,
    ) -> Result<std::fs::File, NoReparse> {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, SECURITY_IDENTIFICATION,
        };
        if !knows_dont_reparse() {
            return Err(NoReparse::Unknown);
        }
        let folder = std::fs::OpenOptions::new()
            .access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(data)
            .map_err(NoReparse::Io)?;
        check_data_root(folder.metadata().map_err(NoReparse::Io)?.file_attributes())?;
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        nt_create_in(&folder, below, access, share, disposition, options, sd)
    }

    /// [`nt_create`] relative to the folder open as `folder`, sharing the
    /// file opened as `share` says.
    fn nt_create_in(
        folder: &std::fs::File,
        below: &Path,
        access: u32,
        share: u32,
        disposition: u32,
        options: u32,
        sd: *const windows_sys::Win32::Security::SECURITY_DESCRIPTOR,
    ) -> Result<std::fs::File, NoReparse> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
        use windows_sys::Wdk::Storage::FileSystem::NtCreateFile;
        use windows_sys::Win32::Foundation::{
            RtlNtStatusToDosError, HANDLE, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, STATUS_REPARSE_POINT_ENCOUNTERED,
            UNICODE_STRING,
        };
        use windows_sys::Win32::Security::{SecurityIdentification, SECURITY_QUALITY_OF_SERVICE};
        use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
        if !knows_dont_reparse() {
            return Err(NoReparse::Unknown);
        }
        // The parts with Windows' own separator, and no NUL: the length
        // says where the name ends.
        let mut name: Vec<u16> = Vec::new();
        for (i, part) in below.iter().enumerate() {
            if i > 0 {
                name.push(u16::from(b'\\'));
            }
            name.extend(part.encode_wide());
        }
        let bytes =
            u16::try_from(name.len() * 2).map_err(|_| NoReparse::Io(std::io::Error::other("a path too long")))?;
        let object = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: name.as_mut_ptr() };
        let qos = SECURITY_QUALITY_OF_SERVICE {
            Length: size_of::<SECURITY_QUALITY_OF_SERVICE>() as u32,
            ImpersonationLevel: SecurityIdentification,
            ContextTrackingMode: 0,
            EffectiveOnly: false,
        };
        let attributes = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: folder.as_raw_handle(),
            ObjectName: &object,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            SecurityDescriptor: sd,
            SecurityQualityOfService: &qos,
        };
        let mut handle: HANDLE = null_mut();
        let mut io = IO_STATUS_BLOCK::default();
        // SAFETY: `folder` stays open through the call; `object`, `name`
        // (which it points to, `bytes` long), `qos`, `attributes` and the
        // caller's `sd` live until it returns; Windows writes `handle` and
        // `io`.
        let status = unsafe {
            NtCreateFile(&mut handle, access, &attributes, &mut io, null(), 0, share, disposition, options, null(), 0)
        };
        match status {
            // SAFETY: the handle NtCreateFile opened, owned from here on.
            s if s >= 0 => Ok(unsafe { std::fs::File::from_raw_handle(handle) }),
            STATUS_REPARSE_POINT_ENCOUNTERED => Err(NoReparse::Reparse),
            // SAFETY: a plain lookup of the status's Win32 code.
            s => Err(NoReparse::Io(std::io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(s) } as i32))),
        }
    }

    /// Gives the file at `path` the list of permissions of `sddl`, as its
    /// own, none inherited. The path is in the updater's folder, which only
    /// SYSTEM and the administrators may change, so no link can stand in
    /// for it.
    pub fn set_list(path: &Path, sddl: &str) -> std::io::Result<()> {
        use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
        use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION};
        let text = wide(OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `text` is NUL-terminated; on success Windows allocates
        // `sd`, freed below.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut())
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let name = wide(path.as_os_str());
        let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut::<ACL>());
        // SAFETY: `sd` is the descriptor made above; `dacl` points into it
        // and is read before it is freed; `name` is NUL-terminated.
        let rc = unsafe {
            if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0 || present == 0 {
                // ERROR_INVALID_SECURITY_DESCR: an SDDL without a list.
                1338
            } else {
                SetNamedSecurityInfoW(
                    name.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    dacl,
                    null(),
                )
            }
        };
        // SAFETY: `sd` came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(sd) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::from_raw_os_error(rc as i32))
        }
    }

    /// Who a SID is.
    ///
    /// # Safety
    ///
    /// `sid` points at a valid SID.
    unsafe fn who(sid: PSID) -> Who {
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows_sys::Win32::Security::WinCreatorOwnerSid;
        // SAFETY: the caller's; `text` is allocated by Windows, read to its
        // NUL and freed once.
        unsafe {
            if IsWellKnownSid(sid, WinLocalSystemSid) != 0 {
                Who::System
            } else if IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 {
                Who::Admins
            } else if IsWellKnownSid(sid, WinCreatorOwnerSid) != 0 {
                Who::Creator
            } else {
                let mut text = null_mut();
                let named = ConvertSidToStringSidW(sid, &mut text) != 0 && !text.is_null();
                let installer = named && wide_text(text) == super::TRUSTED_INSTALLER_SID;
                if !text.is_null() {
                    LocalFree(text.cast());
                }
                if installer {
                    Who::Installer
                } else {
                    Who::Other
                }
            }
        }
    }

    /// The folder at `path`, its owner and its list, all read through one
    /// handle opened on the path itself, not on what a link there points
    /// to.
    pub fn folder(path: &Path) -> Result<Folder, String> {
        let handle =
            open_dir(path, false).map_err(|e| format!("{} can't be read ({})", path.display(), super::os_words(&e)))?;
        folder_of(&handle, path)
    }

    /// Opens the folder at `path` itself, never what a link there points
    /// to, to read its attributes, owner and list. `held`: the handle also
    /// reads the folder (`FILE_LIST_DIRECTORY`) and shares reading and
    /// writing but not deleting. Windows applies an open's sharing only
    /// when it reads, writes or deletes, so while such a handle is open no
    /// other open may delete or rename the folder.
    pub fn open_dir(path: &Path, held: bool) -> std::io::Result<std::fs::File> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
        };
        let mut o = std::fs::OpenOptions::new();
        o.access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | if held { FILE_LIST_DIRECTORY } else { 0 })
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
        if held {
            o.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        }
        o.open(path)
    }

    /// The folder open as `handle` ([`open_dir`]), at `path` for the words:
    /// whether it is a plain folder, its owner and its list.
    pub fn folder_of(handle: &std::fs::File, path: &Path) -> Result<Folder, String> {
        use std::os::windows::fs::MetadataExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT};
        let cant = |e: std::io::Error| format!("{} can't be read ({})", path.display(), super::os_words(&e));
        let attributes = handle.metadata().map_err(cant)?.file_attributes();
        let plain = attributes & FILE_ATTRIBUTE_DIRECTORY != 0 && attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0;
        let (mut owner, mut dacl, mut sd): (PSID, *mut ACL, PSECURITY_DESCRIPTOR) =
            (null_mut(), null_mut(), null_mut());
        // SAFETY: the handle is open with READ_CONTROL until the end of
        // this function; `owner` and `dacl` point into `sd`, which Windows
        // allocates and which is freed after their last use.
        let rc = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return Err(format!("the permissions of {} can't be read (Windows error {rc})", path.display()));
        }
        // SAFETY: as above. Each entry GetAce gives lies inside the list,
        // starting with its header; an allow or deny entry is an
        // ACCESS_ALLOWED_ACE (same layout), with its SID at SidStart.
        let (owner, list) = unsafe {
            let owner = if owner.is_null() { Who::Other } else { who(owner) };
            let list = (!dacl.is_null()).then(|| {
                (0..u32::from((*dacl).AceCount))
                    .map(|i| {
                        let mut ace = null_mut();
                        if GetAce(dacl, i, &mut ace) == 0 || ace.is_null() {
                            return Entry::Unknown;
                        }
                        match (*ace.cast::<ACE_HEADER>()).AceType {
                            ACCESS_ALLOWED_ACE_TYPE => {
                                let a = ace.cast::<ACCESS_ALLOWED_ACE>();
                                Entry::Allow((*a).Mask, who((&raw mut (*a).SidStart).cast()))
                            }
                            ACCESS_DENIED_ACE_TYPE => Entry::Deny,
                            _ => Entry::Unknown,
                        }
                    })
                    .collect()
            });
            LocalFree(sd);
            (owner, list)
        };
        Ok(Folder { plain, owner, list })
    }

    /// The name on `path`'s Authenticode signature, when Windows trusts the
    /// signature: intact, chained to a root this computer trusts, within its
    /// validity or timestamped. Revocation isn't asked, which would be a
    /// request from this computer's own address. To finish the chain,
    /// Windows may still fetch a certificate its store lacks, as for every
    /// signed program it opens. This is the app's check of Setup.exe
    /// (crates/app `sys::authenticode_signer`), in the updater's words.
    pub fn authenticode_signer(path: &Path) -> Result<String, String> {
        use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
        use windows_sys::Win32::Security::WinTrust::{
            WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
            WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
            WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        };
        let file = wide(path.as_os_str());
        let mut info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: file.as_ptr(),
            hFile: null_mut(),
            pgKnownSubject: null_mut(),
        };
        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
            dwStateAction: WTD_STATEACTION_VERIFY,
            ..WINTRUST_DATA::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: the structures above live until the close below;
        // WinVerifyTrust keeps its state in data.hWVTStateData until then.
        let rc = unsafe { WinVerifyTrust(null_mut(), &mut action, (&raw mut data).cast()) };
        let name = if rc == 0 {
            // SAFETY: the state WinVerifyTrust returned, read before it is
            // closed; each pointer is checked before it is followed.
            unsafe {
                let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
                let signer = if prov.is_null() { null_mut() } else { WTHelperGetProvSignerFromChain(prov, 0, 0, 0) };
                let cert = if signer.is_null() { null_mut() } else { WTHelperGetProvCertFromChain(signer, 0) };
                if cert.is_null() || (*cert).pCert.is_null() {
                    None
                } else {
                    let mut buf = [0u16; 256];
                    let n = CertGetNameStringW(
                        (*cert).pCert,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        null(),
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                    );
                    (n > 1).then(|| String::from_utf16_lossy(&buf[..(n as usize - 1)]))
                }
            }
        } else {
            None
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: closes the state the verify above opened.
        unsafe { WinVerifyTrust(null_mut(), &mut action, (&raw mut data).cast()) };
        match (rc, name) {
            (0, Some(n)) => Ok(n),
            (0, None) => Err("Windows couldn't read who signed the installer".into()),
            (TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN, _) => {
                Err("the installer has no signature".into())
            }
            (rc, _) => Err(format!("Windows doesn't trust the installer's signature (0x{:08X})", rc as u32)),
        }
    }

    /// The folder's list as Windows writes it (SDDL), for the tests.
    #[cfg(test)]
    pub fn dacl_sddl(path: &Path) -> Result<String, String> {
        sddl(path, DACL_SECURITY_INFORMATION)
    }

    /// The owner and the list of what is at `path` as Windows writes them
    /// (SDDL), for the tests.
    #[cfg(test)]
    pub fn owner_and_dacl_sddl(path: &Path) -> Result<String, String> {
        sddl(path, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)
    }

    /// The parts `what` of the security descriptor at `path` as SDDL.
    #[cfg(test)]
    fn sddl(path: &Path, what: u32) -> Result<String, String> {
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        };
        let name = wide(path.as_os_str());
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `name` is NUL-terminated; `sd` is Windows' and freed below.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                what,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return Err(format!("Windows error {rc}"));
        }
        let mut text = null_mut();
        // SAFETY: `sd` is Windows'; `text` is allocated by Windows and read
        // up to its NUL before it is freed.
        unsafe {
            let ok =
                ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, what, &mut text, null_mut())
                    != 0;
            let s = if ok && !text.is_null() {
                let len = (0..).take_while(|&i| *text.add(i) != 0).count();
                Ok(String::from_utf16_lossy(std::slice::from_raw_parts(text, len)))
            } else {
                Err(format!("Windows error {}", last_error()))
            };
            LocalFree(text.cast());
            LocalFree(sd);
            s
        }
    }
}

/// The owner and the list at `path` as SDDL, read through Windows' own
/// calls (no PowerShell, whose modules a parent pwsh can break), for the
/// tests of `crate::service`.
#[cfg(test)]
pub fn owner_and_list_sddl(path: &Path) -> String {
    sys::owner_and_dacl_sddl(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Gives `path` the list of `sddl` as its own, for the tests of
/// `crate::service`: icacls can't name a service's SID where that service
/// isn't installed (Windows error 1332), as on the CI runners.
#[cfg(test)]
pub fn set_list_for_tests(path: &Path, sddl: &str) -> std::io::Result<()> {
    sys::set_list(path, sddl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    const A: &str = "0.1.0-rc.14";
    const B: &str = "0.1.0-rc.15";
    const NAME: &str = "6529-Validator-Setup-0.1.0-x64.exe";

    /// A folder in the temporary folder, removed at the end of the test,
    /// even one that fails.
    struct Temp(PathBuf);

    impl Temp {
        fn new(name: &str) -> Temp {
            let d = std::env::temp_dir().join(format!("validator-updater-win-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            if sys::system() {
                // An administrator's temporary folder is open to that
                // account, so a folder made the usual way there fails the
                // updater's checks, as the tests expect. SYSTEM's is
                // SYSTEM's and the administrators' alone, where such a
                // folder passes: as SYSTEM the test folder is open to
                // every signed-in account instead. Any of them may change
                // it while the test runs, which is fine on a test box and
                // never happens outside the tests.
                sys::make_dir(&d, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;AU)").unwrap();
            } else {
                std::fs::create_dir_all(&d).unwrap();
            }
            Temp(d)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for Temp {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    fn file_of(bytes: &[u8]) -> UpdateFile {
        UpdateFile { name: NAME.into(), size: bytes.len() as u64, sha256: releases::hex(&sha2::Sha256::digest(bytes)) }
    }

    fn record(version: &str, file: &UpdateFile) -> Previous {
        Previous { format: READY_FORMAT, version: version.into(), file: file.clone() }
    }

    /// An installer and its record in a kept folder, as the updater keeps
    /// one: [`KEPT`] and the folder in it made as the updater makes them.
    fn put(folder: &Path, version: &str, bytes: &[u8]) {
        put_named(folder, version, &file_of(bytes), bytes);
    }

    /// [`put`], of `file` (its name, size and SHA-256) with `bytes`.
    fn put_named(folder: &Path, version: &str, file: &UpdateFile, bytes: &[u8]) {
        make_private_dir(folder.parent().unwrap()).unwrap();
        make_private_dir(folder).unwrap();
        std::fs::write(folder.join(&file.name), bytes).unwrap();
        std::fs::write(folder.join(RECORD), serde_json::to_vec(&record(version, file)).unwrap()).unwrap();
    }

    /// The validator's download: `run\update\way-back.json`, and the file in
    /// `run\update\way-back\`.
    fn put_node(data: &Path, version: &str, bytes: &[u8]) {
        let run = install::dir(data);
        std::fs::create_dir_all(run.join(WAY_BACK_DIR)).unwrap();
        std::fs::write(run.join(WAY_BACK_DIR).join(NAME), bytes).unwrap();
        std::fs::write(run.join(WAY_BACK_FILE), serde_json::to_vec(&record(version, &file_of(bytes))).unwrap())
            .unwrap();
    }

    fn ok(_: &Path) -> Result<(), String> {
        Ok(())
    }

    fn back_record(own: &Path) -> Option<Previous> {
        read_record(&own.join(KEPT).join(BACK).join(RECORD))
    }

    /// 6529's list naming `releases`, each with its one installer.
    fn feed(releases: &[(&str, &UpdateFile)]) -> releases::Feed {
        let releases: Vec<serde_json::Value> = releases
            .iter()
            .map(|(v, f)| {
                serde_json::json!({
                    "version": v, "channel": "test", "date": "2026-11-08", "commit": "0".repeat(40),
                    "software_id": format!("0x{}", "1".repeat(64)), "notes": "x",
                    "files": [{ "name": f.name, "size": f.size, "sha256": f.sha256 }],
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "format": 1, "sequence": 1, "published": "2026-11-08T00:00:00Z", "releases": releases,
        }))
        .unwrap()
    }

    /// The updater with a Setup.exe that ends with each of `ends` in turn,
    /// whose signature is 6529's, and the arguments each run was given.
    fn with_setup(ends: Vec<Result<u32, String>>) -> (Windows, Rc<RefCell<Vec<String>>>) {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let seen = calls.clone();
        let ends = RefCell::new(VecDeque::from(ends));
        let run: Runner = Box::new(move |_, args, _| {
            seen.borrow_mut().push(args.to_string());
            ends.borrow_mut().pop_front().expect("a run nobody expected")
        });
        let w = Windows {
            release_trust: recovery_trust(),
            program: PathBuf::new(),
            dir: None,
            data: None,
            as_system: || true,
            no_ui: false,
            held: RefCell::new(Vec::new()),
            from_record: false,
            resumed: RefCell::new(None),
            back_note: RefCell::new(None),
            run,
            signer: |_| Ok(SIGNER.into()),
            wait: Duration::ZERO,
            apps: Box::new(|_| Vec::new()),
            open_app: Box::new(|_, _| panic!("no app was open")),
            data_check: |_| Ok(()),
            start_service: Box::new(|| Ok(ServiceCheck::Running)),
            stop_service: Box::new(|| Ok(())),
            service_ended: Box::new(|| Ok(None)),
            stop_wait: SERVICE_STOP_WAIT,
            stop_poll: Duration::ZERO,
            restore_running: Box::new(|| false),
            restore_poll: Duration::ZERO,
            back_budget: Duration::from_secs(3600),
            // Only a way back across a version drop reads them.
            products: Box::new(|| panic!("Windows Installer's list read outside a version drop")),
            bundles: Box::new(|| panic!("Installed apps read outside a version drop")),
            product_version: |_| None,
            installed_for: Box::new(|| None),
            put_installed_for: Box::new(|_| panic!("the user recorded outside a version drop")),
            held_files: Box::new(|| None),
            release_program: |_| true,
            service_missing: || false,
            boot: || 1_000,
            clock: Box::new(unix_now),
            pending: |_| false,
            installing: || false,
            folder_refusal: |_| None,
            dont_reparse: || true,
        };
        (w, calls)
    }

    /// After Setup.exe ran and didn't install, the .msi has put the release
    /// before back; a passing failure is checked only at its last try, so
    /// the updater starts that release's service now when it is stopped,
    /// unless the holder's Stop is on file, as Linux's updater does after
    /// dpkg backs out. Nothing is started after an install, after another
    /// installation kept Setup.exe from running, or when it couldn't start.
    #[test]
    fn after_a_failed_run_the_service_of_the_release_before_runs() {
        let (own, data) = (Temp::new("svc-own"), Temp::new("svc-data"));
        let (b, data_dir) = (file_of(b"installer of B"), node_api::DataDir::new(&*data));
        let list = feed(&[(B, &b)]);
        let log = Log::new(Some(&own));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        make_private_dir(&own.join(WORK)).unwrap();
        let copy = own.join(WORK).join(NAME);
        std::fs::write(&copy, b"installer of B").unwrap();
        let started = Rc::new(std::cell::Cell::new(0));
        let with = |end: Result<u32, String>, found: Result<ServiceCheck, String>| {
            let (mut w, _) = with_setup(vec![end]);
            let n = started.clone();
            w.start_service = Box::new(move || {
                n.set(n.get() + 1);
                found.clone()
            });
            w
        };
        // A passing failure, and a failure: the stopped service is started.
        for code in [1603, 112, 1638, 1602] {
            started.set(0);
            let w = with(Ok(code), Ok(ServiceCheck::Started));
            assert_eq!(w.install_file(&ctx, &copy, A, B), setup_end(code));
            assert_eq!(started.get(), 1, "{code}");
        }
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains(&format!("{A}'s service was stopped after the installer, so it is started")), "{text}");
        // Running already, or it can't be started: said, and the try goes on.
        let w = with(Ok(1603), Ok(ServiceCheck::Running));
        assert!(matches!(w.install_file(&ctx, &copy, A, B), Installed::RetryAfterRun(_)));
        let w = with(Ok(1603), Err("Windows error 1072".into()));
        assert!(matches!(w.install_file(&ctx, &copy, A, B), Installed::RetryAfterRun(_)));
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains(&format!("{A}'s service runs")), "{text}");
        assert!(text.contains(&format!("{A}'s service couldn't be started (Windows error 1072)")), "{text}");
        // Installed, restarting, another installation, Setup.exe not started:
        // nothing to look at.
        started.set(0);
        for end in [Ok(0), Ok(3010), Ok(1618), Err("Windows error 2".to_string())] {
            let w = with(end, Ok(ServiceCheck::Started));
            let _ = w.install_file(&ctx, &copy, A, B);
        }
        assert_eq!(started.get(), 0);
        // The holder's Stop on file: the service stays stopped.
        std::fs::write(data.join(node_api::sm::intent::STOPPED_FILE), b"").unwrap();
        let w = with(Ok(1603), Ok(ServiceCheck::Started));
        assert!(matches!(w.install_file(&ctx, &copy, A, B), Installed::RetryAfterRun(_)));
        assert_eq!(started.get(), 0);
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("the validator stays stopped, as the holder left it"), "{text}");
        // A Stop that can't be read (here, a path Windows can't name) counts
        // as one: the service is left as it is.
        let unreadable = node_api::DataDir::new(data.join("data\0folder"));
        let w = with(Ok(1603), Ok(ServiceCheck::Started));
        w.service_after_backing_out(&Ctx { data: &unreadable, ..ctx }, A);
        assert_eq!(started.get(), 0);
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(
            text.contains("the holder's Stop can't be read, so the validator's service is left as it is"),
            "{text}"
        );
    }

    /// After a failed install too, the updater starts the service only once
    /// the rollback's restore-service.ps1 is done, giving it a moment to
    /// start, as the way back does.
    #[test]
    fn after_a_failed_install_the_restore_script_ends_before_the_service_starts() {
        let (own, data) = (Temp::new("fwd-rs-own"), Temp::new("fwd-rs-data"));
        let (b, data_dir) = (file_of(b"installer of B"), node_api::DataDir::new(&*data));
        let list = feed(&[(B, &b)]);
        let log = Log::new(Some(&own));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        make_private_dir(&own.join(WORK)).unwrap();
        let copy = own.join(WORK).join(NAME);
        std::fs::write(&copy, b"installer of B").unwrap();
        let (mut w, _) = with_setup(vec![Ok(1603)]);
        let seen = Rc::new(RefCell::new(Vec::<&str>::new()));
        let running = RefCell::new(VecDeque::from([false, true, false]));
        let s = seen.clone();
        w.restore_running = Box::new(move || {
            let r = running.borrow_mut().pop_front().unwrap_or(false);
            s.borrow_mut().push(if r { "script runs" } else { "no script" });
            r
        });
        let s = seen.clone();
        w.start_service = Box::new(move || {
            s.borrow_mut().push("start");
            Ok(ServiceCheck::Started)
        });
        assert!(matches!(w.install_file(&ctx, &copy, A, B), Installed::RetryAfterRun(_)));
        assert_eq!(*seen.borrow(), ["no script", "script runs", "no script", "start"]);
    }

    #[test]
    fn exit_codes_read_as_burn_gives_them() {
        assert_eq!(setup_end(0), Installed::Done);
        for c in [3010, 0x8007_0BC2, 1641, 0x8007_0669] {
            assert_eq!(setup_end(c), Installed::Restart, "{c:#x}");
        }
        for c in [1618, 0x8007_0652] {
            assert_eq!(setup_end(c), Installed::Later("another installation was running".into()), "{c:#x}");
        }
        for c in [1602, 0x8007_0642, 1223, 0x8007_04C7] {
            assert_eq!(setup_end(c), Installed::Retry("the installer was stopped before it finished".into()), "{c:#x}");
        }
        // 1603: the .msi failed and put the release before back; tried
        // again (a_passing_installer_failure_is_tried_again_...).
        assert_eq!(setup_end(1603), Installed::RetryAfterRun("the installer stopped with code 1603".into()));
        assert_eq!(setup_end(0x8007_0643), setup_end(1603));
        // A loaded computer's passing causes: out of memory (8, 14), too
        // few system resources (1450), Windows shutting down (1115), and
        // timeouts (1053, 1460); tried again too, as Win32 codes or as Burn
        // gives them.
        for c in [8, 14, 1450, 1115, 1053, 1460] {
            assert_eq!(setup_end(c), Installed::RetryAfterRun(format!("the installer stopped with code {c}")), "{c}");
            assert_eq!(setup_end(0x8007_0000 | c), setup_end(c), "{c}");
        }
        assert_eq!(setup_end(1638), Installed::Failed("the installer stopped with code 1638".into()));
        assert_eq!(setup_end(0x8000_4005), Installed::Failed("the installer stopped with code 0x80004005".into()));
        assert_eq!(setup_end(0x8007_0000), Installed::Failed("the installer stopped with code 0x80070000".into()));
        // An exit by a crash, as Rust gives it.
        assert_eq!(setup_end(-1i32 as u32), Installed::Failed("the installer stopped with code 0xFFFFFFFF".into()));
        assert_eq!(setup_end(7), Installed::Failed("the installer stopped with code 7".into()));
        // The line the page shows after the last try reads whole.
        let Installed::RetryAfterRun(why) = setup_end(1603) else { unreachable!() };
        assert_eq!(
            node_api::sm::auto::failed_line(A, B, &why),
            "0.1.0-rc.15 couldn't be installed: the installer stopped with code 1603. This validator still runs \
             0.1.0-rc.14, and installs the next release by itself."
        );
    }

    /// A Setup.exe code that can come from a passing cause is tried again at
    /// the next runs, as Linux's full disk is, and refused only at the last
    /// try, once the release before is checked; a code that says this
    /// package can't install here is refused at the first.
    #[test]
    fn a_passing_installer_failure_is_tried_again_before_the_release_is_refused() {
        use node_api::sm::auto::{step, Event, Phase, State, Why, MAX_TRIES};
        let installing = |s: &State| State {
            phase: Phase::Installing { from: A.into(), to: B.into(), sha256: "b".repeat(64), at: 0 },
            ..s.clone()
        };
        let ends = |code: u32| Event::Installed { now: 1, result: setup_end(code), stopped: false, installed: None };
        for code in [
            1603,
            0x8007_0643,
            1601,
            112,
            0x8007_0070,
            39,
            0x8007_0027,
            1622,
            1632,
            32,
            0x8007_0020,
            1619,
            5,
            8,
            14,
            1450,
            1115,
            1053,
            1460,
            0x8007_05AA,
        ] {
            let mut s = State::default();
            for i in 1..=MAX_TRIES {
                s = step(&installing(&s), ends(code)).0;
                if i < MAX_TRIES {
                    assert_eq!(s.tries, Some((B.into(), i)), "{code:#x}, try {i}");
                    assert_eq!((&s.phase, &s.refused), (&Phase::Idle, &None), "{code:#x}, try {i}");
                } else {
                    // Setup.exe ran, so the release before must answer first.
                    assert!(matches!(s.phase, Phase::Checking { .. }), "{code:#x}: {:?}", s.phase);
                    assert_eq!(s.refused.as_ref().map(|r| (r.version.as_str(), r.why)), Some((B, Why::Failed)));
                    assert_eq!(s.tries, None);
                }
            }
        }
        // Another version installed, a package Windows can't open, one for
        // another platform, a bad command line, a crash: refused at once.
        for code in [1638, 1620, 1633, 1639, 0x8000_4005, 0xC000_0005, 7] {
            let s = step(&installing(&State::default()), ends(code)).0;
            assert_eq!(s.refused.as_ref().map(|r| (r.version.as_str(), r.why)), Some((B, Why::Failed)), "{code:#x}");
            assert_eq!(s.tries, None, "{code:#x}");
        }
        // A full disk reads as the copy's own full disk does.
        assert_eq!(setup_end(112), Installed::RetryAfterRun(super::super::DISK_FULL.into()));
        assert_eq!(setup_end(1603), Installed::RetryAfterRun("the installer stopped with code 1603".into()));
    }

    #[test]
    fn setup_runs_quietly_with_its_log_in_the_updaters_folder() {
        let own = Path::new(r"C:\ProgramData\6529-validator-updater");
        let log = setup_log(own, B);
        assert_eq!(log, Path::new(r"C:\ProgramData\6529-validator-updater\setup-0.1.0-rc.15.log"));
        assert_eq!(
            setup_args(&log),
            r#"/quiet /norestart /log "C:\ProgramData\6529-validator-updater\setup-0.1.0-rc.15.log""#
        );
        // A path with spaces stays one argument.
        let spaced = setup_log(Path::new(r"D:\Program Data\updater"), A);
        assert_eq!(setup_args(&spaced), r#"/quiet /norestart /log "D:\Program Data\updater\setup-0.1.0-rc.14.log""#);
        // A version that isn't a plain name never makes a path.
        assert_eq!(setup_log(own, r"..\..\x"), own.join("setup.log"));
    }

    #[test]
    fn only_the_newest_setup_logs_stay() {
        let own = Temp::new("logs");
        let t0 = std::time::SystemTime::now() - Duration::from_secs(10_000);
        for i in 0..25u64 {
            let f = std::fs::File::create(own.join(format!("setup-0.1.0-rc.{i}.log"))).unwrap();
            f.set_modified(t0 + Duration::from_secs(i * 10)).unwrap();
        }
        std::fs::write(own.join("updater.log"), b"x").unwrap();
        prune_setup_logs(&own, 20);
        let mut left: Vec<String> =
            std::fs::read_dir(&*own).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert_eq!(left.len(), 21, "{left:?}");
        assert!(left.contains(&"updater.log".to_string()));
        assert!(
            left.contains(&"setup-0.1.0-rc.24.log".to_string()) && left.contains(&"setup-0.1.0-rc.5.log".to_string())
        );
        assert!(!left.contains(&"setup-0.1.0-rc.4.log".to_string()), "{left:?}");
    }

    #[test]
    fn only_the_msis_program_updates_by_itself() {
        let msi =
            r#""C:\Program Files\6529 Validator\validator.exe" service run --data-dir "C:\ProgramData\6529-validator""#;
        assert_eq!(msi_program(msi), Some(PathBuf::from(r"C:\Program Files\6529 Validator\validator.exe")));
        // Another drive or a translated Program Files: the folder's name and
        // the program's are what count.
        assert!(msi_program(r#""E:\Programme\6529 Validator\validator.exe" service run"#).is_some());
        assert_eq!(msi_program(r#""C:\tools\validator.exe" service run --data-dir C:\v"#), None);
        assert_eq!(msi_program(""), None);
    }

    #[test]
    fn the_service_control_manager_names_a_services_program() {
        assert_eq!(service_command_line("rc14-no-such-service"), Ok(None), "1060: no such service");
        // The RPC service is on every Windows and can't be removed.
        let rpc = service_command_line("RpcSs").unwrap().expect("RpcSs is a service on every Windows");
        assert!(rpc.to_ascii_lowercase().contains("svchost.exe"), "{rpc}");
        assert_eq!(msi_program(&rpc), None);
    }

    #[test]
    fn the_way_back_is_tried_in_order_and_only_as_the_list_gives_it() {
        let a = file_of(b"installer of A");
        let other = file_of(b"another file");
        let ra = record(A, &a);
        let order = |i: Option<&Previous>, b: Option<&Previous>, n: Option<&Previous>| way_back_order(A, &a, i, b, n);
        assert_eq!(order(Some(&ra), Some(&ra), Some(&ra)), vec![Source::Installed, Source::Back, Source::Node]);
        assert_eq!(order(None, None, Some(&ra)), vec![Source::Node]);
        assert_eq!(order(None, Some(&ra), None), vec![Source::Back]);
        // Another release, or the release with another file, is no way back.
        assert_eq!(order(Some(&record(B, &a)), None, Some(&ra)), vec![Source::Node]);
        assert_eq!(order(Some(&record(A, &other)), None, None), vec![]);
        let renamed = UpdateFile { name: "6529-Validator-Setup-0.1.0-rc.14-x64.exe".into(), ..a.clone() };
        assert_eq!(order(None, None, Some(&record(A, &renamed))), vec![]);
        assert_eq!(order(None, None, None), vec![]);
    }

    #[test]
    fn the_validators_download_becomes_the_way_back_on_the_first_update() {
        let (own, data) = (Temp::new("first-own"), Temp::new("first-data"));
        let log = Log::new(None);
        let a = file_of(b"installer of A");
        let none = keep_back(&own, &data, A, &a, &ok, &log).unwrap_err();
        assert_eq!(
            none,
            "no installer of 0.1.0-rc.14 is kept on this computer, and the validator hasn't downloaded it"
        );
        put_node(&data, A, b"installer of A");
        assert_eq!(keep_back(&own, &data, A, &a, &ok, &log), Ok(Source::Node));
        assert_eq!(back_record(&own), Some(record(A, &a)));
        assert_eq!(std::fs::read(own.join(KEPT).join(BACK).join(NAME)).unwrap(), b"installer of A");
        assert_eq!(kept_back(&own, A, Some(&a)), Ok((own.join(KEPT).join(BACK).join(NAME), a.clone())));
        assert!(!own.join(KEPT).join("back.new").exists());
    }

    #[test]
    fn a_way_back_that_fails_its_checks_is_never_kept() {
        let (own, data) = (Temp::new("checks-own"), Temp::new("checks-data"));
        let log = Log::new(None);
        let a = file_of(b"installer of A");
        let node_file = install::dir(&data).join(WAY_BACK_DIR).join(NAME);
        // The validator's record names the list's file, but its bytes differ.
        put_node(&data, A, b"installer of A");
        std::fs::write(&node_file, b"installer of X").unwrap();
        let e = keep_back(&own, &data, A, &a, &ok, &log).unwrap_err();
        assert_eq!(e, "the download doesn't match 6529's release list");
        // Or its size: it isn't even copied.
        std::fs::write(&node_file, vec![0u8; 1 << 16]).unwrap();
        let e = keep_back(&own, &data, A, &a, &ok, &log).unwrap_err();
        assert_eq!(e, "it has 65536 bytes, not the 14 that 6529's release list gives");
        assert_eq!(back_record(&own), None);
        // The right bytes, but not 6529's signature.
        put_node(&data, A, b"installer of A");
        let unsigned = |_: &Path| -> Result<(), String> { Err("the installer has no signature".into()) };
        assert_eq!(keep_back(&own, &data, A, &a, &unsigned, &log).unwrap_err(), "the installer has no signature");
        assert_eq!(back_record(&own), None);
        assert!(!own.join(KEPT).join("back.new").exists());
    }

    #[test]
    fn the_installer_the_updater_ran_is_the_next_way_back() {
        let (own, data, work) = (Temp::new("next-own"), Temp::new("next-data"), Temp::new("next-work"));
        let log = Log::new(None);
        let (a, b) = (file_of(b"installer of A"), file_of(b"installer of B"));
        // A to B: A's way back from the validator's download, then B installed and kept.
        put_node(&data, A, b"installer of A");
        assert_eq!(keep_back(&own, &data, A, &a, &ok, &log), Ok(Source::Node));
        std::fs::write(work.join(NAME), b"installer of B").unwrap();
        keep_installed(&own, &work.join(NAME), B, &b).unwrap();
        // B to C, with the validator's download gone: B's own installer is kept.
        std::fs::remove_dir_all(install::dir(&data)).unwrap();
        assert_eq!(keep_back(&own, &data, B, &b, &ok, &log), Ok(Source::Installed));
        assert_eq!(back_record(&own), Some(record(B, &b)));
        assert_eq!(
            kept_back(&own, A, None).unwrap_err(),
            "the installer kept on this computer is for 0.1.0-rc.15, not 0.1.0-rc.14"
        );
        // A copy kept with a byte changed is skipped for the next source.
        std::fs::write(own.join(KEPT).join(INSTALLED).join(NAME), b"installer of b").unwrap();
        assert_eq!(keep_back(&own, &data, B, &b, &ok, &log), Ok(Source::Back));
    }

    #[test]
    fn after_a_way_back_the_release_running_again_keeps_its_installer() {
        let (own, data) = (Temp::new("again-own"), Temp::new("again-data"));
        let a = file_of(b"installer of A");
        // B went back to A: back\ holds A, installed\ holds B.
        put(&own.join(KEPT).join(BACK), A, b"installer of A");
        put(&own.join(KEPT).join(INSTALLED), B, b"installer of B");
        assert_eq!(keep_back(&own, &data, A, &a, &ok, &Log::new(None)), Ok(Source::Back));
        assert_eq!(back_record(&own), Some(record(A, &a)));
        assert!(!own.join(KEPT).join("back.old").exists());
    }

    #[test]
    fn going_back_takes_only_the_installer_kept_for_that_release() {
        let own = Temp::new("kept");
        let a = file_of(b"installer of A");
        assert_eq!(kept_back(&own, A, Some(&a)).unwrap_err(), "no installer of 0.1.0-rc.14 is kept on this computer");
        put(&own.join(KEPT).join(BACK), A, b"installer of A");
        assert_eq!(kept_back(&own, A, Some(&a)), Ok((own.join(KEPT).join(BACK).join(NAME), a.clone())));
        // The list no longer names it: the record alone is not enough.
        assert!(kept_back(&own, A, None).is_err());
        let other = file_of(b"another file");
        assert_eq!(
            kept_back(&own, A, Some(&other)).unwrap_err(),
            "the installer of 0.1.0-rc.14 kept on this computer isn't the one 6529's release list names"
        );
        // The record reads as the validator's way-back.json does.
        let text = std::fs::read_to_string(own.join(KEPT).join(BACK).join(RECORD)).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            (v["format"].as_u64(), v["version"].as_str(), v["file"]["name"].as_str()),
            (Some(1), Some(A), Some(NAME))
        );
    }

    /// The whole install through the system: the way back from the validator's download,
    /// Setup.exe run quietly, the installer kept for the next update.
    #[test]
    fn an_install_runs_quietly_and_keeps_its_installer() {
        let (own, data, other) = (Temp::new("install-own"), Temp::new("install-data"), Temp::new("install-other"));
        let (a, b) = (file_of(b"installer of A"), file_of(b"installer of B"));
        let list = feed(&[(B, &b), (A, &a)]);
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(None));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        // The updater's copy, in work\ as the shell makes it.
        make_private_dir(&own.join(WORK)).unwrap();
        let copy = own.join(WORK).join(NAME);
        std::fs::write(&copy, b"installer of B").unwrap();
        // A copy in a folder another account could open never runs (needs
        // an administrator's rights to tell: the updater's folders are
        // made so only then).
        if sys::admin_or_system() {
            std::fs::write(other.join(NAME), b"installer of B").unwrap();
            let (w, calls) = with_setup(vec![]);
            assert_eq!(
                w.install_file(&ctx, &other.join(NAME), A, B),
                Installed::Retry("the folder of the updater's copy of the installer failed its check".into())
            );
            assert!(calls.borrow().is_empty(), "Setup.exe never runs");
        }
        put_node(&data, A, b"installer of A");
        let (w, calls) = with_setup(vec![Ok(0)]);
        w.keep_way_back(&ctx, A).unwrap();
        assert_eq!(w.install_file(&ctx, &copy, A, B), Installed::Done);
        let log_path = own.join("setup-0.1.0-rc.15.log");
        assert_eq!(*calls.borrow(), vec![format!("/quiet /norestart /log \"{}\"", log_path.display())]);
        assert_eq!(read_record(&own.join(KEPT).join(INSTALLED).join(RECORD)), Some(record(B, &b)));
        assert_eq!(back_record(&own), Some(record(A, &a)));
        // 3010 keeps it too; another installation running or a failure
        // keeps nothing; an installer that can't start is tried again.
        for (end, kept) in
            [(Ok(3010), true), (Ok(1618), false), (Ok(1603), false), (Err("Windows error 2".to_string()), false)]
        {
            let _ = std::fs::remove_dir_all(own.join(KEPT).join(INSTALLED));
            let (w, _) = with_setup(vec![end.clone()]);
            let got = w.install_file(&ctx, &copy, A, B);
            assert_eq!(own.join(KEPT).join(INSTALLED).join(RECORD).exists(), kept, "{end:?}: {got:?}");
            if end.is_err() {
                assert_eq!(got, Installed::Retry("the installer couldn't start (Windows error 2)".into()));
            }
        }
        // Another installation, then the holder's own install by hand before
        // the next try: Setup.exe doesn't run again (rc.14 review).
        let (w, calls) = with_setup(vec![Ok(1618), Ok(0)]);
        let seen = calls.clone();
        let hand = Ctx { still: &|| seen.borrow().is_empty(), ..ctx };
        assert_eq!(w.install_file(&hand, &copy, A, B), Installed::Later("another installation was running".into()));
        assert_eq!(w.install_file(&hand, &copy, A, B), Installed::Later(node_api::sm::auto::BY_HAND.into()));
        assert_eq!(calls.borrow().len(), 1, "Setup.exe runs once: {:?}", calls.borrow());
        // Without the validator's download or a kept installer, no way back.
        let (w, _) = with_setup(vec![]);
        assert_eq!(
            w.keep_way_back(&ctx, "0.1.0-rc.13").unwrap_err(),
            "6529's release list names no installer of 0.1.0-rc.13"
        );
    }

    #[test]
    fn going_back_waits_for_a_passing_cause_and_gives_up_on_a_failure() {
        let (own, data, work) = (Temp::new("back-own"), Temp::new("back-data"), Temp::new("back-work"));
        let (a, b) = (file_of(b"installer of A"), file_of(b"installer of B"));
        let list = feed(&[(B, &b), (A, &a)]);
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(None));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        put(&own.join(KEPT).join(BACK), A, b"installer of A");
        std::fs::write(work.join(NAME), b"installer of B").unwrap();
        keep_installed(&own, &work.join(NAME), B, &b).unwrap();
        // Another installation (as Burn gives it), the installer stopped
        // once, then done at the third run; its own log.
        let (w, calls) = with_setup(vec![Ok(0x8007_0652), Ok(1602), Ok(0)]);
        assert_eq!(w.roll_back(&ctx, A), Ok(()));
        assert_eq!(calls.borrow().len(), 3);
        assert!(calls.borrow()[0].ends_with(r#"setup-back-0.1.0-rc.14.log""#), "{:?}", calls.borrow());
        // 3010: back once Windows restarts.
        assert_eq!(with_setup(vec![Ok(3010)]).0.roll_back(&ctx, A), Err(node_api::sm::auto::RESTART_TO_GO_BACK.into()));
        // Another installation, then the holder's own install by hand
        // between the tries: never gone back over (rc.14 review).
        let (w, calls) = with_setup(vec![Ok(1618), Ok(0)]);
        let seen = calls.clone();
        let hand = Ctx { still: &|| seen.borrow().is_empty(), ..ctx };
        assert_eq!(w.roll_back(&hand, A).unwrap_err(), node_api::sm::auto::BY_HAND);
        assert_eq!(calls.borrow().len(), 1, "Setup.exe runs once: {:?}", calls.borrow());
        // The holder's install, ended at the last try, or behind a
        // failure: said as such (rc.14 review).
        let (w, calls) = with_setup(vec![Ok(1618); 10]);
        let seen = calls.clone();
        let hand = Ctx { still: &|| seen.borrow().len() < 10, ..ctx };
        assert_eq!(w.roll_back(&hand, A).unwrap_err(), node_api::sm::auto::BY_HAND);
        assert_eq!(calls.borrow().len(), 10);
        let (w, calls) = with_setup(vec![Ok(1603)]);
        let seen = calls.clone();
        let hand = Ctx { still: &|| seen.borrow().is_empty(), ..ctx };
        assert_eq!(w.roll_back(&hand, A).unwrap_err(), node_api::sm::auto::BY_HAND);
        // The same release installed again by hand during the wait: the
        // program is a new file, and the way back doesn't run again.
        let (mut w, calls) = with_setup(vec![Ok(1618), Ok(0)]);
        w.program = work.join("validator.exe");
        std::fs::write(&w.program, b"the validator of B").unwrap();
        let (asked, program) = (std::cell::Cell::new(0), w.program.clone());
        let again = || {
            asked.set(asked.get() + 1);
            if asked.get() == 3 {
                std::fs::write(&program, b"the validator of B, installed again").unwrap();
            }
            true
        };
        let hand = Ctx { still: &again, ..ctx };
        assert_eq!(w.roll_back(&hand, A).unwrap_err(), node_api::sm::auto::BY_HAND);
        assert_eq!(calls.borrow().len(), 1, "{:?}", calls.borrow());
        // Another installation: Setup.exe started nothing, so it waits a
        // minute and runs again, up to 10 runs. Only runs that started the
        // .msi and backed out count toward the 3 below.
        let (w, calls) = with_setup(vec![Ok(1618); 10]);
        assert_eq!(w.roll_back(&ctx, A).unwrap_err(), "another installation was running");
        assert_eq!(calls.borrow().len(), 10);
        let mixed = vec![Ok(1618), Ok(1603), Ok(1618), Ok(1618), Ok(1603), Ok(0x8007_0652), Ok(1603)];
        let (w, calls) = with_setup(mixed);
        assert_eq!(w.roll_back(&ctx, A).unwrap_err(), "the installer stopped with code 1603");
        assert_eq!(calls.borrow().len(), 7, "three backed out, four kept out");
        let (w, calls) = with_setup(vec![Ok(1603), Ok(1618), Ok(1618), Ok(1603), Ok(0)]);
        assert_eq!(w.roll_back(&ctx, A), Ok(()));
        assert_eq!(calls.borrow().len(), 5);
        // A code a passing cause gives waits a minute and runs again, up to
        // the limit: going back is the safety path. A full disk doesn't,
        // since a minute won't free it.
        let (w, calls) = with_setup(vec![Ok(1603), Ok(0x8007_0020), Ok(0)]);
        assert_eq!(w.roll_back(&ctx, A), Ok(()));
        assert_eq!(calls.borrow().len(), 3);
        let (w, calls) = with_setup(vec![Ok(1603); 3]);
        assert_eq!(w.roll_back(&ctx, A).unwrap_err(), "the installer stopped with code 1603");
        assert_eq!(calls.borrow().len(), 3);
        let (w, calls) = with_setup(vec![Ok(112)]);
        assert_eq!(w.roll_back(&ctx, A).unwrap_err(), super::super::DISK_FULL);
        assert_eq!(calls.borrow().len(), 1);
        // A failure, or an installer that can't start, isn't run again.
        let (w, calls) = with_setup(vec![Ok(1638)]);
        assert_eq!(w.roll_back(&ctx, A).unwrap_err(), "the installer stopped with code 1638");
        assert_eq!(calls.borrow().len(), 1);
        let (w, _) = with_setup(vec![Err("Windows error 5".into())]);
        assert_eq!(w.roll_back(&ctx, A).unwrap_err(), "the installer couldn't start (Windows error 5)");
        // Nothing kept for that release, or a kept file that changed.
        let (w, _) = with_setup(vec![]);
        assert_eq!(
            w.roll_back(&ctx, "0.1.0-rc.13").unwrap_err(),
            "the installer kept on this computer is for 0.1.0-rc.14, not 0.1.0-rc.13"
        );
        std::fs::write(own.join(KEPT).join(BACK).join(NAME), b"installer of a").unwrap();
        assert_eq!(
            w.roll_back(&ctx, A).unwrap_err(),
            "the installer of 0.1.0-rc.14 kept on this computer is damaged or missing"
        );
    }

    /// A way back's setup for the tests below: the kept installer of A,
    /// over B, and a log in the updater's folder.
    fn way_back_setup(name: &str) -> (Temp, Temp, Temp, UpdateFile, UpdateFile) {
        let (own, data, work) =
            (Temp::new(&format!("{name}-own")), Temp::new(&format!("{name}-data")), Temp::new(&format!("{name}-work")));
        let (a, b) = (file_of(b"installer of A"), file_of(b"installer of B"));
        put(&own.join(KEPT).join(BACK), A, b"installer of A");
        std::fs::write(work.join(NAME), b"installer of B").unwrap();
        keep_installed(&own, &work.join(NAME), B, &b).unwrap();
        (own, data, work, a, b)
    }

    /// What the fake look says still runs.
    const STILL: &str = "validator.exe (process 4242, session 1) still runs outside the service";

    /// The updater with a Setup.exe that ends with each of `ends`, whose
    /// stop, look at the service, Setup.exe and start each go into one
    /// list, in order. The service ends at the looks `ended` says (then at
    /// every look), and its stop fails with `stop` when given.
    fn recorded(
        ends: Vec<Result<u32, String>>,
        ended: Vec<bool>,
        stop: Option<String>,
    ) -> (Windows, Rc<RefCell<Vec<&'static str>>>) {
        let (mut w, _) = with_setup(vec![]);
        let seen = Rc::new(RefCell::new(Vec::new()));
        let (ends, ended) = (RefCell::new(VecDeque::from(ends)), RefCell::new(VecDeque::from(ended)));
        let s = seen.clone();
        w.run = Box::new(move |_, _, _| {
            s.borrow_mut().push("setup");
            ends.borrow_mut().pop_front().expect("a run nobody expected")
        });
        let s = seen.clone();
        w.stop_service = Box::new(move || {
            s.borrow_mut().push("stop");
            stop.clone().map_or(Ok(()), Err)
        });
        let s = seen.clone();
        w.service_ended = Box::new(move || {
            let e = ended.borrow_mut().pop_front().unwrap_or(true);
            s.borrow_mut().push(if e { "ended" } else { "still runs" });
            Ok((!e).then(|| STILL.to_string()))
        });
        let s = seen.clone();
        w.start_service = Box::new(move || {
            s.borrow_mut().push("start");
            Ok(ServiceCheck::Started)
        });
        (w.stop_wait, w.stop_poll) = (Duration::from_millis(30), Duration::from_millis(1));
        (w, seen)
    }

    #[test]
    fn a_release_must_still_be_allowed_when_setup_starts() {
        let (own, data, _work, a, b) = way_back_setup("last-look");
        let list = feed(&[(B, &b), (A, &a)]);
        let (data, log) = (node_api::DataDir::new(&*data), Log::new(None));
        let ctx = Ctx {
            data: &data,
            own: &own,
            feed: &list,
            log: &log,
            still: &|| true,
            check_launch: &|v| Err(format!("{v} was withdrawn")),
        };
        let (w, seen) = with_setup(vec![]);
        let copy = own.join(KEPT).join(INSTALLED).join(NAME);
        assert_eq!(w.install_file(&ctx, &copy, A, B), Installed::Later(format!("{B} was withdrawn")));
        assert!(seen.borrow().is_empty());

        // While the service stops for the second attempt, the list changes.
        let (w, seen) = recorded(vec![Ok(1618)], vec![], None);
        let check = |v: &str| {
            assert_eq!(v, A);
            if seen.borrow().iter().filter(|s| **s == "ended").count() == 2 {
                Err(format!("{v} was withdrawn"))
            } else {
                Ok(())
            }
        };
        let ctx = Ctx { check_launch: &check, ..ctx };
        assert_eq!(w.roll_back(&ctx, A), Err(format!("{A} was withdrawn")));
        assert_eq!(*seen.borrow(), ["stop", "ended", "setup", "start", "stop", "ended", "start"]);
    }

    /// The finding on a test box: the way back to 0.1.0-rc.14 failed at
    /// every run with 1601 while 0.1.0-rc.15's service ran. That release's
    /// .msi has Restart Manager on, which couldn't close the validator's
    /// programs, and Burn backed out. Stopped first, it went back in 7
    /// seconds. So before each run of the way back's installer, the
    /// updater stops the service through Windows, puts nothing on file, and
    /// waits until validator run and lyrebird have ended. Every run: a run
    /// that backed out has had its rollback start the service again.
    #[test]
    fn going_back_stops_the_service_before_each_run_of_the_installer() {
        let (own, data, _work, a, b) = way_back_setup("back-stop");
        let list = feed(&[(B, &b), (A, &a)]);
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let (w, seen) = recorded(vec![Ok(1601), Ok(0)], vec![false, true], None);
        assert_eq!(w.roll_back(&ctx, A), Ok(()));
        assert_eq!(
            *seen.borrow(),
            ["stop", "still runs", "ended", "setup", "start", "stop", "ended", "setup"],
            "stopped and ended before each run, started again between them"
        );
        // The stop puts no Stop of the holder's on file.
        assert_eq!(super::super::stopped_on_file(&data_dir), Some(false));
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        let stopping = format!(
            "the validator's service is stopped before the installer of {A} runs: an older release's installer can \
             fail while the validator runs"
        );
        assert_eq!(text.matches(&stopping).count(), 2, "{text}");
        assert_eq!(
            text.matches("the validator's service has stopped, and validator run and lyrebird have ended").count(),
            2,
            "{text}"
        );
        // The bound: the time Windows Installer gives a service it stops.
        assert_eq!(SERVICE_STOP_WAIT, Duration::from_secs(30));
        // What the real look counts: the install folder's validator.exe and
        // lyrebird.exe, whatever the case of their paths, named with its
        // process and session, so an administrator's own `validator run`
        // reads as what it is.
        let programs = [
            PathBuf::from(r"C:\Program Files\6529 Validator\validator.exe"),
            PathBuf::from(r"C:\Program Files\6529 Validator\lyrebird.exe"),
        ];
        let others = vec![
            (10, 0, PathBuf::from(r"C:\Program Files\6529 Validator Updater\validator-updater.exe")),
            (11, 1, PathBuf::from(r"C:\Program Files\6529 Validator\validator-app.exe")),
            (12, 1, PathBuf::from(r"D:\v\validator.exe")),
        ];
        assert_eq!(still_running(&others, &programs), None, "the updater, the app, another copy");
        let mut found = others.clone();
        found.push((1234, 1, PathBuf::from(r"C:\Program Files\6529 Validator\validator.exe")));
        assert_eq!(
            still_running(&found, &programs).as_deref(),
            Some("validator.exe (process 1234, session 1) still runs outside the service")
        );
        let bridge = [(77, 0, PathBuf::from(r"c:\program files\6529 validator\LYREBIRD.EXE"))];
        assert_eq!(
            still_running(&bridge, &programs).as_deref(),
            Some("LYREBIRD.EXE (process 77, session 0) still runs outside the service")
        );
    }

    /// After a run of the way back that didn't put the release back, the
    /// release it was leaving is still installed, and the updater starts its
    /// service again if Windows says it is stopped, unless the holder's
    /// Stop is on file: after a run that backed out (once restore-service.ps1
    /// is done), one another installation kept out, one whose installer
    /// couldn't start, and the last. Not after a way back that worked or
    /// that finishes at Windows' restart.
    #[test]
    fn going_back_starts_the_service_again_after_each_run_that_didnt_go_back() {
        let (own, data, _work, a, b) = way_back_setup("back-svc");
        let list = feed(&[(B, &b), (A, &a)]);
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let back = |ends: Vec<Result<u32, String>>| {
            let (w, seen) = recorded(ends, vec![], None);
            let end = w.roll_back(&ctx, A);
            let seen = seen.borrow();
            let count = |what: &str| seen.iter().filter(|s| **s == what).count();
            (end, count("setup"), count("start"))
        };
        let failed = |c: u32| Err(format!("the installer stopped with code {c}"));
        assert_eq!(back(vec![Ok(1603); 3]), (failed(1603), 3, 3), "after each run");
        assert_eq!(back(vec![Ok(1638)]), (failed(1638), 1, 1), "a failure, at once");
        assert_eq!(back(vec![Ok(112)]), (Err(super::super::DISK_FULL.into()), 1, 1), "a full disk");
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        // Named as the release installed now, never by a record, which an
        // install cut short can leave naming another release.
        assert!(text.contains("the installed release's service is started again"), "{text}");
        assert!(!text.contains(&format!("{B}'s service")), "{text}");
        assert_eq!(back(vec![Ok(1603), Ok(0)]), (Ok(()), 2, 1), "between the runs, not after it went back");
        assert_eq!(back(vec![Ok(3010)]), (Err(node_api::sm::auto::RESTART_TO_GO_BACK.into()), 1, 0));
        let not_run = Err("the installer couldn't start (Windows error 5)".into());
        assert_eq!(back(vec![Err("Windows error 5".into())]), (not_run, 1, 1), "Setup.exe never ran");
        let kept_out = Err("another installation was running".into());
        assert_eq!(back(vec![Ok(1618); 10]), (kept_out.clone(), 10, 10), "the .msi never ran");
        let mut ends = vec![Ok(1603)];
        ends.extend(vec![Ok(1618); 9]);
        assert_eq!(back(ends), (kept_out, 10, 10));
    }

    /// When the service hasn't stopped, or validator run or lyrebird still
    /// runs, [`SERVICE_STOP_WAIT`] after the stop, or the stop itself fails,
    /// the installer doesn't run that time. The service is started again,
    /// the log says so, and the run ends for a passing reason: the way
    /// back's runs and its 40 minutes decide, as for any other.
    #[test]
    fn going_back_skips_a_run_when_the_validator_doesnt_stop_in_time() {
        let (own, data, _work, a, b) = way_back_setup("back-slow");
        let list = feed(&[(B, &b), (A, &a)]);
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        // Never ends: no installer at any of the 10 runs, the service
        // started again after each.
        let (w, seen) = recorded(vec![], vec![false; 100_000], None);
        let end = w.roll_back(&ctx, A).unwrap_err();
        assert!(end.starts_with("the validator didn't stop within "), "{end}");
        assert!(end.ends_with(&format!(" seconds ({STILL})")), "it names what still runs: {end}");
        let count = |what: &str| seen.borrow().iter().filter(|s| **s == what).count();
        assert_eq!((count("setup"), count("stop"), count("start")), (0, 10, 10));
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains(&format!("{end}, so the installer of {A} doesn't run this time")), "{text}");
        assert!(text.contains(&format!("going back to {A} waits a minute: {end}")), "a passing reason: {text}");
        assert!(text.contains("the installed release's service is started again"), "{text}");
        // The words name the wait it had: the whole of it, as a stop is
        // sent only with that much of the way back's time left. Once less
        // is left, nothing is stopped, so a wait cut short never leaves the
        // service stopping as the way back ends.
        let (mut w, seen) = recorded(vec![], vec![false; 100_000], None);
        (w.stop_wait, w.back_budget) = (Duration::from_secs(2), Duration::from_secs(3));
        let no_time = format!("there's no time left to stop the validator before going back to {A} runs out of time");
        assert_eq!(w.roll_back(&ctx, A).unwrap_err(), no_time);
        assert_eq!(seen.borrow().iter().filter(|s| **s == "stop").count(), 1, "{:?}", seen.borrow());
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        let waited =
            format!("the validator didn't stop within 2 seconds ({STILL}), so the installer of {A} doesn't run");
        assert!(text.contains(&waited), "{text}");
        assert!(text.contains(&format!("{no_time}, so the installer of {A} doesn't run this time")), "{text}");
        let (mut w, seen) = recorded(vec![], vec![], None);
        (w.stop_wait, w.back_budget) = (SERVICE_STOP_WAIT, Duration::from_millis(30));
        assert_eq!(w.roll_back(&ctx, A).unwrap_err(), no_time);
        assert!(!seen.borrow().contains(&"stop"), "{:?}", seen.borrow());
        assert!(!seen.borrow().contains(&"setup"), "{:?}", seen.borrow());
        // Ended at the next run: that one runs the installer.
        let (mut w, seen) = recorded(vec![Ok(0)], vec![], None);
        let s = seen.clone();
        w.service_ended = Box::new(move || {
            let ended = s.borrow().iter().filter(|x| **x == "stop").count() >= 2;
            s.borrow_mut().push(if ended { "ended" } else { "still runs" });
            Ok((!ended).then(|| STILL.to_string()))
        });
        assert_eq!(w.roll_back(&ctx, A), Ok(()));
        let seen = seen.borrow();
        let first_setup = seen.iter().position(|s| *s == "setup").unwrap();
        assert_eq!(seen[first_setup - 2..], ["stop", "ended", "setup"], "{seen:?}");
        assert_eq!(seen.iter().filter(|s| **s == "start").count(), 1, "{seen:?}");
        // A stop that fails: the same.
        let (w, seen) = recorded(vec![], vec![], Some("Windows error 1051".into()));
        let end = w.roll_back(&ctx, A).unwrap_err();
        assert_eq!(end, "the validator's service couldn't be stopped (Windows error 1051)");
        let count = |what: &str| seen.borrow().iter().filter(|s| **s == what).count();
        assert_eq!((count("setup"), count("stop"), count("start")), (0, 10, 10));
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains(&format!("{end}, so the installer of {A} doesn't run this time")), "{text}");
    }

    /// A service still stopping (a stop the way back sent, whose wait gave
    /// up) is waited for and then started: taken for running, it would
    /// finish stopping and stay down until Windows restarts, with no Stop of
    /// the holder's on file. Starting or running is running; one that still
    /// stops after the wait is said, and not started.
    #[test]
    fn a_service_still_stopping_is_started_once_it_has_stopped() {
        use windows_service::service::ServiceState;
        let start_after = |states: Vec<ServiceState>, wait: Duration| {
            let seen = RefCell::new(Vec::new());
            let states = RefCell::new(VecDeque::from(states));
            let got = start_once_stopped(
                &mut || {
                    let s = states.borrow_mut().pop_front().unwrap_or(ServiceState::StopPending);
                    seen.borrow_mut().push(format!("{s:?}"));
                    Ok(s)
                },
                &mut || {
                    seen.borrow_mut().push("start".into());
                    Ok(ServiceCheck::Started)
                },
                wait,
                Duration::from_millis(1),
            );
            (got, seen.into_inner())
        };
        let pending = ServiceState::StopPending;
        let (got, seen) = start_after(vec![pending, pending, ServiceState::Stopped], Duration::from_secs(30));
        assert_eq!(got, Ok(ServiceCheck::Started));
        assert_eq!(seen, ["StopPending", "StopPending", "Stopped", "start"], "started once it has stopped");
        let (got, seen) = start_after(vec![], Duration::from_millis(20));
        assert_eq!(got, Err("it was still stopping after 0 seconds".into()));
        assert!(!seen.contains(&"start".to_string()), "{seen:?}");
        for state in [ServiceState::Running, ServiceState::StartPending] {
            let (got, seen) = start_after(vec![state], Duration::from_secs(30));
            assert_eq!((got, seen.len()), (Ok(ServiceCheck::Running), 1), "{state:?}");
        }
        let (got, _) = start_after(vec![ServiceState::Stopped], Duration::ZERO);
        assert_eq!(got, Ok(ServiceCheck::Started));
        // The way back's start says only what happened.
        let (own, data, _work, a, b) = way_back_setup("back-pending");
        let list = feed(&[(B, &b), (A, &a)]);
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let (mut w, _) = recorded(vec![Ok(1638)], vec![], None);
        w.start_service = Box::new(|| Err("it was still stopping after 30 seconds".into()));
        let _ = w.roll_back(&ctx, A);
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(
            text.contains(
                "the installed release's service couldn't be started (it was still stopping after 30 seconds)"
            ),
            "{text}"
        );
        assert!(!text.contains("the installed release's service runs"), "{text}");
    }

    /// With the holder's Stop on file the service is stopped already: the
    /// way back stops nothing, waits for nothing and starts nothing, and
    /// says so before each run. A Stop that can't be read counts as one.
    #[test]
    fn going_back_over_the_holders_stop_stops_and_starts_nothing() {
        let (own, data, _work, a, b) = way_back_setup("back-held");
        let list = feed(&[(B, &b), (A, &a)]);
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        std::fs::write(data.join(node_api::sm::intent::STOPPED_FILE), b"").unwrap();
        let (w, seen) = recorded(vec![Ok(1603), Ok(0)], vec![], None);
        assert_eq!(w.roll_back(&ctx, A), Ok(()));
        assert_eq!(*seen.borrow(), ["setup", "setup"], "no stop, no look, no start");
        let (w, seen) = recorded(vec![Ok(1638)], vec![], None);
        assert_eq!(w.roll_back(&ctx, A), Err("the installer stopped with code 1638".into()));
        assert_eq!(*seen.borrow(), ["setup"]);
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        // Before each of the three runs, and after the two that didn't go back.
        assert_eq!(text.matches("the validator stays stopped, as the holder left it").count(), 5, "{text}");
        assert!(!text.contains("the validator's service is stopped before"), "{text}");
        // A Stop that can't be read (a path Windows can't name): the same.
        let unreadable = node_api::DataDir::new(data.join("data\0folder"));
        let (w, seen) = recorded(vec![Ok(0)], vec![], None);
        assert_eq!(w.roll_back(&Ctx { data: &unreadable, ..ctx }, A), Ok(()));
        assert_eq!(*seen.borrow(), ["setup"]);
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(
            text.contains("the holder's Stop can't be read, so the validator's service is left as it is"),
            "{text}"
        );
    }

    /// restore-service.ps1 counts as running only while a mutex of its
    /// name is held that SYSTEM or the administrators own. A mutex any
    /// other account made of that name (a standard user's squat), or
    /// another kind of object, never holds a way back up. Test-only names,
    /// so test processes running side by side never meet.
    #[test]
    fn only_an_administrators_mutex_counts_as_the_restore_script() {
        let name = |what: &str| format!(r"Global\6529-validator-test-{what}-{}", std::process::id());
        assert!(!sys::admins_mutex(&name("none")), "nothing of that name");
        let ours = name("admins");
        let Some(held) = sys::HeldMutex::new(&ours, "O:BAD:(A;;GA;;;SY)(A;;GA;;;BA)", false) else {
            eprintln!("skipped: this account can't make a Global mutex the administrators own");
            return;
        };
        assert!(sys::admins_mutex(&ours), "the administrators' mutex");
        drop(held);
        assert!(!sys::admins_mutex(&ours), "gone once nobody holds it");
        // Another account's: the owner is that account (any account but
        // SYSTEM may play it here).
        if !sys::system() {
            let theirs = name("user");
            let sddl = format!("O:{}D:(A;;GA;;;WD)", sys::HeldMutex::own_sid().unwrap());
            let held = sys::HeldMutex::new(&theirs, &sddl, false).unwrap();
            assert!(!sys::admins_mutex(&theirs), "a mutex another account owns");
            drop(held);
        }
        let event = name("event");
        let held = sys::HeldMutex::new(&event, "O:BAD:(A;;GA;;;SY)(A;;GA;;;BA)", true).unwrap();
        assert!(!sys::admins_mutex(&event), "an event of that name");
        drop(held);
        // The name the updater looks for is the script's own.
        assert_eq!(RESTORE_MUTEX, r"Global\6529-validator-restore-service");
        let script = include_str!("../../../../packaging/windows/restore-service.ps1");
        assert!(
            script.contains("System.Threading.Mutex($false, 'Global\\6529-validator-restore-service')"),
            "the script's own name"
        );
    }

    /// All of a way back's waits share one budget, well inside the task's
    /// two hours. Once a wait doesn't fit in what is left, Setup.exe runs no
    /// more: the service is started again, and the way back ends with the
    /// last run's reason.
    #[test]
    fn going_back_stops_once_its_waits_are_out_of_time() {
        let (own, data, work) = (Temp::new("back-bud-own"), Temp::new("back-bud-data"), Temp::new("back-bud-work"));
        let (a, b) = (file_of(b"installer of A"), file_of(b"installer of B"));
        let list = feed(&[(B, &b), (A, &a)]);
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        put(&own.join(KEPT).join(BACK), A, b"installer of A");
        std::fs::write(work.join(NAME), b"installer of B").unwrap();
        keep_installed(&own, &work.join(NAME), B, &b).unwrap();
        let ms = Duration::from_millis;
        let back = |ends: Vec<Result<u32, String>>, budget: Duration, wait: Duration, script: bool| {
            let (mut w, calls) = with_setup(ends);
            // A stop that takes no time, so these budgets reach the runs.
            (w.back_budget, w.wait, w.restore_poll, w.stop_wait) = (budget, wait, ms(1), Duration::ZERO);
            w.restore_running = Box::new(move || script);
            let started = Rc::new(std::cell::Cell::new(0));
            let n = started.clone();
            w.start_service = Box::new(move || {
                n.set(n.get() + 1);
                Ok(ServiceCheck::Started)
            });
            let end = w.roll_back(&ctx, A);
            let runs = calls.borrow().len();
            (end, runs, started.get())
        };
        let failed = Err("the installer stopped with code 1603".to_string());
        let kept_out = Err("another installation was running".to_string());
        // The script runs on past the budget after the first run: no second.
        assert_eq!(back(vec![Ok(1603); 3], ms(40), Duration::ZERO, true), (failed.clone(), 1, 1));
        // A minute's wait that doesn't fit in what is left: no second run,
        // and the service the run stopped started again.
        assert_eq!(back(vec![Ok(1618); 10], ms(5), ms(60), false), (kept_out, 1, 1));
        assert_eq!(back(vec![Ok(1603); 3], ms(5), ms(60), false), (failed, 1, 1));
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("going back to 0.1.0-rc.14 runs no more: its waits would pass"), "{text}");
        // Inside the budget, as before: started again between the runs.
        assert_eq!(back(vec![Ok(1603), Ok(0)], Duration::from_secs(60), Duration::ZERO, false), (Ok(()), 2, 1));
        // The budget, with the install and the watch before it, fits in the
        // task's 2 hours with room for the runs of Setup.exe themselves.
        assert!(BACK_WAIT_BUDGET <= Duration::from_secs(45 * 60));
        assert!(crate::service::updater_task_xml("x", "d").contains("<ExecutionTimeLimit>PT2H</ExecutionTimeLimit>"));
    }

    /// A wait for the script that starts at or past its deadline (after a
    /// long sleep, or a machine suspended) still looks once: a script that
    /// runs then is never taken for one that has ended.
    #[test]
    fn a_wait_past_its_deadline_still_looks_for_the_script() {
        let own = Temp::new("rs-late-own");
        let log = Log::new(Some(&own));
        let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap_or_else(Instant::now);
        let (mut w, _) = with_setup(vec![]);
        w.restore_running = Box::new(|| true);
        assert!(!w.wait_for_restore(&log, 0, past), "the script runs");
        assert!(!w.wait_for_restore(&log, RESTORE_START_LOOKS, past), "the script runs");
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("restore-service.ps1 still runs; nothing waits for it any longer"), "{text}");
        w.restore_running = Box::new(|| false);
        assert!(w.wait_for_restore(&log, 0, past), "no script");
    }

    /// A failed run's rollback starts restore-service.ps1, detached, to
    /// bring back the service of the release it put back. The updater's own
    /// start of the service after that run, and so the way back's next run,
    /// wait until it has finished (its mutex is gone), giving it a moment
    /// to start; one that runs on past the limit is said and left.
    #[test]
    fn going_back_waits_for_the_rollbacks_restore_script() {
        let (own, data, work) = (Temp::new("back-rs-own"), Temp::new("back-rs-data"), Temp::new("back-rs-work"));
        let (a, b) = (file_of(b"installer of A"), file_of(b"installer of B"));
        let list = feed(&[(B, &b), (A, &a)]);
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        put(&own.join(KEPT).join(BACK), A, b"installer of A");
        std::fs::write(work.join(NAME), b"installer of B").unwrap();
        keep_installed(&own, &work.join(NAME), B, &b).unwrap();
        // Every look at the script, at Setup.exe and at the service, in
        // order; the script runs for the looks `running` says.
        let back = |ends: Vec<Result<u32, String>>, running: Vec<bool>| {
            let (mut w, _) = with_setup(vec![]);
            let seen = Rc::new(RefCell::new(Vec::<String>::new()));
            let (ends, running) = (RefCell::new(VecDeque::from(ends)), RefCell::new(VecDeque::from(running)));
            let s = seen.clone();
            w.run = Box::new(move |_, _, _| {
                s.borrow_mut().push("setup".into());
                ends.borrow_mut().pop_front().expect("a run nobody expected")
            });
            let s = seen.clone();
            w.restore_running = Box::new(move || {
                let r = running.borrow_mut().pop_front().unwrap_or(false);
                s.borrow_mut().push(if r { "script runs" } else { "no script" }.into());
                r
            });
            let s = seen.clone();
            w.start_service = Box::new(move || {
                s.borrow_mut().push("start".into());
                Ok(ServiceCheck::Started)
            });
            let end = w.roll_back(&ctx, A);
            let seen = seen.borrow().clone();
            (end, seen)
        };
        // Between runs: the service, then the next run, only once the
        // script is gone.
        let (end, seen) = back(vec![Ok(1603), Ok(0)], vec![true, true, false]);
        assert_eq!(end, Ok(()));
        assert_eq!(seen, ["setup", "script runs", "script runs", "no script", "start", "setup"]);
        // After the last run: the service only once the script is gone.
        let (end, seen) = back(vec![Ok(1638)], vec![false, true, false]);
        assert_eq!(end, Err("the installer stopped with code 1638".into()));
        assert_eq!(seen, ["setup", "no script", "script runs", "no script", "start"], "a moment for it to start");
        // No script after the last run: a few looks, then the service.
        let (_, seen) = back(vec![Ok(1638)], vec![]);
        let looks = seen.iter().filter(|s| *s == "no script").count();
        assert_eq!(looks as u32, RESTORE_START_LOOKS, "{seen:?}");
        assert_eq!(seen.last().map(String::as_str), Some("start"));
        // A script that never ends (an administrators' program holding its
        // mutex): waited for up to the limit, said; then Setup.exe runs no
        // more and the service is started at once.
        let (end, seen) = back(vec![Ok(1603), Ok(0)], vec![true; RESTORE_MAX_LOOKS as usize + 10]);
        assert_eq!(end, Err("the installer stopped with code 1603".into()));
        // Every look of the wait, and the one that decides at its end.
        assert_eq!(seen.iter().filter(|s| *s == "script runs").count() as u32, RESTORE_MAX_LOOKS + 1);
        assert_eq!((seen.first().map(String::as_str), seen.last().map(String::as_str)), (Some("setup"), Some("start")));
        assert_eq!(seen.iter().filter(|s| *s == "setup").count(), 1, "no second run");
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("restore-service.ps1 still runs; nothing waits for it any longer"), "{text}");
        assert!(text.contains("going back to 0.1.0-rc.14 runs no more: its waits would pass"), "{text}");
        assert!(text.contains("restore-service.ps1 has finished"), "{text}");
        // Nothing waits after a way back that worked, or when the .msi
        // never ran (another installation, or Setup.exe couldn't start):
        // nothing backed out, so no look for the script before the start.
        let (_, seen) = back(vec![Ok(1618), Ok(0)], vec![true]);
        assert_eq!(seen, ["setup", "start", "setup"]);
        let (_, seen) = back(vec![Ok(0)], vec![true]);
        assert_eq!(seen, ["setup"]);
        let (_, seen) = back(vec![Err("Windows error 5".into())], vec![true]);
        assert_eq!(seen, ["setup", "start"]);
    }

    /// No installer runs while the validator's data folder fails the .msi's
    /// check. Each run's status says so, with what to do, and nothing tries
    /// to install. A folder that fails between that and the installer: the
    /// install waits for a later run, with no try counted against the
    /// release, so no line says it "installs the next release by itself";
    /// a way back stops with the reason. Setup.exe never starts.
    #[test]
    fn no_installer_runs_over_a_data_folder_that_fails_its_check() {
        let (own, data) = (Temp::new("datadir-own"), Temp::new("datadir-data"));
        let (a, b) = (file_of(b"installer of A"), file_of(b"installer of B"));
        let list = feed(&[(B, &b), (A, &a)]);
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(None));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        put(&own.join(KEPT).join(BACK), A, b"installer of A");
        make_private_dir(&own.join(WORK)).unwrap();
        let copy = own.join(WORK).join(NAME);
        std::fs::write(&copy, b"installer of B").unwrap();
        let (mut w, calls) = with_setup(vec![]);
        assert_eq!(w.blocked(), None, "no data folder named: nothing to check");
        w.data = Some(PathBuf::from(r"C:\ProgramData\6529-validator"));
        assert_eq!(w.blocked(), None, "a folder that passes");
        w.data_check = |_| Err(r"C:\ProgramData\6529-validator isn't a plain folder (it is a link)".into());
        assert_eq!(
            w.blocked().unwrap(),
            r#"The validator's data folder fails the 6529 Validator installer's check, so updates don't install by themselves. To see what to change, run validator service install --dry-run --data-dir "C:\ProgramData\6529-validator" in PowerShell opened as administrator."#
        );
        assert_eq!(w.install_file(&ctx, &copy, A, B), Installed::Later(DATA_DIR_WAITS.into()));
        assert_eq!(w.roll_back(&ctx, A), Err(DATA_DIR_STOPS_BACK.into()));
        // The line of a way back that stops here names the fix whole.
        let line = node_api::sm::auto::back_failed_line(A, B, DATA_DIR_STOPS_BACK);
        assert!(line.contains("(validator service install --dry-run says what to change)."), "{line}");
        assert!(calls.borrow().is_empty(), "Setup.exe never runs");
        // The machine shows the blocked line and installs nothing.
        let facts = node_api::sm::auto::Facts {
            now: 1,
            auto: true,
            installed: A.into(),
            installed_file: None,
            candidate: Some(node_api::sm::auto::Candidate {
                version: B.into(),
                sha256: b.sha256.clone(),
                back: node_api::sm::auto::Back::Yes,
            }),
            gap: node_api::sm::auto::Gap::Safe,
            answering: Some(A.into()),
            stopped: false,
            blocked: w.blocked(),
            finished_as_told: false,
            no_page: false,
            boot: 0,
            vote: None,
            node_now: None,
            urgent: false,
        };
        let (_, fx) = node_api::sm::auto::step(&Default::default(), node_api::sm::auto::Event::Tick(facts));
        assert!(!fx.iter().any(|f| matches!(f, node_api::sm::auto::Effect::Install { .. })), "{fx:?}");
        assert!(
            fx.iter().any(|f| matches!(f, node_api::sm::auto::Effect::Status { blocked: Some(l), .. } if l == &w.blocked().unwrap())),
            "{fx:?}"
        );
    }

    /// Only SYSTEM's run, from the task, runs an installer. A run by an
    /// administrator stops before it reads or changes anything, and says
    /// how to start the task's run; if it got as far as an install or a
    /// way back, neither would run Setup.exe.
    #[test]
    fn only_systems_run_runs_an_installer() {
        let (own, data) = (Temp::new("system-own"), Temp::new("system-data"));
        let (a, b) = (file_of(b"installer of A"), file_of(b"installer of B"));
        let list = feed(&[(B, &b), (A, &a)]);
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(None));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        put(&own.join(KEPT).join(BACK), A, b"installer of A");
        make_private_dir(&own.join(WORK)).unwrap();
        let copy = own.join(WORK).join(NAME);
        std::fs::write(&copy, b"installer of B").unwrap();
        let (mut w, calls) = with_setup(vec![]);
        w.as_system = || false;
        w.dir = Some(own.to_path_buf());
        assert_eq!(
            w.own_dir().unwrap_err(),
            r#"The updater installs releases, so only SYSTEM runs it, from the scheduled task \6529 Validator\Update. To start a run now, in PowerShell opened as administrator: schtasks /Run /TN "\6529 Validator\Update""#
        );
        assert_eq!(w.install_file(&ctx, &copy, A, B), Installed::Later(ONLY_SYSTEM.into()));
        assert_eq!(w.roll_back(&ctx, A), Err(ONLY_SYSTEM.into()));
        assert!(calls.borrow().is_empty(), "Setup.exe never runs");
        assert_eq!(std::fs::read(&copy).unwrap(), b"installer of B", "the way back copied nothing");
    }

    /// The release gone back to, and the one installed, a higher version
    /// number (rc.27's numbers), each with its own Setup.exe.
    const OLD: &str = "0.1.0-rc.26";
    const NEW: &str = "0.27.0";
    const OLD_NAME: &str = "6529-Validator-Setup-0.1.0-x64.exe";
    const NEW_NAME: &str = "6529-Validator-Setup-0.27.0-x64.exe";
    /// NEW's product code, as Windows Installer lists it.
    const PRODUCT: &str = "{0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D}";

    fn named(name: &str, bytes: &[u8]) -> UpdateFile {
        UpdateFile { name: name.into(), ..file_of(bytes) }
    }

    // These historical release pairs still follow Chain 1 before rule 19.
    fn historical_now() -> u64 {
        20_808 * 86_400
    }

    /// A way back from NEW to OLD: OLD's installer kept in `back\`, NEW's
    /// in `installed\` (the updater installed it), NEW's program and its
    /// release.json in `work`, and the list naming both.
    fn drop_setup(name: &str) -> (Temp, Temp, Temp, releases::Feed) {
        let (own, data, work) =
            (Temp::new(&format!("{name}-own")), Temp::new(&format!("{name}-data")), Temp::new(&format!("{name}-work")));
        let (old, new) = (named(OLD_NAME, b"installer of OLD"), named(NEW_NAME, b"installer of NEW"));
        put_named(&own.join(KEPT).join(BACK), OLD, &old, b"installer of OLD");
        put_named(&own.join(KEPT).join(INSTALLED), NEW, &new, b"installer of NEW");
        std::fs::write(work.join("validator.exe"), b"the validator of NEW").unwrap();
        std::fs::write(work.join("release.json"), br#"{"format":1,"version":"0.27.0","targets":{}}"#).unwrap();
        let mut list = feed(&[(NEW, &new), (OLD, &old)]);
        list.releases[1].software_id = format!("0x{}", "2".repeat(64));
        list.published = releases::time::format_utc(historical_now());
        std::fs::write(own.join(super::super::LIST_FILE), super::super::tests::envelope(&list)).unwrap();
        (own, data, work, list)
    }

    fn recovery_trust() -> releases::Trust<'static> {
        static KEYS: std::sync::OnceLock<[[u8; 65]; 1]> = std::sync::OnceLock::new();
        releases::testing::trust(KEYS.get_or_init(|| [super::super::tests::key()]))
    }

    fn historical_trust() -> releases::Trust<'static> {
        releases::testing::historical_trust(recovery_trust().ecdsa)
    }

    /// The updater over NEW (its program at `program`), each step in one
    /// list: the service's stop, look and start, each program it runs
    /// (msiexec's uninstall, the removal of Setup.exe's entry, OLD's and
    /// NEW's installers, told apart by their arguments and names), and the
    /// app opened again. Each run ends with the next of `ends`. An uninstall
    /// that ends with 0 or 3010 takes the product off Windows Installer's
    /// list, and
    /// a removal that does the entry off Installed apps; the uninstall also
    /// takes the user the .msi recorded, whose record again goes in the
    /// list. The app runs in session 1 until the first run.
    fn dropping(ends: Vec<u32>, program: &Path) -> (Windows, Rc<RefCell<Vec<String>>>) {
        let (mut w, seen) = dropping_from(ends, program, true);
        w.release_trust = historical_trust();
        (w, seen)
    }

    /// [`dropping`], with NEW installed (`installed`) or nothing, as after
    /// an uninstall. An install that ends with 0 or 3010 puts a product on
    /// Windows Installer's list.
    fn dropping_from(ends: Vec<u32>, program: &Path, installed: bool) -> (Windows, Rc<RefCell<Vec<String>>>) {
        let (mut w, _) = with_setup(vec![]);
        w.clock = Box::new(historical_now);
        w.program = program.to_path_buf();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let products = Rc::new(RefCell::new(if installed { vec![PRODUCT.to_string()] } else { Vec::new() }));
        let bundles = Rc::new(RefCell::new(vec![NEW.to_string()]));
        let user = Rc::new(RefCell::new(installed.then(|| "TESTBOX\\holder".to_string())));
        let ends = RefCell::new(VecDeque::from(ends));
        let (s, p, b, u) = (seen.clone(), products.clone(), bundles.clone(), user.clone());
        w.run = Box::new(move |program, args, _| {
            let file = program.file_name().unwrap().to_string_lossy().into_owned();
            let step = if args.starts_with("/x ") {
                format!("uninstall: {file} {args}")
            } else if args.starts_with("/uninstall ") {
                // Never Burn's cached copy, signed but not on 6529's list: the
                // kept installer of NEW, its .msi told it goes back.
                assert_eq!(file, NEW_NAME, "{}", program.display());
                assert!(program.parent().is_some_and(|d| d.ends_with(AGAIN)), "{}", program.display());
                assert!(args.contains(" GOING_BACK=1 "), "{args}");
                "remove the entry".to_string()
            } else if args.starts_with("service install ") {
                format!("make the service: {file}")
            } else if file == OLD_NAME || file == NEW_NAME {
                format!("install {}", if file == OLD_NAME { "OLD" } else { "NEW" })
            } else {
                panic!("{file} {args}")
            };
            let code = ends.borrow_mut().pop_front().expect("a run nobody expected");
            if (code == 0 || code == 3010) && step.starts_with("uninstall") {
                p.borrow_mut().clear();
                u.borrow_mut().take();
            }
            if code == 0 && step == "remove the entry" {
                b.borrow_mut().clear();
            }
            if (code == 0 || code == 3010) && step.starts_with("install") {
                p.borrow_mut().push(PRODUCT.to_string());
            }
            s.borrow_mut().push(step);
            Ok(code)
        });
        w.products = Box::new(move || Ok(products.borrow().clone()));
        w.bundles = Box::new(move || Ok(bundles.borrow().clone()));
        w.product_version = |_| Some(NEW.into());
        let u = user.clone();
        w.installed_for = Box::new(move || u.borrow().clone());
        let s = seen.clone();
        w.put_installed_for = Box::new(move |name| {
            s.borrow_mut().push(format!("record {name}"));
            *user.borrow_mut() = Some(name.to_string());
            Ok(())
        });
        let s = seen.clone();
        w.stop_service = Box::new(move || {
            s.borrow_mut().push("stop".into());
            Ok(())
        });
        let s = seen.clone();
        w.service_ended = Box::new(move || {
            s.borrow_mut().push("ended".into());
            Ok(None)
        });
        let s = seen.clone();
        w.start_service = Box::new(move || {
            s.borrow_mut().push("start".into());
            Ok(ServiceCheck::Started)
        });
        let s = seen.clone();
        w.apps = Box::new(move |_| if s.borrow().iter().any(|x| x.contains("install")) { vec![] } else { vec![1] });
        let s = seen.clone();
        w.open_app = Box::new(move |session, _| {
            s.borrow_mut().push(format!("open the app in session {session}"));
            Ok(())
        });
        (w.stop_wait, w.stop_poll) = (Duration::from_millis(30), Duration::from_millis(1));
        (w, seen)
    }

    /// What the updater tells the node it can go back to across a version
    /// drop when the holder asks (UpdaterStatus.back_ready): the release in
    /// kept\back, with both installers kept as this run's list names them;
    /// nothing when either is missing or another file, or when the release
    /// kept installs over the one installed.
    #[test]
    fn the_way_back_it_holds_is_told_to_the_node() {
        let (own, data, work, list) = drop_setup("drop-ready");
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let (w, _) = dropping(vec![], &work.join("validator.exe"));
        assert_eq!(w.back_ready(&ctx, NEW).as_deref(), Some(OLD));
        assert_eq!(w.back_ready(&ctx, "0.1.0-rc.27"), None, "OLD installs over it");
        // A list that names another file for OLD.
        let other = named(OLD_NAME, b"another installer of OLD");
        let new = named(NEW_NAME, b"installer of NEW");
        let list2 = feed(&[(NEW, &new), (OLD, &other)]);
        let ctx2 = Ctx { feed: &list2, ..ctx };
        assert_eq!(w.back_ready(&ctx2, NEW), None);
        // NEW's installer gone: it couldn't be put back, so no way back.
        std::fs::remove_dir_all(own.join(KEPT).join(INSTALLED)).unwrap();
        assert_eq!(w.back_ready(&ctx, NEW), None);
        // Only from Windows 1803 does it go back as asked; and the program's
        // install time is its file's creation time, or its NTFS change time
        // when later.
        assert_eq!(w.asked_back_refusal(), None);
        let mut old = dropping(vec![], &work.join("validator.exe")).0;
        old.dont_reparse = || false;
        assert_eq!(old.asked_back_refusal().as_deref(), Some("this Windows is older than version 1803"));
        let exe = work.join("validator.exe");
        let secs = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let made = std::fs::metadata(&exe).unwrap().created().unwrap();
        let made = made.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let since = w.installed_since().unwrap();
        assert!(since >= made && since <= secs(), "{since} from {made} to {}", secs());
        // A file written now: its change time now, within a few seconds.
        let wrote = secs();
        std::fs::write(&exe, b"written again").unwrap();
        let changed = sys::changed_at(&exe).unwrap();
        assert!(changed + 2 >= wrote && changed <= secs() + 2, "changed at {changed}, written at {wrote}");
        // Made again under the same name within 15 seconds, as an upgrade
        // does: NTFS may give it the old file's creation time, never its
        // change time, so the install reads as the new file's.
        std::thread::sleep(Duration::from_secs(2));
        std::fs::remove_file(&exe).unwrap();
        let again = secs();
        std::fs::write(&exe, b"made again").unwrap();
        let since = w.installed_since().unwrap();
        assert!(since + 1 >= again && since <= secs(), "installed at {since}, made again at {again}");
    }

    #[test]
    fn going_back_needs_both_windows_files_and_the_exact_saved_release() {
        let (own, data, work, list) = drop_setup("exact-release");
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        for i in [0, 1] {
            let mut partial = list.clone();
            partial.releases[i].files.clear();
            let (w, seen) = dropping(vec![], &work.join("validator.exe"));
            assert!(w.roll_back(&Ctx { feed: &partial, ..ctx }, OLD).is_err());
            assert!(seen.borrow().is_empty());
        }
        // The system's product entry may have four numbers. The release
        // names in the signed list and the saved record must match exactly.
        let first = releases::assess::FIRST_ENFORCING_RELEASE;
        assert!(entry_of(&format!("{first}.0"), first));
        let earlier = format!("{first}-rc.1");
        assert_eq!(version_number(&earlier), version_number(first));
        let file = named(NEW_NAME, b"installer of NEW");
        let names = feed(&[(first, &file), (&earlier, &file)]);
        let ctx = Ctx { feed: &names, ..ctx };
        let folder = own.join(KEPT).join(INSTALLED);
        put_named(&folder, &earlier, &file, b"installer of NEW");
        assert!(kept_again(&ctx, first).is_err());
        let (w, seen) = dropping(vec![], &work.join("validator.exe"));
        assert!(w.install_kept(&ctx, first, INSTALLED, "again", Instant::now()).is_err());
        assert!(seen.borrow().is_empty());
        put_named(&folder, first, &file, b"installer of NEW");
        assert!(kept_again(&ctx, first).is_ok());
    }

    /// rc.27's numbers: a way back from 0.27.0 to rc.26 crosses a version
    /// drop, which Windows Installer never installs over. The updater
    /// uninstalls 0.27.0 quietly first, keeping the data and itself, then
    /// installs rc.26; the app opens again where it ran. Each step is in
    /// the log, in words.
    #[test]
    fn going_back_across_a_version_drop_uninstalls_first() {
        let (own, data, work, list) = drop_setup("drop");
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        assert_eq!(installed_version_number(&work.join("validator.exe")).as_deref(), Some(NEW));
        let (w, seen) = dropping(vec![0, 0, 0], &work.join("validator.exe"));
        assert_eq!(w.roll_back(&ctx, OLD), Ok(()));
        let uninstall =
            format!("uninstall: msiexec.exe {}", uninstall_args(PRODUCT, &setup_log(&own, "uninstall-0.27.0")));
        // The app opens again where it ran, and the user the .msi recorded
        // for it, which the uninstall took, is recorded again.
        assert_eq!(
            *seen.borrow(),
            [
                "stop",
                "ended",
                uninstall.as_str(),
                "remove the entry",
                "install OLD",
                "open the app in session 1",
                "record TESTBOX\\holder"
            ]
        );
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        for line in [
            "0.27.0 has a higher version number than 0.1.0-rc.26, which Windows Installer never puts over it: 0.27.0 \
             is uninstalled first, keeping the validator's data, then 0.1.0-rc.26 is installed",
            "the installer of 0.27.0 is kept, to put it back if 0.1.0-rc.26 doesn't install",
            &format!("the uninstall of 0.27.0 (product {PRODUCT}) is done"),
            "the removal of 0.27.0's Setup.exe entry is done",
            "0.27.0 is uninstalled; the validator's data folder is kept",
            "0.1.0-rc.26 is installed",
            "the Windows user this validator was installed for is recorded again",
        ] {
            assert!(text.contains(line), "{line}\n{text}");
        }
        // NEW's installer, copied and checked before anything changed, and
        // the way back's record go once it is done.
        assert!(!own.join(AGAIN).join(NEW_NAME).exists() && !own.join(KEPT).join(GOING_BACK_RECORD).exists());
        // msiexec from Windows' own folder; the uninstall quiet, with no
        // restart, and as the first half of going back (validator.wxs).
        assert!(msiexec().is_absolute() && msiexec().ends_with("msiexec.exe"), "{}", msiexec().display());
        let log_path = own.join("setup-uninstall-0.27.0.log");
        assert_eq!(
            uninstall_args(PRODUCT, &log_path),
            format!("/x {PRODUCT} /qn /norestart GOING_BACK=1 /l*v \"{}\"", log_path.display())
        );
        // Another installation kept the uninstall out: the validator runs
        // again while it waits a minute, then it is stopped again first.
        let (w, seen) = dropping(vec![1618, 0, 0, 0], &work.join("validator.exe"));
        assert_eq!(w.roll_back(&ctx, OLD), Ok(()));
        let steps: Vec<String> = seen.borrow().iter().map(|s| s.split(':').next().unwrap_or("").to_string()).collect();
        assert_eq!(
            steps[..8],
            ["stop", "ended", "uninstall", "start", "stop", "ended", "uninstall", "remove the entry"]
        );
        // Of the same version number, Setup.exe alone goes back, as before:
        // Windows Installer's list is never read (with_setup's would panic).
        let (mut w, calls) = with_setup(vec![Ok(0)]);
        w.program = work.join("validator.exe");
        std::fs::write(work.join("release.json"), br#"{"version":"0.1.0"}"#).unwrap();
        assert_eq!(w.roll_back(&ctx, OLD), Ok(()));
        assert_eq!(calls.borrow().len(), 1);
        assert_eq!(installed_version_number(Path::new("validator.exe")), None);
    }

    /// When rc.26 doesn't install after 0.27.0 was uninstalled, 0.27.0 is
    /// installed again from the installer the updater kept, so the computer
    /// isn't left without the validator, and the way back fails with
    /// rc.26's reason. A passing failure is tried again first, as on every
    /// way back.
    #[test]
    fn going_back_across_a_version_drop_puts_the_release_back_when_the_older_one_fails() {
        let (own, data, work, list) = drop_setup("drop-fail");
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let program = work.join("validator.exe");
        let back = |ends: Vec<u32>| {
            let (w, seen) = dropping(ends, &program);
            let end = w.roll_back(&ctx, OLD);
            let steps: Vec<String> = seen.borrow().iter().filter(|s| s.starts_with("install")).cloned().collect();
            (end, steps)
        };
        // A failure: put back at once.
        assert_eq!(
            back(vec![0, 0, 1638, 0]),
            (Err("the installer stopped with code 1638".into()), vec!["install OLD".into(), "install NEW".into()])
        );
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(
            text.contains("0.1.0-rc.26 didn't install (the installer stopped with code 1638): installing 0.27.0 again"),
            "{text}"
        );
        assert!(text.contains("0.27.0 is installed again"), "{text}");
        // A passing failure, three times; another installation running
        // doesn't count.
        let (end, steps) = back(vec![0, 0, 1603, 1618, 1603, 1603, 0]);
        assert_eq!(end, Err("the installer stopped with code 1603".into()));
        assert_eq!(steps, ["install OLD", "install OLD", "install OLD", "install OLD", "install NEW"]);
        // Another installation, then it installs.
        assert_eq!(back(vec![0, 0, 1618, 0]), (Ok(()), vec!["install OLD".into(), "install OLD".into()]));
        // The release back too fails: both reasons, and the log says what
        // to do.
        let (end, _) = back(vec![0, 0, 1638, 1638]);
        assert_eq!(
            end,
            Err(
                "the installer stopped with code 1638; 0.27.0 couldn't be installed again (the installer stopped with \
                 code 1638)"
                    .into()
            )
        );
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(
            text.contains(
                "0.27.0 couldn't be installed again (the installer stopped with code 1638), so the validator isn't \
                 installed. Keep your data folder and run the current verified installer from 6529.io/validator."
            ),
            "{text}"
        );
        // Nothing is installed: the record stays for the next run.
        assert!(own.join(KEPT).join(GOING_BACK_RECORD).is_file());
        // The product went but its Setup.exe entry stayed: rc.26's
        // Setup.exe would stop at that newer entry, so 0.27.0 goes back in.
        let (w, seen) = dropping(vec![0, 1638, 0], &program);
        assert_eq!(w.roll_back(&ctx, OLD), Err("the removal stopped with code 1638".into()));
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(
            text.contains(
                "0.27.0's uninstall didn't finish (the removal stopped with code 1638): installing 0.27.0 again"
            ),
            "{text}"
        );
        assert_eq!(
            seen.borrow()[3..],
            ["remove the entry", "install NEW", "open the app in session 1", "record TESTBOX\\holder"]
        );
    }

    /// Nothing changes when 0.27.0 couldn't be put back, nor installed over
    /// by hand; and an uninstall that fails leaves 0.27.0 installed and
    /// running.
    #[test]
    fn going_back_across_a_version_drop_changes_nothing_it_couldnt_put_back() {
        let (own, data, work, list) = drop_setup("drop-none");
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let program = work.join("validator.exe");
        assert_eq!(dropping(vec![], &program).0.go_back_refusal(&ctx, OLD), None, "both installers kept");
        // The uninstall fails: 0.27.0 stays, and its service starts again.
        let (w, seen) = dropping(vec![1638], &program);
        assert_eq!(w.roll_back(&ctx, OLD), Err("the uninstall stopped with code 1638".into()));
        assert_eq!(seen.borrow()[3..], ["start", "open the app in session 1"]);
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("0.27.0 couldn't be uninstalled (the uninstall stopped with code 1638), so it stays"));
        assert!(!own.join(KEPT).join(GOING_BACK_RECORD).exists(), "a release is installed: no record");
        // Backed out late, it lost its service: the release's own
        // validator-setup.exe makes it again.
        let (mut w, seen) = dropping(vec![1638, 0], &program);
        w.service_missing = || true;
        assert!(w.roll_back(&ctx, OLD).is_err());
        assert_eq!(seen.borrow()[3..5], ["make the service: validator-setup.exe", "start"]);
        // Not from an install folder that fails its check, which the program
        // would then run from as SYSTEM.
        let (mut w, seen) = dropping(vec![1638], &program);
        w.service_missing = || true;
        w.folder_refusal = |_| Some("lets other accounts change it".into());
        assert!(w.roll_back(&ctx, OLD).is_err());
        assert!(!seen.borrow().iter().any(|s| s.starts_with("make the service")), "{:?}", seen.borrow());
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(
            text.contains("the validator's service is missing, and isn't made again: lets other accounts change it")
        );
        // Windows Installer lists the product still after msiexec said it
        // was gone (1605): its Setup.exe entry stays, and so does it.
        let (w, seen) = dropping(vec![1605], &program);
        assert_eq!(
            w.roll_back(&ctx, OLD).unwrap_err(),
            "after its uninstall, Windows Installer still lists 1 product of it"
        );
        assert!(!seen.borrow().iter().any(|s| s == "remove the entry"), "{:?}", seen.borrow());
        assert_eq!(seen.borrow()[3..], ["start", "open the app in session 1"]);
        // More than one product: nothing is uninstalled.
        let (mut w, seen) = dropping(vec![], &program);
        w.products = Box::new(|| Ok(vec![PRODUCT.into(), MSI_UPGRADE_CODE.into()]));
        assert_eq!(
            w.roll_back(&ctx, OLD).unwrap_err(),
            "Windows Installer lists 2 products of the validator, and the updater uninstalls only one, so 0.27.0 \
             isn't uninstalled"
        );
        assert!(seen.borrow().is_empty(), "{:?}", seen.borrow());
        // A product, or a Setup.exe entry, of another version than 0.27.0's:
        // nothing is uninstalled.
        let (mut w, seen) = dropping(vec![], &program);
        w.product_version = |_| Some("0.1.0".into());
        assert_eq!(
            w.roll_back(&ctx, OLD).unwrap_err(),
            "the product Windows Installer lists is of 0.1.0, not 0.27.0, so it isn't uninstalled"
        );
        let (mut w, seen2) = dropping(vec![], &program);
        w.bundles = Box::new(|| Ok(vec!["0.27.0.0".into(), "0.26.0".into()]));
        assert_eq!(
            w.roll_back(&ctx, OLD).unwrap_err(),
            "Installed apps lists a Setup.exe entry of version \"0.26.0\", not of 0.27.0, so 0.27.0 isn't uninstalled"
        );
        assert!(seen.borrow().is_empty() && seen2.borrow().is_empty(), "{:?} {:?}", seen.borrow(), seen2.borrow());
        // 0.27.0 installed again by hand while its entry's removal waits a
        // minute: the kept installer doesn't run again, which would uninstall
        // it, and the service runs.
        let (mut w, seen) = dropping(vec![0, 1618], &program);
        let steps = seen.clone();
        w.products = Box::new(move || {
            let steps = steps.borrow();
            let gone =
                steps.iter().any(|s| s.starts_with("uninstall")) && !steps.iter().any(|s| s == "remove the entry");
            Ok(if gone { Vec::new() } else { vec![PRODUCT.into()] })
        });
        assert_eq!(w.roll_back(&ctx, OLD).unwrap_err(), node_api::sm::auto::BY_HAND);
        let steps: Vec<String> = seen.borrow().iter().map(|s| s.split(':').next().unwrap_or("").to_string()).collect();
        assert_eq!(steps, ["stop", "ended", "uninstall", "remove the entry", "start"]);
        // A release installed by hand after the uninstall: nothing more
        // runs, and nothing is put back over it.
        let (w, seen) = dropping(vec![0, 0], &program);
        let steps = seen.clone();
        let hand = Ctx { still: &|| steps.borrow().len() < 4, ..ctx };
        assert_eq!(w.roll_back(&hand, OLD).unwrap_err(), node_api::sm::auto::BY_HAND);
        assert!(!seen.borrow().iter().any(|s| s.starts_with("install")), "{:?}", seen.borrow());
        // The holder's Stop on file: the service is neither stopped nor
        // started.
        std::fs::write(data.join(node_api::sm::intent::STOPPED_FILE), b"").unwrap();
        let (w, seen) = dropping(vec![1638], &program);
        assert!(w.roll_back(&ctx, OLD).is_err());
        assert!(!seen.borrow().iter().any(|s| s == "stop" || s == "start"), "{:?}", seen.borrow());
        std::fs::remove_file(data.join(node_api::sm::intent::STOPPED_FILE)).unwrap();
        // A damaged installer of 0.27.0 kept, or none: nothing runs, and
        // nothing stops.
        let installed = own.join(KEPT).join(INSTALLED);
        std::fs::write(installed.join(NEW_NAME), b"installer of new").unwrap();
        let (w, seen) = dropping(vec![], &program);
        let why = node_api::sm::auto::NO_INSTALLER_KEPT;
        assert_eq!(w.roll_back(&ctx, OLD).unwrap_err(), why);
        std::fs::remove_dir_all(&installed).unwrap();
        assert_eq!(w.roll_back(&ctx, OLD).unwrap_err(), why);
        // Known before config.toml is put back, with rc.26's installer in
        // kept\back, which the holder's line names.
        assert_eq!(w.go_back_refusal(&ctx, OLD), Some(why.into()));
        std::fs::remove_dir_all(own.join(KEPT).join(BACK)).unwrap();
        assert_eq!(w.go_back_refusal(&ctx, OLD), None, "no line naming a folder without it");
        assert!(seen.borrow().is_empty(), "{:?}", seen.borrow());
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("0.27.0 isn't uninstalled: its kept installer can't be used (the updater kept no"));
    }

    /// A run cut short right after the uninstall (Windows restarted, or the
    /// task's 2-hour limit) leaves no release installed and no service. Its
    /// record gives the next run the program and the data folder, and that
    /// run finishes the way back: the Setup.exe entry left, then rc.26, or
    /// 0.27.0 when rc.26 doesn't install. The record goes once a release is
    /// installed; while none is, each run tries again.
    #[test]
    fn a_way_back_cut_short_after_the_uninstall_is_finished_by_the_next_run() {
        let (own, data, work, list) = drop_setup("drop-cut");
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let program = work.join("validator.exe");
        let record = own.join(KEPT).join(GOING_BACK_RECORD);
        // Cut short once msiexec has uninstalled 0.27.0.
        let cut_short = || {
            let (w, seen) = dropping(vec![0], &program);
            let steps = seen.clone();
            let cut = move || {
                assert!(!steps.borrow().iter().any(|s| s.starts_with("uninstall")), "cut short");
                true
            };
            let ctx =
                Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &cut, check_launch: &|_| Ok(()) };
            let end = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.roll_back(&ctx, OLD)));
            assert!(end.is_err(), "the run ended after the uninstall");
        };
        cut_short();
        assert_eq!(
            read_going_back(&record),
            Some(GoingBack {
                program: program.clone(),
                data: data.to_path_buf(),
                no_ui: false,
                to: OLD.into(),
                now: NEW.into(),
                list_sha256: Some(list_hash(&std::fs::read(own.join(super::super::LIST_FILE)).unwrap())),
                installed_for: Some("TESTBOX\\holder".into()),
                app_sessions: vec![1],
                boot: 1_000,
                failed_runs: 0,
                last_run: 0,
            })
        );
        // The next run: nothing installed, the entry left.
        let next = |ends: Vec<u32>| {
            let (w, seen) = dropping_from(ends, &program, false);
            w.finish_cut_short(&own, &data_dir, &log, historical_trust());
            seen
        };
        // No other list can take the place of the one the run started with.
        let saved = own.join(super::super::LIST_FILE);
        let original = std::fs::read(&saved).unwrap();
        let snapshot = own.join(KEPT).join(GOING_BACK_LIST);
        assert_eq!(std::fs::read(&snapshot).unwrap(), original);
        std::fs::remove_file(&snapshot).unwrap();
        std::fs::remove_file(&saved).unwrap();
        assert!(next(vec![]).borrow().is_empty() && record.exists());
        use super::super::tests::{envelope, envelope_of, SECRET};
        std::fs::write(&saved, envelope_of(&SECRET, &list.canonical())).unwrap();
        assert!(next(vec![]).borrow().is_empty() && record.exists());
        let mut blocked = list.clone();
        blocked.min_supported = Some(NEW.to_string());
        std::fs::write(&saved, envelope(&blocked)).unwrap();
        assert!(next(vec![]).borrow().is_empty() && record.exists());
        std::fs::write(&snapshot, &original).unwrap();
        // The snapshot is back, but the signed lists disagree at the
        // same sequence. Neither installer runs until the conflict clears.
        assert!(next(vec![]).borrow().is_empty() && record.exists());
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("The signed lists disagree"), "{text}");
        std::fs::write(&saved, original).unwrap();
        // The app opens again where it ran, and the user the .msi recorded
        // for it is recorded again, from the record.
        assert_eq!(
            *next(vec![0, 0]).borrow(),
            ["remove the entry", "install OLD", "open the app in session 1", "record TESTBOX\\holder"]
        );
        assert!(!record.exists(), "a release is installed again");
        assert!(!snapshot.exists());
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains(
            "going back from 0.27.0 to 0.1.0-rc.26 was cut short after 0.27.0's uninstall, and nothing is installed: \
             this run finishes it"
        ));
        assert!(text.contains("0.1.0-rc.26 is installed"), "{text}");
        // The machine then asks for the same way back, which says how it
        // ended, and runs nothing again: no stop of the service just
        // started, no installer over itself.
        {
            let (w, seen) = dropping_from(vec![0, 0], &program, false);
            cut_short();
            w.finish_cut_short(&own, &data_dir, &log, historical_trust());
            let ctx =
                Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
            let before = seen.borrow().len();
            assert_eq!(w.roll_back(&ctx, OLD), Ok(()));
            assert_eq!(seen.borrow().len(), before, "{:?}", seen.borrow());
            let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
            assert!(text.contains("going back to 0.1.0-rc.26 was finished at the start of this run"));
        }
        // rc.26 doesn't install: 0.27.0 goes back in.
        cut_short();
        assert_eq!(
            *next(vec![0, 1638, 0]).borrow(),
            ["remove the entry", "install OLD", "install NEW", "open the app in session 1", "record TESTBOX\\holder"]
        );
        assert!(!record.exists());
        // The result of a way back the machine waited for across the
        // restart says why 0.27.0 is installed: a note, read once. A way
        // back asked for again says it itself, with none.
        cut_short();
        let (w, _) = dropping_from(vec![0, 1638, 0], &program, false);
        w.finish_cut_short(&own, &data_dir, &log, historical_trust());
        let note = "0.1.0-rc.26 didn't install when the updater finished going back (the installer stopped with code \
                    1638), so 0.27.0 is installed again.";
        assert_eq!(w.take_back_note(), Some((OLD.to_string(), note.to_string())));
        assert_eq!(w.take_back_note(), None);
        cut_short();
        let (w, _) = dropping_from(vec![0, 1638, 0], &program, false);
        w.finish_cut_short(&own, &data_dir, &log, historical_trust());
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        assert_eq!(w.roll_back(&ctx, OLD), Err("the installer stopped with code 1638".into()));
        assert_eq!(w.take_back_note(), None);
        // 0.27.0's install finishes at the restart: the note says so.
        cut_short();
        let (w, _) = dropping_from(vec![0, 1638, 3010], &program, false);
        w.finish_cut_short(&own, &data_dir, &log, historical_trust());
        let (_, note) = w.take_back_note().unwrap();
        assert!(note.ends_with("so Windows installs 0.27.0 again when it restarts."), "{note}");
        // rc.26 installed, but a file of 0.27.0 stayed: the steps.
        cut_short();
        let (mut w, _) = dropping_from(vec![0, 0], &program, false);
        w.release_program = |_| false;
        w.finish_cut_short(&own, &data_dir, &log, historical_trust());
        let left = node_api::sm::auto::file_left_line(OLD, NEW);
        assert_eq!(w.take_back_note(), Some((OLD.to_string(), left)));
        // The entry left can't be removed: 0.27.0's own Setup.exe installs
        // over it, and the machine's way back then says why.
        cut_short();
        assert_eq!(
            *next(vec![1638, 0]).borrow(),
            ["remove the entry", "install NEW", "open the app in session 1", "record TESTBOX\\holder"]
        );
        assert!(!record.exists());
        // Neither installs: the record stays, and the next run tries again.
        cut_short();
        assert_eq!(*next(vec![0, 1638, 1638]).borrow(), ["remove the entry", "install OLD", "install NEW"]);
        assert!(record.is_file());
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("nothing is installed, and the next run tries again"), "{text}");
        // Every 6 hours after 4 runs that left nothing installed.
        let r = read_going_back(&record).unwrap();
        assert_eq!(r.failed_runs, 1);
        let backed = |runs: u32, ago: u64| {
            let r = GoingBack { failed_runs: runs, last_run: historical_now() - ago, ..r.clone() };
            std::fs::write(&record, serde_json::to_vec(&r).unwrap()).unwrap();
        };
        backed(4, 60);
        assert!(next(vec![]).borrow().is_empty());
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("nothing is installed after 4 runs, so a run tries again every 6 hours"), "{text}");
        backed(4, 7 * 3600);
        assert_eq!(next(vec![0, 0]).borrow()[..2], ["remove the entry", "install OLD"]);
        assert!(!record.exists());
        // Windows Installer at work, the uninstall perhaps: nothing runs,
        // and the record stays, also with a product listed.
        cut_short();
        for installed in [false, true] {
            let (mut w, seen) = dropping_from(vec![], &program, installed);
            w.installing = || true;
            w.finish_cut_short(&own, &data_dir, &log, historical_trust());
            assert!(seen.borrow().is_empty() && record.is_file());
        }
        // Windows Installer's list unread: nothing runs, and the record
        // stays. Nor is an entry ever removed with a product listed, which
        // its program would uninstall without GOING_BACK.
        let (mut w, seen) = dropping_from(vec![], &program, false);
        w.products = Box::new(|| Err("Windows Installer's list can't be read".into()));
        w.finish_cut_short(&own, &data_dir, &log, historical_trust());
        assert!(seen.borrow().is_empty() && record.is_file());
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("going back from 0.27.0 to 0.1.0-rc.26 waits: Windows Installer's list can't be read"));
        let (w, seen) = dropping(vec![], &program);
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let refused = w.remove_entries(&ctx, OLD, NEW, &program, Instant::now() + Duration::from_secs(60)).unwrap_err();
        assert!(refused.contains("entry isn't removed while Windows Installer lists a product"), "{refused}");
        assert!(seen.borrow().is_empty());
        // A product listed without its service: made again, and the record
        // stays until it has one.
        let (mut w, seen) = dropping(vec![0], &program);
        w.service_missing = || true;
        w.finish_cut_short(&own, &data_dir, &log, historical_trust());
        assert_eq!(*seen.borrow(), ["make the service: validator-setup.exe"]);
        assert!(record.is_file());
        // A release installed meanwhile: nothing runs, and the record goes.
        let (w, seen) = dropping(vec![], &program);
        w.finish_cut_short(&own, &data_dir, &log, historical_trust());
        assert!(seen.borrow().is_empty() && !record.exists(), "{:?}", seen.borrow());
        // rc.26 itself installed meanwhile, whole: the way back to it is
        // done, and the machine's ask for it says so, running nothing.
        cut_short();
        std::fs::write(work.join("release.json"), br#"{"format":1,"version":"0.1.0","targets":{}}"#).unwrap();
        let (w, seen) = dropping(vec![], &program);
        w.finish_cut_short(&own, &data_dir, &log, historical_trust());
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        assert_eq!(w.roll_back(&ctx, OLD), Ok(()));
        assert!(seen.borrow().is_empty() && !record.exists(), "{:?}", seen.borrow());
        std::fs::write(work.join("release.json"), br#"{"format":1,"version":"0.27.0","targets":{}}"#).unwrap();
        // Without a record, a run does nothing more.
        assert!(next(vec![]).borrow().is_empty());
    }

    #[test]
    fn uninstall_checks_the_destination_and_can_remove_a_withdrawn_release() {
        let (own, data, work, mut list) = drop_setup("withdrawn");
        let (data, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        list.unsafe_versions
            .push(releases::UnsafeVersion { version: NEW.into(), reason: "This release fails to start.".into() });
        std::fs::write(own.join(super::super::LIST_FILE), super::super::tests::envelope(&list)).unwrap();
        let (w, seen) = dropping(vec![1618], &work.join("validator.exe"));
        let check = |v: &str| {
            assert_eq!(v, OLD);
            if seen.borrow().iter().filter(|s| *s == "ended").count() == 2 {
                Err("the minimum changed".into())
            } else {
                Ok(())
            }
        };
        let ctx = Ctx { data: &data, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &check };
        assert_eq!(w.roll_back(&ctx, OLD), Err("the minimum changed".into()));
        assert!(w.still_a_product());
        assert_eq!(seen.borrow().iter().filter(|s| s.starts_with("uninstall")).count(), 1);
        assert!(seen.borrow().iter().any(|s| s == "start"));

        let ctx = Ctx { check_launch: &|v| if v == OLD { Ok(()) } else { Err(v.into()) }, ..ctx };
        let (w, seen) = dropping(vec![0, 0, 0], &work.join("validator.exe"));
        assert_eq!(w.roll_back(&ctx, OLD), Ok(()));
        assert_eq!(seen.borrow()[3..5], ["remove the entry", "install OLD"]);
    }

    const TO: &str = "0.31.17";
    const NOW: &str = "0.31.18";

    fn rule19_setup(name: &str) -> (Temp, Temp, Temp, releases::Feed) {
        let (own, data, work, mut list) = drop_setup(name);
        let kept = own.join(KEPT);
        list.releases[0].version = NOW.into();
        list.releases[1].version = TO.into();
        std::fs::write(own.join(super::super::LIST_FILE), super::super::tests::envelope(&list)).unwrap();
        std::fs::write(work.join("release.json"), serde_json::json!({"version": NOW}).to_string()).unwrap();
        put_named(&kept.join(INSTALLED), NOW, &named(NEW_NAME, b"installer of NEW"), b"installer of NEW");
        put_named(&kept.join(BACK), TO, &named(OLD_NAME, b"installer of OLD"), b"installer of OLD");
        (own, data, work, list)
    }

    #[test]
    fn a_changed_or_missing_destination_file_stops_uninstall_even_with_the_same_software_id() {
        use super::super::{check_launch, tests::envelope, Launch};
        for missing in [false, true] {
            let (own, data, work, list) = rule19_setup("changed-destination");
            let (data, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
            let (mut w, seen) = dropping_from(vec![], &work.join("validator.exe"), true);
            w.product_version = |_| Some(NOW.into());
            w.bundles = Box::new(|| Ok(Vec::new()));
            let mut later = list.clone();
            later.sequence += 1;
            later
                .unsafe_versions
                .push(releases::UnsafeVersion { version: NOW.into(), reason: "This release fails to start.".into() });
            let file = &mut later.releases[1].files[0];
            if missing {
                file.name = "validator-linux.tar.gz".into();
            } else {
                file.sha256 = file_of(b"replacement installer").sha256;
            }
            // The validator saves the new list while its service stops.
            std::fs::create_dir_all(data.update()).unwrap();
            let path = data.update().join(crate::update::HELD_FILE);
            let bytes = envelope(&later);
            let ended = w.service_ended;
            w.service_ended = Box::new(move || {
                std::fs::write(&path, &bytes).unwrap();
                ended()
            });
            let trust = recovery_trust();
            let check = |v: &str| check_launch(&data, &own, &list, trust, historical_now(), v, Launch::GoBack(NOW));
            let ctx = Ctx { data: &data, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &check };
            assert!(w.recovery_check(&ctx, trust, TO, NOW)(TO).is_ok());
            let why = w.roll_back(&ctx, TO).unwrap_err();
            assert!(why.contains("release list doesn't allow finishing"), "{why}");
            assert!(check(TO).is_ok(), "the version and software ID still qualify");
            assert_eq!(*seen.borrow(), ["stop", "ended", "start"]);
            assert!(w.still_a_product());
            assert!(!own.join(KEPT).join(GOING_BACK_RECORD).exists());
        }
    }

    #[test]
    fn a_withdrawn_fallback_stays_blocked_when_the_newer_list_disappears() {
        use super::super::tests::envelope;
        for resumed in [false, true] {
            let (own, data, work, list) = rule19_setup("withdrawn-fallback");
            let (data, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
            let program = work.join("validator.exe");
            let record = own.join(KEPT).join(GOING_BACK_RECORD);
            let mut later = list.clone();
            later.sequence += 1;
            later
                .unsafe_versions
                .push(releases::UnsafeVersion { version: NOW.into(), reason: "This release fails to start.".into() });
            std::fs::create_dir_all(data.update()).unwrap();
            let path = data.update().join(crate::update::HELD_FILE);
            std::fs::write(&path, envelope(&later)).unwrap();
            let codes = if resumed { vec![1638] } else { vec![0, 1638] };
            let (mut w, seen) = dropping_from(codes, &program, !resumed);
            w.product_version = |_| Some(NOW.into());
            w.bundles = Box::new(|| Ok(Vec::new()));
            let run = w.run;
            w.run = Box::new(move |p, args, dir| {
                let code = run(p, args, dir)?;
                if code == 1638 {
                    std::fs::remove_file(&path).unwrap();
                }
                Ok(code)
            });
            if resumed {
                let journal = serde_json::json!({
                    "program": program, "data": data.root(), "no_ui": false, "to": TO, "now": NOW,
                });
                std::fs::write(&record, journal.to_string()).unwrap();
                w.finish_cut_short(&own, &data, &log, recovery_trust());
            } else {
                let ctx =
                    Ctx { data: &data, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
                assert!(w.roll_back(&ctx, TO).is_err());
            }
            assert!(seen.borrow().iter().any(|s| s == "install OLD"));
            assert!(!seen.borrow().iter().any(|s| s == "install NEW"));
            assert!(record.is_file() && !w.still_a_product());
            // An independent updater run still honors the newer withdrawal
            // after the node file and all in-memory decisions are gone.
            let (mut next, calls) = dropping_from(vec![1638], &program, false);
            next.product_version = |_| Some(NOW.into());
            next.bundles = Box::new(|| Ok(Vec::new()));
            next.finish_cut_short(&own, &data, &log, recovery_trust());
            assert!(calls.borrow().iter().any(|s| s == "install OLD"));
            assert!(!calls.borrow().iter().any(|s| s == "install NEW"));
            assert!(record.is_file() && !next.still_a_product());
        }
    }

    /// Exercise both halves of a version drop with the same saved files,
    /// once in the uninstalling run and once with its record after a restart.
    #[test]
    fn recovery_rechecks_the_day_and_signed_minimum_between_attempts() {
        use super::super::tests::envelope;
        for resumed in [false, true] {
            for (change_after, ends, expected) in [
                ("uninstall", vec![0], vec!["install NEW"]),
                ("retry previous", vec![1618, 0], vec!["install OLD", "install NEW"]),
                ("before fallback", vec![1638], vec!["install OLD"]),
                ("retry fallback", vec![1638, 1618], vec!["install OLD", "install NEW"]),
            ] {
                if resumed && change_after == "uninstall" {
                    continue;
                }
                let (own, data, work, list) = rule19_setup("recovery-retry");
                let (data, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
                let program = work.join("validator.exe");
                let kept = own.join(KEPT);
                let record = kept.join(GOING_BACK_RECORD);
                let mut codes = ends;
                if resumed {
                    let snapshot = envelope(&list);
                    std::fs::write(kept.join(GOING_BACK_LIST), &snapshot).unwrap();
                    let journal = serde_json::json!({
                        "program": program, "data": data.root(), "no_ui": false,
                        "to": TO, "now": NOW, "list_sha256": list_hash(&snapshot),
                    });
                    std::fs::write(&record, journal.to_string()).unwrap();
                } else {
                    codes.insert(0, 0);
                }
                let (mut w, seen) = dropping_from(codes, &program, !resumed);
                w.product_version = |_| Some(NOW.into());
                w.bundles = Box::new(|| Ok(Vec::new()));
                let repair = change_after.ends_with("fallback");
                if repair {
                    let mut later = list.clone();
                    later.sequence += 1;
                    later.min_supported = Some("0.31.19".into());
                    let later = envelope(&later);
                    let run = w.run;
                    w.run = Box::new(move |p, args, dir| {
                        let code = run(p, args, dir)?;
                        if (change_after == "before fallback" && code == 1638)
                            || (change_after == "retry fallback" && code == 1618)
                        {
                            std::fs::write(dir.join(super::super::LIST_FILE), &later).unwrap();
                        }
                        Ok(code)
                    });
                } else {
                    let steps = seen.clone();
                    let trigger = if change_after == "uninstall" { "uninstall" } else { "install OLD" };
                    w.clock = Box::new(move || {
                        let midnight = 20_809 * 86_400;
                        if steps.borrow().iter().any(|s| s.starts_with(trigger)) {
                            midnight
                        } else {
                            midnight - 1
                        }
                    });
                }
                if resumed {
                    w.finish_cut_short(&own, &data, &log, recovery_trust());
                } else {
                    let ctx = Ctx {
                        data: &data,
                        own: &own,
                        feed: &list,
                        log: &log,
                        still: &|| true,
                        check_launch: &|_| Ok(()),
                    };
                    assert!(w.roll_back(&ctx, TO).is_err());
                }
                let steps = seen.borrow();
                let installs: Vec<_> = steps.iter().filter(|s| s.starts_with("install")).map(String::as_str).collect();
                assert_eq!(installs, expected, "{change_after}, resumed: {resumed}");
                assert_eq!(record.exists(), repair);
                assert_eq!(w.still_a_product(), !repair);
                if repair {
                    let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
                    assert!(text.contains("6529.io/validator"), "{text}");
                }
            }
        }
    }

    /// Exercise the production version boundary with test signatures and
    /// the record older updaters wrote.
    fn finish_removed(case: &str, now: &str, to: &str, ends: Vec<u32>, expected: &[&str]) {
        use super::super::tests::{envelope, envelope_of, key, SECRET};
        let keys = [key()];
        let trust = releases::testing::trust(&keys);
        assert!(!trust.allows_release("0.31.12"));
        let (own, data, work, mut list) = drop_setup(case);
        let (data, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let program = work.join("validator.exe");
        let record = own.join(KEPT).join(GOING_BACK_RECORD);
        let saved = own.join(super::super::LIST_FILE);
        let path = own.join(KEPT);
        list.releases[0].version = now.into();
        list.releases[1].version = to.into();
        put_named(&path.join(INSTALLED), now, &named(NEW_NAME, b"installer of NEW"), b"installer of NEW");
        put_named(&path.join(BACK), to, &named(OLD_NAME, b"installer of OLD"), b"installer of OLD");
        match case {
            "old-list" => list.published = releases::time::format_utc(historical_now() - 31 * 86_400),
            "later-floor" => {
                let state = super::super::Kept { floor: list.sequence + 1, ..Default::default() };
                std::fs::write(own.join(super::super::STATE_FILE), serde_json::to_vec(&state).unwrap()).unwrap();
            }
            "unsafe-now" | "refused-to" => list.unsafe_versions.push(releases::UnsafeVersion {
                version: if case == "unsafe-now" { now } else { to }.into(),
                reason: "This release fails to start.".into(),
            }),
            "below-minimum" => list.min_supported = Some("0.31.20".into()),
            "wrong-file" => std::fs::write(path.join(BACK).join(OLD_NAME), b"installer of BAD").unwrap(),
            _ => {}
        }
        let legacy = serde_json::json!({"program":program,"data":data.root(),"no_ui":false,"to":to,"now":now});
        std::fs::write(&record, serde_json::to_vec(&legacy).unwrap()).unwrap();
        let (mut w, seen) = dropping_from(ends, &program, false);
        w.bundles = Box::new(|| Ok(vec![]));
        if case.starts_with("rule19-") {
            w.clock = Box::new(|| 20_809 * 86_400);
        }
        if case == "old-list" {
            for bad in [
                envelope_of(&SECRET, &list.canonical()),
                envelope_of(&[9; 32], &releases::testing::co_signed(&list.canonical())),
            ] {
                std::fs::write(&saved, bad).unwrap();
                w.finish_cut_short(&own, &data, &log, trust);
                assert!(seen.borrow().is_empty() && record.exists());
            }
        }
        std::fs::write(&saved, envelope(&list)).unwrap();
        if case.starts_with("newer-") {
            let snapshot = envelope(&list);
            std::fs::write(path.join(GOING_BACK_LIST), &snapshot).unwrap();
            let mut journal = read_going_back(&record).unwrap();
            journal.list_sha256 = Some(list_hash(&snapshot));
            std::fs::write(&record, serde_json::to_vec(&journal).unwrap()).unwrap();
            let mut newer = list.clone();
            newer.sequence += 1;
            newer.min_supported = Some(now.into());
            match case {
                "newer-neither" => newer.min_supported = Some("0.31.15".into()),
                "newer-compact" => newer.releases[1].files[0].name = "SHA256SUMS".into(),
                "newer-allowed" => newer.min_supported = Some(to.into()),
                _ => {}
            }
            if case == "newer-node" {
                std::fs::create_dir_all(data.update()).unwrap();
                std::fs::write(data.update().join(crate::update::HELD_FILE), envelope(&newer)).unwrap();
            } else {
                std::fs::write(&saved, envelope(&newer)).unwrap();
            }
        }
        w.finish_cut_short(&own, &data, &log, trust);
        assert_eq!(seen.borrow().as_slice(), expected, "{case}");
        if matches!(case, "newer-neither" | "rule19-neither" | "unsafe-now" | "below-minimum") {
            assert!(record.exists() && !w.still_a_product());
            let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
            assert!(text.contains("6529.io/validator"), "{text}");
            return;
        }
        assert!(w.still_a_product() && !record.exists(), "{case}");
        if case == "too-far" || case == "refused-to" {
            let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
            assert_eq!(text.contains("this build requires both release signatures"), case == "too-far", "{text}");
            assert_eq!(text.contains("release list doesn't allow finishing"), case == "refused-to", "{text}");
        }
    }

    #[test]
    fn recovery_policy_after_uninstall_uses_the_snapshot_for_identity_and_newer_policy_as_a_veto() {
        for case in ["newer-minimum", "newer-compact", "newer-node"] {
            finish_removed(case, "0.31.14", "0.31.13", vec![0], &["install NEW"]);
        }
        finish_removed("newer-allowed", "0.31.14", "0.31.13", vec![0], &["install OLD"]);
    }

    #[test]
    fn recovery_policy_after_uninstall_names_manual_repair_when_neither_release_is_allowed() {
        finish_removed("newer-neither", "0.31.14", "0.31.13", vec![0], &[]);
    }

    #[test]
    fn update_rule19_rechecks_each_installer_after_the_uninstall_crosses_the_switch() {
        finish_removed("rule19-neither", "0.31.17", "0.31.16", vec![0], &[]);
        finish_removed("rule19-previous", "0.31.18", "0.31.17", vec![0], &["install NEW"]);
        finish_removed("rule19-current", "0.31.19", "0.31.18", vec![0], &["install OLD"]);
    }

    #[test]
    fn a_list_31_days_old_still_finishes_the_uninstall() {
        finish_removed("old-list", "0.31.14", "0.31.13", vec![0], &["install OLD"]);
    }

    #[test]
    fn recovery_never_restores_a_release_the_original_list_refuses() {
        finish_removed("unsafe-now", "0.31.14", "0.31.13", vec![1638], &["install OLD"]);
        finish_removed("below-minimum", "0.31.19", "0.31.18", vec![], &[]);
    }

    #[test]
    fn a_refused_or_damaged_destination_also_puts_the_removed_release_back() {
        for case in ["refused-to", "wrong-file"] {
            finish_removed(case, "0.31.14", "0.31.13", vec![0], &["install NEW"]);
        }
        finish_removed("later-floor", "0.31.14", "0.31.13", vec![0], &["install OLD"]);
        finish_removed("first-repair", "0.31.13", "0.31.12", vec![0], &["install OLD"]);
        finish_removed("too-far", "0.31.13", "0.31.11", vec![0], &["install NEW"]);
    }

    #[test]
    fn a_changed_or_unsigned_list_stops_the_uninstall_before_it_starts() {
        use super::super::tests::{envelope, envelope_of, SECRET};
        let (own, data, work, list) = drop_setup("changed-snapshot");
        let (data, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx = Ctx { data: &data, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let mut later = list.clone();
        later.sequence += 1;
        for other in [envelope(&later), envelope_of(&SECRET, &list.canonical())] {
            std::fs::write(own.join(super::super::LIST_FILE), other).unwrap();
            let (w, seen) = dropping(vec![], &work.join("validator.exe"));
            assert!(w.roll_back(&ctx, OLD).unwrap_err().contains("no longer matches"));
            assert!(!seen.borrow().iter().any(|s| s.starts_with("uninstall")));
            assert!(!own.join(KEPT).join(GOING_BACK_RECORD).exists());
            assert!(w.still_a_product());
        }
    }

    /// The record is read only from the updater's own folders, as SYSTEM's
    /// run reads it before it knows the program and the data folder
    /// ([`here`]), and only when it names the .msi's program.
    #[test]
    fn the_record_of_a_way_back_is_read_only_from_the_updaters_folder() {
        let parent = Temp::new("going-back-record");
        let own = parent.join("u");
        make_private_dir(&own).unwrap();
        make_private_dir(&own.join(KEPT)).unwrap();
        assert_eq!(going_back_in(&own), None);
        let r = GoingBack {
            program: PathBuf::from(r"C:\Program Files\6529 Validator\validator.exe"),
            data: PathBuf::from(r"C:\ProgramData\6529-validator"),
            no_ui: true,
            to: OLD.into(),
            now: NEW.into(),
            list_sha256: None,
            installed_for: None,
            app_sessions: Vec::new(),
            boot: 0,
            failed_runs: 0,
            last_run: 0,
        };
        std::fs::write(own.join(KEPT).join(GOING_BACK_RECORD), serde_json::to_vec(&r).unwrap()).unwrap();
        assert_eq!(going_back_in(&own), Some(r.clone()));
        let elsewhere = GoingBack { program: PathBuf::from(r"C:\tools\validator.exe"), ..r };
        std::fs::write(own.join(KEPT).join(GOING_BACK_RECORD), serde_json::to_vec(&elsewhere).unwrap()).unwrap();
        assert_eq!(going_back_in(&own), None);
        // A folder another account could have written in (as an
        // administrator can tell): nothing is read.
        if sys::admin_or_system() && !sys::system() {
            assert_eq!(going_back_in(&parent), None);
        }
    }

    /// An uninstall that Windows finishes at its restart (3010) leaves the
    /// files it couldn't move aside for Windows to remove then, and rc.26's
    /// installer would keep them. While Windows' operations for its restart
    /// are in the install folder, nothing is installed on top: the way back
    /// finishes after the restart, from its record. With none there, the
    /// files moved aside, rc.26 installs at once. A file held before the
    /// uninstall is a passing cause: the service starts again and it waits
    /// a minute.
    #[test]
    fn going_back_across_a_version_drop_never_installs_over_files_held_until_a_restart() {
        let (own, data, work, list) = drop_setup("drop-held");
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(Some(&own)));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        let program = work.join("validator.exe");
        let record = own.join(KEPT).join(GOING_BACK_RECORD);
        let (mut w, seen) = dropping(vec![3010, 0], &program);
        w.pending = |_| true;
        assert_eq!(w.roll_back(&ctx, OLD), Err(node_api::sm::auto::RESTART_TO_GO_BACK.into()));
        assert!(!seen.borrow().iter().any(|s| s.starts_with("install")), "{:?}", seen.borrow());
        assert!(record.is_file());
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains(
            "0.27.0 is uninstalled, and Windows removes its last files when it restarts: 0.1.0-rc.26 is installed \
             after the restart"
        ));
        // A run before the restart: nothing is installed over the files
        // Windows hasn't removed yet.
        let (mut w, seen) = dropping_from(vec![], &program, false);
        w.bundles = Box::new(|| Ok(Vec::new()));
        w.pending = |_| true;
        w.finish_cut_short(&own, &data_dir, &log, historical_trust());
        assert!(seen.borrow().is_empty() && record.is_file());
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains(
            "going back from 0.27.0 to 0.1.0-rc.26 waits for Windows to restart, which removes the last files of \
             0.27.0"
        ));
        // After the restart, nothing pending: rc.26 installed.
        let (mut w, seen) = dropping_from(vec![0], &program, false);
        w.bundles = Box::new(|| Ok(Vec::new()));
        w.finish_cut_short(&own, &data_dir, &log, historical_trust());
        assert_eq!(seen.borrow()[0], "install OLD");
        assert!(!record.exists());
        // 3010 with nothing of it pending in the install folder: rc.26
        // installs at once.
        let (w, seen) = dropping(vec![3010, 0, 0], &program);
        assert_eq!(w.roll_back(&ctx, OLD), Ok(()));
        assert!(seen.borrow().iter().any(|s| s == "install OLD"), "{:?}", seen.borrow());
        // 3010, then the entry's removal fails: still nothing is installed
        // before the restart, 0.27.0 neither.
        let (mut w, seen) = dropping(vec![3010, 1638], &program);
        w.pending = |_| true;
        assert_eq!(w.roll_back(&ctx, OLD), Err(node_api::sm::auto::RESTART_TO_GO_BACK.into()));
        assert!(!seen.borrow().iter().any(|s| s.starts_with("install")), "{:?}", seen.borrow());
        assert!(record.is_file());
        // Held before the uninstall: the service runs again, a minute's
        // wait, then the uninstall once nothing holds a file.
        let (mut w, seen) = dropping(vec![0, 0, 0], &program);
        let looks = std::cell::Cell::new(0);
        w.held_files = Box::new(move || {
            looks.set(looks.get() + 1);
            (looks.get() == 1)
                .then(|| r"C:\Program Files\6529 Validator\validator.exe is in use (Windows error 32)".into())
        });
        assert_eq!(w.roll_back(&ctx, OLD), Ok(()));
        assert_eq!(seen.borrow()[..5], ["stop", "ended", "start", "stop", "ended"]);
        // The real look: a file another program holds open, sharing
        // nothing, in the folder or below it; the app is left out, as the
        // .msi closes it.
        {
            use std::os::windows::fs::OpenOptionsExt;
            let folder = Temp::new("held-look");
            std::fs::create_dir_all(folder.join("geo")).unwrap();
            std::fs::write(folder.join("geo").join("a.mmdb"), b"x").unwrap();
            std::fs::write(folder.join(APP_EXE), b"the app").unwrap();
            // A scanner may read a file just written, for a moment.
            let pause = || std::thread::sleep(Duration::from_millis(100));
            let soon = |free: &dyn Fn() -> bool| (0..50).any(|_| free() || (pause(), false).1);
            assert!(soon(&|| held_file(&folder).is_none()), "{:?}", held_file(&folder));
            let hold = |p: PathBuf| {
                for _ in 0..50 {
                    match std::fs::OpenOptions::new().read(true).share_mode(0).open(&p) {
                        Ok(f) => return f,
                        Err(_) => pause(),
                    }
                }
                panic!("{} stays held", p.display())
            };
            let _app = hold(folder.join(APP_EXE));
            assert!(soon(&|| held_file(&folder).is_none()), "{:?}", held_file(&folder));
            let _geo = hold(folder.join("geo").join("a.mmdb"));
            let held = held_file(&folder).unwrap();
            assert!(held.ends_with("a.mmdb is in use (Windows error 32)"), "{held}");
        }
        // Held at every look: nothing is uninstalled, and it runs.
        let (mut w, seen) = dropping(vec![], &program);
        w.held_files = Box::new(|| Some("a file is in use".into()));
        let why = w.roll_back(&ctx, OLD).unwrap_err();
        assert_eq!(why, "a file is in use, so 0.27.0 isn't uninstalled this time");
        assert_eq!(seen.borrow().iter().filter(|s| *s == "start").count(), BACK_RUNS as usize);
        assert!(!seen.borrow().iter().any(|s| s.starts_with("uninstall")));
        // A validator.exe left of 0.27.0 beside rc.26's release.json: said,
        // and the way back fails.
        let (mut w, _) = dropping(vec![0, 0, 0], &program);
        w.release_program = |_| false;
        assert_eq!(w.roll_back(&ctx, OLD).unwrap_err(), node_api::sm::auto::FILE_LEFT);
        let text = std::fs::read_to_string(own.join("updater.log")).unwrap();
        assert!(text.contains("isn't the program its release.json lists: Windows kept another file there"));
    }

    /// Windows' operations for its next restart, read from its own record,
    /// count in the install folder and below it, by path without case.
    #[test]
    fn windows_operations_for_its_restart_are_read_by_folder() {
        let folder = Path::new(r"C:\Program Files\6529 Validator");
        let ops = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // A file deleted at the restart: the path, then an empty one.
        assert!(pending_in(&ops(&[r"\??\c:\program files\6529 VALIDATOR\validator.exe", ""]), folder));
        assert!(pending_in(&ops(&[r"\??\C:\Program Files\6529 Validator\geo\a.mmdb", ""]), folder));
        // Moved aside, or another folder: not in it.
        assert!(!pending_in(&ops(&[r"\??\C:\Config.Msi\3f2a.rbf", ""]), folder));
        assert!(!pending_in(&ops(&[r"\??\C:\Program Files\6529 Validator Updater\x.exe", ""]), folder));
        assert!(!pending_in(&[], folder));
        // This Windows' own list reads whatever it holds.
        let _ = renames_pending_in(folder);
    }

    /// Windows Installer's registry keys write a GUID packed; the product
    /// codes the updater uninstalls come from there. Both lists read on
    /// any Windows, with the validator installed or not. The codes are the
    /// installers' own.
    #[test]
    fn windows_installers_lists_are_read_by_their_codes() {
        assert_eq!(packed_guid(MSI_UPGRADE_CODE).as_deref(), Some("3A61E3DD64D8E554FADB7FAC1161C0F2"));
        assert_eq!(unpacked_guid("3A61E3DD64D8E554FADB7FAC1161C0F2").as_deref(), Some(MSI_UPGRADE_CODE));
        // rc.3's product code, on a tester's laptop.
        let rc3 = "{D54BA4BB-548B-45BE-B841-A9190335FD07}";
        assert_eq!(packed_guid(rc3).as_deref(), Some("BB4AB45DB845EB548B149A913053DF70"));
        assert_eq!(unpacked_guid("bb4ab45db845eb548b149a913053df70").as_deref(), Some(rc3));
        assert_eq!(packed_guid(&rc3.to_ascii_lowercase()).as_deref(), Some("BB4AB45DB845EB548B149A913053DF70"));
        for bad in [
            "",
            "D54BA4BB-548B-45BE-B841-A9190335FD07",
            "{D54BA4BB-548B45BE-B841-A9190335FD07}",
            "{G54BA4BB-548B-45BE-B841-A9190335FD07}",
        ] {
            assert_eq!(packed_guid(bad), None, "{bad}");
        }
        assert_eq!(unpacked_guid("BB4AB45DB845EB548B149A913053DF7"), None);
        assert_eq!(unpacked_guid("BB4AB45DB845EB548B149A913053DF7X"), None);
        assert!(installed_products().is_ok());
        assert!(installed_bundles().is_ok());
        let msi = include_str!("../../../../packaging/windows/validator.wxs");
        let setup = include_str!("../../../../packaging/windows/setup.wxs");
        assert!(msi.contains(&format!("UpgradeCode=\"{}\"", MSI_UPGRADE_CODE.trim_matches(['{', '}']))));
        assert!(setup.contains(&format!("UpgradeCode=\"{}\"", BUNDLE_UPGRADE_CODE.trim_matches(['{', '}']))));
        // The .msi keeps the updater and the app's Start at login on an
        // uninstall that is the first half of going back.
        assert_eq!(GOING_BACK, "GOING_BACK=1");
        assert!(msi.contains(r#"<Property Id="GOING_BACK" Secure="yes" />"#));
        for step in ["ForgetLogin", "RemoveUpdater"] {
            let row = msi.lines().find(|l| l.contains(&format!("<Custom Action=\"{step}\""))).unwrap();
            assert!(row.contains("AND GOING_BACK &lt;&gt; &quot;1&quot;"), "{row}");
        }
    }

    #[test]
    fn a_way_back_cut_short_between_its_renames_is_found_again() {
        let own = Temp::new("settle");
        let a = file_of(b"installer of A");
        // The way back moved aside, and the new one never put in place.
        put(&own.join(KEPT).join("back.old"), A, b"installer of A");
        assert_eq!(kept_back(&own, A, Some(&a)), Ok((own.join(KEPT).join(BACK).join(NAME), a.clone())));
        assert!(!own.join(KEPT).join("back.old").exists());
    }

    #[test]
    fn a_record_longer_than_any_the_updater_writes_is_not_read() {
        let d = Temp::new("record");
        let a = file_of(b"installer of A");
        let r = serde_json::to_string(&record(A, &a)).unwrap();
        std::fs::write(d.join("short.json"), &r).unwrap();
        assert_eq!(read_record(&d.join("short.json")), Some(record(A, &a)));
        // The same record after a field of 64 KiB: whole, it would read.
        let long = format!("{{\"pad\":\"{}\",{}", "x".repeat(MAX_RECORD as usize), &r[1..]);
        assert!(Previous::parse(long.as_bytes()).is_ok());
        std::fs::write(d.join("long.json"), long).unwrap();
        assert_eq!(read_record(&d.join("long.json")), None, "cut at the limit, so not JSON");
    }

    #[test]
    fn only_6529s_signature_passes() {
        assert_eq!(signed_by_6529(Ok("6529 Collection LLC".into())), Ok(()));
        assert_eq!(
            signed_by_6529(Ok("Someone\nElse".into())).unwrap_err(),
            "the installer is signed by SomeoneElse, not 6529 Collection LLC"
        );
        assert_eq!(
            signed_by_6529(Err("the installer has no signature".into())).unwrap_err(),
            "the installer has no signature"
        );
        assert_eq!(plain(&"x".repeat(200)).len(), 80);
    }

    /// An unsigned file is refused (or, in a test-feed build, not checked,
    /// and the log says so). `VALIDATOR_TEST_SETUP`, a path to a release's
    /// signed Setup.exe, adds: signed by 6529, and a copy with one byte
    /// changed is not trusted.
    #[test]
    fn authenticode_names_6529_and_refuses_an_unsigned_or_changed_file() {
        let d = Temp::new("authenticode");
        let plain_exe = d.join("plain.exe");
        std::fs::write(&plain_exe, b"MZ not a program").unwrap();
        assert_eq!(sys::authenticode_signer(&plain_exe).unwrap_err(), "the installer has no signature");
        let (mut w, _) = with_setup(vec![]);
        w.signer = sys::authenticode_signer;
        w.dir = Some(d.to_path_buf());
        if releases::TEST_FEED {
            assert_eq!(w.check_file(&plain_exe), Ok(()));
            let log = std::fs::read_to_string(d.join("updater.log")).unwrap();
            assert!(log.contains("This is a test-feed build, so the Authenticode signature of"), "{log}");
        } else {
            assert_eq!(w.check_file(&plain_exe).unwrap_err(), "the installer has no signature");
        }
        if let Some(setup) = std::env::var_os("VALIDATOR_TEST_SETUP").map(PathBuf::from) {
            assert_eq!(sys::authenticode_signer(&setup).unwrap(), SIGNER);
            let mut bytes = std::fs::read(&setup).unwrap();
            let file = file_of(&bytes);
            let stage = |source: &Path| {
                super::super::copy_checked(
                    std::fs::File::open(source).unwrap(),
                    &d.join(WORK),
                    &file.name,
                    file.size,
                    &file.sha256,
                )
            };
            let staged = stage(&setup).unwrap();
            assert_eq!(w.check_release(&staged, "0.1.0-rc.26"), Ok(()));
            assert_eq!(std::fs::read(&staged).unwrap(), bytes);
            let at = bytes.len() / 2;
            bytes[at] ^= 1;
            let changed = d.join("changed.exe");
            std::fs::write(&changed, bytes).unwrap();
            assert!(stage(&changed).is_err());
            assert!(!staged.exists());
            if !releases::TEST_FEED {
                assert!(w.check_release(&changed, "0.1.0-rc.26").is_err());
            }
            let e = sys::authenticode_signer(&changed).unwrap_err();
            assert!(e.starts_with("Windows doesn't trust the installer's signature (0x"), "{e}");
        }
    }

    #[test]
    fn a_folder_another_account_can_change_is_never_used() {
        const FULL: u32 = 0x1F_01FF;
        const READ: u32 = 0x12_00A9;
        let ours = Folder {
            plain: true,
            owner: Who::Admins,
            list: Some(vec![
                Entry::Allow(FULL, Who::System),
                Entry::Allow(FULL, Who::Admins),
                Entry::Allow(READ, Who::Other),
                Entry::Allow(READ, Who::Other),
                Entry::Deny,
            ]),
        };
        assert_eq!(why_not_used(&ours), None);
        let with = |f: &dyn Fn(&mut Folder)| {
            let mut x = ours.clone();
            f(&mut x);
            why_not_used(&x)
        };
        assert_eq!(with(&|f| f.plain = false), Some("isn't a plain folder"));
        assert_eq!(with(&|f| f.owner = Who::Other), Some("isn't owned by SYSTEM or the administrators"));
        assert_eq!(with(&|f| f.owner = Who::System), None);
        assert_eq!(with(&|f| f.list = None), Some("has no list of permissions, so every account may change it"));
        let opened = Some("lets accounts other than SYSTEM and the administrators change it");
        // %ProgramData%'s own entries: Users may add files and folders, and
        // whoever makes one has full control of it.
        assert_eq!(with(&|f| f.list.as_mut().unwrap().push(Entry::Allow(0x116, Who::Other))), opened);
        assert_eq!(with(&|f| f.list.as_mut().unwrap().push(Entry::Allow(0x1000_0000, Who::Other))), opened);
        assert_eq!(with(&|f| f.list.as_mut().unwrap().push(Entry::Allow(0x0004_0000, Who::Other))), opened);
        assert_eq!(with(&|f| f.list.as_mut().unwrap().push(Entry::Unknown)), opened);
    }

    /// The updater's folder, and kept and work in it, are SYSTEM's and the
    /// administrators' alone: another account that may only read one is
    /// refused too, since it could hold a file there open or locked. The
    /// two files the service shows have their own list.
    #[test]
    fn the_updaters_folders_are_systems_and_the_administrators_alone() {
        const FULL: u32 = 0x1F_01FF;
        let private = Folder {
            plain: true,
            owner: Who::Admins,
            list: Some(vec![Entry::Allow(FULL, Who::System), Entry::Allow(FULL, Who::Admins)]),
        };
        assert_eq!(why_not_private(&private), None);
        let with = |e: Entry| {
            let mut f = private.clone();
            f.list.as_mut().unwrap().push(e);
            f
        };
        let read = with(Entry::Allow(0x12_00A9, Who::Other));
        assert_eq!(why_not_used(&read), None, "a program's folder may be read");
        assert_eq!(why_not_private(&read), Some("lets accounts other than SYSTEM and the administrators open it"));
        assert_eq!(why_not_private(&with(Entry::Allow(0x10_0000, Who::Other))), why_not_private(&read));
        assert_eq!(why_not_private(&with(Entry::Unknown)), why_not_used(&with(Entry::Unknown)));
        assert_eq!(why_not_private(&with(Entry::Deny)), None);
        assert_eq!(
            why_not_private(&Folder { owner: Who::Other, ..private.clone() }),
            why_not_used(&Folder { owner: Who::Other, ..private })
        );
        assert_eq!(PRIVATE_SDDL, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        let sid = crate::service::service_sid(crate::service::SERVICE_NAME);
        assert_eq!(shown_sddl(&sid), format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sid})"));
        assert!(!shown_sddl(&sid).contains("BU"), "no Users entry");
    }

    /// The removal of the updater waits for a run that holds its lock, then
    /// its folders, and for no longer than it is told; no lock file is no
    /// lock. The lock is where the run takes it.
    #[test]
    fn the_removal_waits_for_a_run_that_holds_the_lock() {
        let parent = Temp::new("lock");
        let own = parent.join("6529-validator-updater");
        assert_eq!(wait_unlocked(&own.join(KEPT).join(LOCK), Duration::ZERO), Ok(()), "no folder: no run");
        make_private_dir(&own).unwrap();
        let kept = make_kept(&own).unwrap();
        let lock = kept.join(LOCK);
        assert_eq!(wait_unlocked(&lock, Duration::ZERO), Ok(()), "no lock file");
        let take = || {
            let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&lock).unwrap();
            f.try_lock().unwrap();
            f
        };
        let run = take();
        let e = wait_unlocked(&lock, Duration::from_secs(1)).unwrap_err();
        assert!(e.starts_with("a run of the updater still holds") && e.ends_with("after 1 seconds"), "{e}");
        drop(run);
        assert_eq!(wait_unlocked(&lock, Duration::ZERO), Ok(()));
        // A run that ends while the removal waits.
        let run = take();
        let ends = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(700));
            drop(run);
        });
        assert_eq!(wait_unlocked(&lock, Duration::from_secs(20)), Ok(()));
        ends.join().unwrap();
        // The folders a run holds, which it lets go of just after its lock,
        // and folders that fail the run's checks, where no run holds
        // anything (both need an administrator's rights to tell).
        if sys::admin_or_system() {
            let held = hold_private(&own).unwrap();
            let e = wait_unlocked(&lock, Duration::from_secs(1)).unwrap_err();
            assert!(e.contains("still holds") && e.contains("6529-validator-updater after"), "{e}");
            drop(held);
            assert_eq!(wait_unlocked(&lock, Duration::ZERO), Ok(()));
            let other = Temp::new("lock-other");
            std::fs::create_dir(other.join(KEPT)).unwrap();
            let lock = other.join(KEPT).join(LOCK);
            let run = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&lock).unwrap();
            run.try_lock().unwrap();
            assert_eq!(wait_unlocked(&lock, Duration::ZERO), Ok(()), "not a folder a run would use");
            drop(run);
        }
        let (w, _) = with_setup(vec![]);
        let dir = crate::service::windows_updater_dir();
        assert_eq!(w.lock_file(Path::new(&dir)), PathBuf::from(crate::service::updater_lock()));
    }

    /// The updater's folder and kept\ are held open for the whole run: no
    /// one can delete or rename them meanwhile, while the run still makes,
    /// renames and removes what is in them. Needs an administrator's full
    /// rights, as the updater's folders do.
    #[test]
    fn a_held_folder_cant_be_deleted_or_renamed() {
        if !sys::admin_or_system() {
            eprintln!("skipped: not run as an administrator with full rights");
            return;
        }
        let parent = Temp::new("held");
        let own = parent.join("6529-validator-updater");
        own_dir_at(&own).unwrap();
        let kept = make_kept(&own).unwrap();
        let held = [hold_private(&own).unwrap(), hold_private(&kept).unwrap()];
        // The run's own work in them goes on.
        super::super::write_whole(&kept, "x.json", b"{}").unwrap();
        std::fs::rename(kept.join("x.json"), kept.join("y.json")).unwrap();
        std::fs::remove_file(kept.join("y.json")).unwrap();
        put(&kept.join("back.new"), A, b"installer of A");
        replace_dir(&kept.join("back.new"), &kept.join(BACK)).unwrap();
        make_private_dir(&own.join(WORK)).unwrap();
        std::fs::remove_dir_all(own.join(WORK)).unwrap();
        // Nobody deletes or renames the folders themselves.
        assert!(std::fs::rename(&own, parent.join("moved")).is_err());
        assert!(std::fs::rename(&kept, own.join("moved")).is_err());
        assert!(std::fs::remove_dir_all(&own).is_err());
        assert!(own.is_dir() && kept.is_dir());
        drop(held);
        std::fs::rename(&own, parent.join("moved")).unwrap();
    }

    /// Makes folders as the updater makes its own, in the temporary folder.
    /// Needs an administrator's full rights, as the updater does.
    #[test]
    fn a_missing_folder_is_made_with_its_list_and_any_other_is_refused() {
        if !sys::admin_or_system() {
            eprintln!("skipped: not run as an administrator with full rights");
            return;
        }
        let parent = Temp::new("own");
        let own = parent.join("6529-validator-updater");
        own_dir_at(&own).unwrap();
        let f = sys::folder(&own).unwrap();
        assert_eq!((f.plain, f.owner), (true, Who::Admins));
        let list = sys::dacl_sddl(&own).unwrap();
        assert!(list.starts_with("D:P"), "protected, none of the parent's: {list}");
        for ace in ["(A;OICI;FA;;;SY)", "(A;OICI;FA;;;BA)"] {
            assert!(list.contains(ace), "{ace} in {list}");
        }
        assert_eq!(list.matches("(A;").count(), 2, "nobody else, not even to read: {list}");
        // There already, with kept and work as the updater makes them (the
        // administrators', closed to everyone else): used as they are.
        let kept = make_kept(&own).unwrap();
        make_private_dir(&own.join(WORK)).unwrap();
        for dir in [&kept, &own.join(WORK)] {
            assert_eq!(sys::folder(dir).unwrap().owner, Who::Admins);
            assert_eq!(sys::dacl_sddl(dir).unwrap().matches("(A;").count(), 2);
        }
        own_dir_at(&own).unwrap();
        let refused = |path: &Path| own_dir_at(path).unwrap_err();
        // A kept or work folder that Users may read is refused, and stays
        // for an administrator to look at; the words name the command that
        // removes the task before the folder.
        for sub in [KEPT, WORK, AGAIN] {
            if !own.join(sub).exists() {
                make_private_dir(&own.join(sub)).unwrap();
            }
            std::fs::remove_dir(own.join(sub)).unwrap();
            sys::make_dir(&own.join(sub), "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)").unwrap();
            let e = refused(&own);
            assert!(
                e.contains(&format!("{sub} lets accounts other than SYSTEM and the administrators open it")),
                "{e}"
            );
            assert!(e.ends_with(FOLDER_FIX) && e.contains("validator service remove-updater"), "{e}");
            assert!(own.join(sub).is_dir());
            std::fs::remove_dir(own.join(sub)).unwrap();
        }
        own_dir_at(&own).unwrap();
        // The folder of an earlier build, which Users and the service could
        // read, is refused.
        let earlier = parent.join("earlier");
        let sid = crate::service::service_sid(crate::service::SERVICE_NAME);
        let old = format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;{sid})");
        sys::make_dir(&earlier, &old).unwrap();
        assert!(refused(&earlier).contains("open it"));
        // A folder Users may change.
        let open = parent.join("open");
        sys::make_dir(&open, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)").unwrap();
        assert!(refused(&open).contains("lets accounts other than SYSTEM and the administrators change it"));
        // A folder made the usual way takes its parent's list, and the
        // account that made it usually owns it. Made in a folder Users may
        // read, as ProgramData is, it is refused: an administrator's own
        // account owns it, and as SYSTEM, Users may read it. Not in the
        // temporary folder: SYSTEM's is SYSTEM's and the administrators'
        // alone, so a folder SYSTEM makes there passes, as it should.
        let shared = parent.join("shared");
        sys::make_dir(&shared, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)").unwrap();
        let usual = shared.join("usual");
        std::fs::create_dir(&usual).unwrap();
        let e = refused(&usual);
        assert!(e.contains("so the updater doesn't use it"), "{e}");
        if sys::system() {
            assert!(e.contains("lets accounts other than SYSTEM and the administrators open it"), "{e}");
        }
        // Found there already where the updater makes its own copies (work,
        // kept and the folders in it): refused the same way, never used.
        let e = make_private_dir(&usual).unwrap_err();
        assert!(e.contains("so the updater doesn't use it") && e.ends_with(FOLDER_FIX), "{e}");
        std::fs::create_dir(usual.join(KEPT)).unwrap();
        assert!(make_kept(&usual).unwrap_err().contains("so the updater doesn't use it"));
        assert!(hold_private(&usual).is_err());
        // A file, or a link to the updater's own folder.
        std::fs::write(parent.join("a-file"), b"x").unwrap();
        assert!(refused(&parent.join("a-file")).contains("isn't a plain folder"));
        assert!(make_private_dir(&parent.join("a-file")).unwrap_err().contains("isn't a plain folder"));
        let link = parent.join("link");
        if std::os::windows::fs::symlink_dir(&own, &link).is_ok() {
            assert!(refused(&link).contains("isn't a plain folder"));
            assert!(make_private_dir(&link).unwrap_err().contains("isn't a plain folder"));
            assert!(check_data_dir(&link).unwrap_err().contains("isn't a plain folder"), "the .msi's own words");
            std::fs::remove_dir(&link).unwrap();
        } else {
            eprintln!("skipped the link part: this account can't make links");
        }
        // The data folder: one the installer never set up (no logs and run
        // of the administrators', each with its file) isn't installed over;
        // nor one with a link directly in it, which the validator's
        // service could have put there, as the .msi refuses it.
        let data = parent.join("data");
        sys::make_dir(&data, PRIVATE_SDDL).unwrap();
        let e = check_data_dir(&data).unwrap_err();
        assert!(
            e.contains(r"\logs isn't there") && e.ends_with("Run the 6529 Validator installer again, which sets it up"),
            "{e}"
        );
        if std::os::windows::fs::symlink_dir(&own, data.join("run")).is_ok() {
            let e = check_data_dir(&data).unwrap_err();
            assert!(e.contains(r"\run is a link or a junction") && e.contains("cmd /c rmdir"), "{e}");
            std::fs::remove_dir(data.join("run")).unwrap();
        } else {
            eprintln!("skipped the link part: this account can't make links");
        }
        // The two files the service shows: their own list, the service read.
        let status = own.join("status.json");
        std::fs::write(&status, b"{}").unwrap();
        shown_to_validator(&status).unwrap();
        let list = sys::dacl_sddl(&status).unwrap();
        assert!(list.starts_with("D:P") && list.contains(&sid) && !list.contains(";BU)"), "{list}");
        assert_eq!(list.matches("(A;").count(), 3, "{list}");
    }

    #[test]
    fn a_process_list_requires_success_and_a_buffer() {
        use windows_sys::Win32::System::RemoteDesktop::WTS_PROCESS_INFOW;

        let entry = std::mem::MaybeUninit::<WTS_PROCESS_INFOW>::uninit();
        assert!(!sys::process_list_available(0, std::ptr::null()));
        assert!(!sys::process_list_available(1, std::ptr::null()));
        assert!(!sys::process_list_available(0, entry.as_ptr()));
        assert!(sys::process_list_available(1, entry.as_ptr()));
    }

    #[test]
    fn the_app_counts_in_a_users_session_at_its_installed_path_only() {
        let app = Path::new(r"C:\Program Files\6529 Validator\validator-app.exe");
        let seen = [
            (0, app.to_path_buf()),
            (1, PathBuf::from(r"C:\PROGRAM FILES\6529 VALIDATOR\VALIDATOR-APP.EXE")),
            (1, app.to_path_buf()),
            (2, PathBuf::from(r"D:\build\validator-app.exe")),
            (3, app.to_path_buf()),
        ];
        assert_eq!(sessions_running(&seen, app), [1, 3], "never the services' session 0, nor another copy");
        assert_eq!(closed_in(&[1, 3], &[3]), [1]);
        assert_eq!(closed_in(&[1, 3], &[1, 3]), Vec::<u32>::new());
        assert_eq!(closed_in(&[], &[2]), Vec::<u32>::new());
    }

    /// Windows' list of processes, read only: this test's own program runs
    /// in this session (none when the tests run as a service, in session
    /// 0), and a program that isn't there runs nowhere.
    #[test]
    fn the_sessions_of_a_program_come_from_windows_list_of_processes() {
        assert!(sys::app_sessions(Path::new(r"C:\no\such\validator-app.exe")).is_empty());
        let mine = sys::app_sessions(&std::env::current_exe().unwrap());
        assert!(mine.len() <= 1 && !mine.contains(&0), "{mine:?}");
    }

    /// The .msi closes the app in every session; the updater opens it
    /// again where it ran before the installer and doesn't now, whatever
    /// the installer's end, and leaves a session where it still runs.
    #[test]
    fn the_app_opens_again_where_the_installer_closed_it() {
        let own = Temp::new("app-own");
        let program = PathBuf::from(r"C:\Program Files\6529 Validator\validator.exe");
        let app = program.with_file_name("validator-app.exe");
        let run = |ends: Vec<Result<u32, String>>, looks: Vec<Vec<u32>>| {
            let (mut w, _) = with_setup(ends);
            w.program = program.clone();
            let looks = RefCell::new(VecDeque::from(looks));
            let asked = Rc::new(RefCell::new(Vec::new()));
            let (asked_in, opened) = (asked.clone(), Rc::new(RefCell::new(Vec::new())));
            let opened_in = opened.clone();
            w.apps = Box::new(move |p| {
                asked_in.borrow_mut().push(p.to_path_buf());
                looks.borrow_mut().pop_front().expect("a look nobody expected")
            });
            w.open_app = Box::new(move |s, p| {
                opened_in.borrow_mut().push((s, p.to_path_buf()));
                if s == 2 {
                    Err("Windows error 1008".into())
                } else {
                    Ok(())
                }
            });
            let (data, list, log) = (node_api::DataDir::new(&*own), feed(&[]), Log::new(None));
            let ctx =
                Ctx { data: &data, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
            let end = w.run_quiet(&ctx, Path::new("Setup.exe"), B, B).map_err(NotNow::back_words);
            (end, asked.take(), opened.take())
        };
        // Open in 1, 2 and 3 before; still in 3 after: opened in 1 and 2,
        // and a session where it can't be opened doesn't stop the others.
        let (end, asked, opened) = run(vec![Ok(0)], vec![vec![1, 2, 3], vec![3]]);
        assert_eq!(end, Ok(0));
        assert_eq!(asked, [app.clone(), app.clone()]);
        assert_eq!(opened, [(1, app.clone()), (2, app.clone())]);
        // A failed install closed it too, and the release before is back.
        let (_, _, opened) = run(vec![Ok(1603)], vec![vec![4], vec![]]);
        assert_eq!(opened, [(4, app.clone())]);
        // Not open anywhere: one look, nothing opened.
        let (_, asked, opened) = run(vec![Ok(0)], vec![vec![]]);
        assert_eq!((asked.len(), opened.len()), (1, 0));
        // An installer that couldn't start closed nothing.
        let (end, asked, opened) = run(vec![Err("Windows error 2".into())], vec![vec![1]]);
        assert_eq!(end, Err("the installer couldn't start (Windows error 2)".into()));
        assert_eq!((asked.len(), opened.len()), (1, 0));
    }

    /// The folder of the updater's program, made as `service install` makes
    /// it, in the temporary folder: the administrators', its own list. One
    /// made the usual way, with the list it takes from its parent, is
    /// refused. Needs an administrator's full rights, as the install does.
    #[test]
    fn the_updaters_program_folder_has_its_own_list() {
        assert!(!running_as_system() || sys::admin_or_system());
        if !sys::admin_or_system() {
            eprintln!("skipped: not run as an administrator with full rights");
            return;
        }
        let parent = Temp::new("program");
        let dir = parent.join("6529 Validator Updater");
        make_program_dir(&dir).unwrap();
        assert_eq!(sys::folder(&dir).unwrap().owner, Who::Admins);
        let list = sys::dacl_sddl(&dir).unwrap();
        assert!(list.starts_with("D:P"), "protected, none of the parent's: {list}");
        for ace in ["(A;OICI;FA;;;SY)", "(A;OICI;FA;;;BA)", "(A;OICI;0x1200a9;;;BU)"] {
            assert!(list.contains(ace), "{ace} in {list}");
        }
        assert_eq!(list.matches("(A;").count(), 3, "{list}");
        make_program_dir(&dir).unwrap();
        // Made the usual way in a folder every signed-in account may
        // change, as the root of a second drive is: an administrator's own
        // account owns it, and as SYSTEM, those accounts may change it. Not
        // in the temporary folder: SYSTEM's is SYSTEM's and the
        // administrators' alone, so a folder SYSTEM makes there passes.
        let shared = parent.join("shared");
        sys::make_dir(&shared, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;AU)").unwrap();
        let usual = shared.join("usual");
        std::fs::create_dir(&usual).unwrap();
        let e = make_program_dir(&usual).unwrap_err();
        assert!(e.contains("so the updater doesn't use it") && e.ends_with(FOLDER_FIX), "{e}");
        if sys::system() {
            assert!(e.contains("lets accounts other than SYSTEM and the administrators change it"), "{e}");
        }
    }

    /// A file of the validator's, as SYSTEM reads it: the file itself, of
    /// one name, in the data folder as Windows resolves both, owned by the
    /// service, SYSTEM, the administrators or the updater's own account.
    #[test]
    fn a_validators_file_is_read_only_as_its_own_file_in_its_folder() {
        let folder = r"\\?\C:\ProgramData\6529-validator";
        let ok = NodeFile {
            link: false,
            names: 1,
            path: format!(r"{folder}\run\update\ready.json"),
            folder: folder.into(),
            owner: Owner::Service,
        };
        assert_eq!(why_not_node_file(&ok), None);
        assert_eq!(why_not_node_file(&NodeFile { owner: Owner::Updater, ..ok.clone() }), None);
        let refused = |f: NodeFile| why_not_node_file(&f);
        assert_eq!(refused(NodeFile { link: true, ..ok.clone() }), Some("a link"));
        assert_eq!(refused(NodeFile { names: 2, ..ok.clone() }), Some("a file with more than one name"));
        assert_eq!(refused(NodeFile { owner: Owner::Other, ..ok.clone() }), Some("owned by another account"));
        // A link higher up in the path took it elsewhere.
        for elsewhere in
            [r"\\?\C:\Windows\System32\config\SAM", r"\\?\C:\ProgramData\6529-validator-updater\state.json", folder]
        {
            let f = NodeFile { path: elsewhere.into(), ..ok.clone() };
            assert_eq!(refused(f), Some("outside the validator's data folder"), "{elsewhere}");
        }
        // Windows compares paths without case.
        let upper = NodeFile { path: ok.path.to_uppercase(), folder: format!(r"{folder}\"), ..ok.clone() };
        assert_eq!(why_not_node_file(&upper), None);
    }

    /// The real checks on files in a temporary folder: the validator's file
    /// reads; a second name for a file elsewhere (a hard link), a link to a
    /// folder higher up in the path, elsewhere or even inside the data
    /// folder, and a link to a file are refused. The links need the right
    /// to make them, which an administrator has; without it those parts are
    /// skipped. A path that isn't below the data folder is never opened.
    #[test]
    fn a_link_or_a_second_name_in_the_data_folder_is_refused() {
        let (data, elsewhere) = (Temp::new("node-data"), Temp::new("node-elsewhere"));
        std::fs::write(data.join("ready.json"), b"{}").unwrap();
        assert_eq!(crate::updater::read_node_file(&data, &data.join("ready.json"), 10).unwrap(), b"{}");
        std::fs::write(elsewhere.join("secret"), b"only SYSTEM may read this").unwrap();
        std::fs::hard_link(elsewhere.join("secret"), data.join("hard.json")).unwrap();
        let e = crate::updater::open_node_file(&data, &data.join("hard.json")).unwrap_err();
        assert_eq!(e.to_string(), "a file with more than one name");
        if std::os::windows::fs::symlink_dir(&*elsewhere, data.join("run")).is_ok() {
            std::fs::write(elsewhere.join("ready.json"), b"{}").unwrap();
            let e = crate::updater::open_node_file(&data, &data.join("run").join("ready.json")).unwrap_err();
            assert_eq!(e.to_string(), LINK_IN_PATH);
            std::fs::remove_dir(data.join("run")).unwrap();
            // To a folder inside the data folder: as Windows resolves it the
            // file is in the folder, and the link is still refused.
            std::fs::create_dir(data.join("real")).unwrap();
            std::fs::write(data.join("real").join("ready.json"), b"{}").unwrap();
            std::os::windows::fs::symlink_dir(data.join("real"), data.join("run")).unwrap();
            let e = crate::updater::open_node_file(&data, &data.join("run").join("ready.json")).unwrap_err();
            assert_eq!(e.to_string(), LINK_IN_PATH);
            assert!(crate::updater::open_node_file(&data, &data.join("real").join("ready.json")).is_ok());
            std::fs::remove_dir(data.join("run")).unwrap();
        } else {
            eprintln!("skipped the link part: this account can't make links");
        }
        if std::os::windows::fs::symlink_file(elsewhere.join("secret"), data.join("link.json")).is_ok() {
            assert!(crate::updater::open_node_file(&data, &data.join("link.json")).is_err(), "a link");
        } else {
            eprintln!("skipped the link part: this account can't make links");
        }
        assert!(crate::updater::open_node_file(&data, &data).is_err(), "a folder");
        std::fs::create_dir(data.join("dir")).unwrap();
        assert!(crate::updater::open_node_file(&data, &data.join("dir")).is_err(), "a folder");
        // Only a path below the data folder, part by part.
        for p in [elsewhere.join("secret"), data.join("..").join("x"), data.join("real").join("..").join("hard.json")] {
            let e = crate::updater::open_node_file(&data, &p).unwrap_err();
            assert_eq!(e.to_string(), "outside the validator's data folder", "{}", p.display());
        }
    }

    /// The holder's Go back request ([`install::GO_BACK_FILE`]) through the
    /// real reader, as SYSTEM's run reads it: a junction anywhere in its
    /// path, a second name, a folder by its name and a file too large are
    /// refused; and what is read is the file opened, even when the path is
    /// replaced between the checks and the read.
    #[test]
    fn the_go_back_request_is_read_by_its_handle_with_no_link_followed() {
        use std::io::Read;
        let (data, elsewhere) = (Temp::new("ask-data"), Temp::new("ask-elsewhere"));
        let dir = install::dir(&data);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(install::GO_BACK_FILE);
        let read = |p: &Path| crate::updater::read_node_file(&data, p, install::GO_BACK_MAX);
        std::fs::write(&path, b"{}").unwrap();
        assert_eq!(read(&path).unwrap(), b"{}");
        // Too large; a folder by its name.
        std::fs::write(&path, vec![b' '; install::GO_BACK_MAX as usize + 1]).unwrap();
        assert_eq!(read(&path).unwrap_err().to_string(), "larger than expected");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(read(&path).is_err(), "a folder");
        std::fs::remove_dir(&path).unwrap();
        // A second name for a file elsewhere.
        std::fs::write(elsewhere.join("secret"), b"only SYSTEM may read this").unwrap();
        std::fs::hard_link(elsewhere.join("secret"), &path).unwrap();
        assert_eq!(read(&path).unwrap_err().to_string(), "a file with more than one name");
        std::fs::remove_file(&path).unwrap();
        // run\update a junction, to a folder elsewhere or inside the data
        // folder: refused either way.
        for target in [elsewhere.join("update"), data.join("real")] {
            std::fs::create_dir_all(&target).unwrap();
            std::fs::write(target.join(install::GO_BACK_FILE), b"{}").unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            let made = std::process::Command::new("cmd")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&dir)
                .arg(&target)
                .output()
                .unwrap();
            assert!(made.status.success(), "{made:?}");
            assert_eq!(read(&path).unwrap_err().to_string(), LINK_IN_PATH, "{}", target.display());
            std::fs::remove_dir(&dir).unwrap();
            std::fs::create_dir_all(&dir).unwrap();
        }
        // Replaced after the open: the bytes read are the file opened.
        std::fs::write(&path, b"first").unwrap();
        let mut f = crate::updater::open_node_file(&data, &path).unwrap();
        std::fs::write(dir.join("other"), b"second").unwrap();
        let swapped = std::fs::rename(dir.join("other"), &path);
        let mut got = Vec::new();
        f.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"first", "renamed over: {swapped:?}");
    }

    /// The folder the .msi installed the program in, whose program becomes
    /// the updater's copy that SYSTEM runs: Program Files' own entries
    /// (Windows' installer service's, the creator's) pass; a folder any
    /// user may change, as on a drive whose root lets them, or another
    /// account's, doesn't.
    #[test]
    fn the_installed_programs_folder_is_checked_before_its_program_is_taken() {
        const FULL: u32 = 0x1F_01FF;
        let pf = Folder {
            plain: true,
            owner: Who::System,
            list: Some(vec![
                Entry::Allow(FULL, Who::Installer),
                Entry::Allow(FULL, Who::System),
                Entry::Allow(FULL, Who::Admins),
                Entry::Allow(0x12_00A9, Who::Other),
                Entry::Allow(0x1000_0000, Who::Creator),
            ]),
        };
        assert_eq!(why_not_installed(&pf), None);
        assert!(why_not_used(&pf).is_some(), "the updater's own folders admit neither");
        assert_eq!(why_not_installed(&Folder { owner: Who::Installer, ..pf.clone() }), None);
        assert!(why_not_installed(&Folder { owner: Who::Other, ..pf.clone() }).is_some());
        assert!(why_not_installed(&Folder { plain: false, ..pf.clone() }).is_some());
        let mut d = pf.clone();
        d.list.as_mut().unwrap().push(Entry::Allow(0x13_01BF, Who::Other));
        assert_eq!(
            why_not_installed(&d),
            Some("lets accounts other than SYSTEM, the administrators and Windows' installer change it")
        );
        // Read only: Program Files' Common Files passes; a folder made the
        // usual way in the temporary folder, this account's, doesn't.
        let common = PathBuf::from(std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()))
            .join("Common Files");
        if common.is_dir() {
            assert_eq!(installed_folder_refusal(&common), None);
        }
        let t = Temp::new("installed");
        let e = installed_folder_refusal(&t).unwrap();
        assert!(e.contains("so the automatic updater doesn't take its program from it"), "{e}");
    }

    /// config.toml put back on going back never writes through a link in
    /// its place: the link is replaced, never followed, and the file it
    /// named is untouched. Making the link needs the right to make links,
    /// which an administrator and SYSTEM have and a service account of a
    /// CI runner may not: then this test says it is skipped. The release's
    /// Windows box steps run it as SYSTEM.
    #[test]
    fn config_toml_is_put_back_never_through_a_link() {
        let (data, elsewhere) = (Temp::new("put-link-data"), Temp::new("put-link-elsewhere"));
        std::fs::write(elsewhere.join("secret"), b"only SYSTEM may change this").unwrap();
        if let Err(e) = std::os::windows::fs::symlink_file(elsewhere.join("secret"), data.join("config.toml")) {
            eprintln!("skipped: this account can't make links ({e})");
            return;
        }
        let (w, _) = with_setup(vec![]);
        w.put_config(&data, b"before", None).unwrap();
        assert_eq!(std::fs::read(elsewhere.join("secret")).unwrap(), b"only SYSTEM may change this");
        let m = std::fs::symlink_metadata(data.join("config.toml")).unwrap();
        assert!(m.is_file() && !m.file_type().is_symlink());
        assert_eq!(std::fs::read(data.join("config.toml")).unwrap(), b"before");
        let names: Vec<_> = std::fs::read_dir(&*data).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["config.toml"], "nothing beside it");
    }

    /// config.toml put back on going back: written whole, with the list
    /// every file made in the data folder takes from it; a folder in its
    /// place stops it, and nothing is left beside it. On any account (the
    /// link case is the test above).
    #[test]
    fn config_toml_is_put_back_whole_with_the_folders_list() {
        let (data, elsewhere) = (Temp::new("put-data"), Temp::new("put-elsewhere"));
        let left = || -> Vec<String> {
            let mut n: Vec<String> =
                std::fs::read_dir(&*data).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into()).collect();
            n.sort();
            n
        };
        std::fs::write(data.join("config.toml"), b"now").unwrap();
        let (w, _) = with_setup(vec![]);
        w.put_config(&data, b"before", None).unwrap();
        assert_eq!(std::fs::read(data.join("config.toml")).unwrap(), b"before");
        assert_eq!(left(), ["config.toml"], "nothing beside it");
        // Its list is the one a file made there the usual way takes.
        std::fs::write(data.join("usual"), b"x").unwrap();
        let list = |p: &Path| {
            let s = owner_and_list_sddl(p);
            s[s.find("D:").unwrap()..].to_string()
        };
        assert_eq!(list(&data.join("config.toml")), list(&data.join("usual")));
        std::fs::remove_file(data.join("usual")).unwrap();
        // Missing: made.
        std::fs::remove_file(data.join("config.toml")).unwrap();
        w.put_config(&data, b"again", None).unwrap();
        assert_eq!(std::fs::read(data.join("config.toml")).unwrap(), b"again");
        // A folder in its place: refused, left as it is, nothing beside it.
        std::fs::remove_file(data.join("config.toml")).unwrap();
        std::fs::create_dir(data.join("config.toml")).unwrap();
        assert!(w.put_config(&data, b"before", None).unwrap_err().starts_with("config.toml couldn't be put back"));
        assert!(data.join("config.toml").is_dir());
        assert_eq!(left(), ["config.toml"], "the new file is gone");
        assert!(put_in_data(&data, r"..\config.toml", b"x").is_err(), "a plain name only");
        // Open in another program (the node reading it, a scanner), and
        // read-only: replaced all the same.
        std::fs::remove_dir(data.join("config.toml")).unwrap();
        std::fs::write(data.join("config.toml"), b"now").unwrap();
        let reader = std::fs::File::open(data.join("config.toml")).unwrap();
        w.put_config(&data, b"before", None).unwrap();
        drop(reader);
        assert_eq!(std::fs::read(data.join("config.toml")).unwrap(), b"before");
        let mut ro = std::fs::metadata(data.join("config.toml")).unwrap().permissions();
        ro.set_readonly(true);
        std::fs::set_permissions(data.join("config.toml"), ro).unwrap();
        w.put_config(&data, b"again", None).unwrap();
        assert_eq!(std::fs::read(data.join("config.toml")).unwrap(), b"again");
        assert_eq!(left(), ["config.toml"]);
        // Only SYSTEM's run, and only over a data folder that passes the
        // .msi's check: nothing is written otherwise.
        let (mut w2, _) = with_setup(vec![]);
        w2.data_check = |_| Err("the folder isn't a plain folder".into());
        assert_eq!(w2.put_config(&data, b"x", None).unwrap_err(), DATA_DIR_STOPS_BACK);
        w2.as_system = || false;
        assert_eq!(w2.put_config(&data, b"x", None).unwrap_err(), ONLY_SYSTEM);
        assert_eq!(std::fs::read(data.join("config.toml")).unwrap(), b"again");
        // The data folder itself a junction: opened as itself and refused.
        let linked = elsewhere.join("data-link");
        let made = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&linked)
            .arg(&*data)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let e = w.put_config(&linked, b"x", None).unwrap_err();
        assert!(e.contains(LINK_IN_PATH), "{e}");
        std::fs::remove_dir(&linked).unwrap();
        assert_eq!(std::fs::read(data.join("config.toml")).unwrap(), b"again");
    }

    /// Going back on Windows puts config.toml back through the real system:
    /// it says it can, and the file is back before the release before's
    /// Setup.exe runs, not after.
    #[test]
    fn going_back_puts_config_toml_back_before_the_installer_runs() {
        let (own, data) = (Temp::new("config-back-own"), Temp::new("config-back-data"));
        let (a, b) = (file_of(b"installer of A"), file_of(b"installer of B"));
        let list = feed(&[(B, &b), (A, &a)]);
        let (data_dir, log) = (node_api::DataDir::new(&*data), Log::new(None));
        let ctx =
            Ctx { data: &data_dir, own: &own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
        put(&own.join(KEPT).join(BACK), A, b"installer of A");
        std::fs::write(data.join("config.toml"), b"what B wrote").unwrap();
        let (mut w, _) = with_setup(vec![]);
        assert!(w.puts_config(), "Windows puts config.toml back");
        let seen = Rc::new(RefCell::new(Vec::new()));
        let (seen_in, config) = (seen.clone(), data.join("config.toml"));
        w.run = Box::new(move |_, _, _| {
            seen_in.borrow_mut().push(std::fs::read(&config).unwrap());
            Ok(0)
        });
        w.roll_back_config(&ctx, A, Some((b"what A had", None))).unwrap();
        assert_eq!(*seen.borrow(), [b"what A had".to_vec()], "back before Setup.exe ran");
        assert_eq!(std::fs::read(data.join("config.toml")).unwrap(), b"what A had");
    }

    /// What the validator's service can tell of the updater's folders: a
    /// folder it may read at all as the updater's own, or one another
    /// account owns, would stop the updater; folders that aren't there, or
    /// that it can't read, say nothing.
    #[test]
    fn the_service_sees_folders_that_would_stop_the_updater() {
        let t = Temp::new("stop-folders");
        let none = t.join("none");
        assert_eq!(folders_stop_updater(&none, &none, &none), None, "nothing there");
        // A folder made the usual way: this account's, open to it.
        assert_eq!(folders_stop_updater(&none, &none, &t), Some(StopFolder::Updater), "its own folder");
        assert_eq!(folders_stop_updater(&none, &t, &none), Some(StopFolder::Installed), "the installed one");
        assert_eq!(folders_stop_updater(&t, &none, &none), Some(StopFolder::Updater), "its program's");
    }

    /// After a Go back by hand to a release before the updater, the
    /// updater deletes its own task by its path, and says its program
    /// stays.
    #[test]
    fn the_updater_takes_its_task_off_by_its_path() {
        let argv = task_removal();
        assert_eq!(argv[0], crate::service::system_program("schtasks"));
        assert!(argv[0].to_ascii_lowercase().ends_with(r"\system32\schtasks.exe"), "{argv:?}");
        assert_eq!(argv[1..].join(" "), r"/Delete /TN \6529 Validator\Update /F");
        assert!(no_ui(r#""C:\Program Files\6529 Validator\validator.exe" run --no-ui --data-dir "C:\d""#));
        assert!(!no_ui(r#""C:\Program Files\6529 Validator\validator.exe" run --data-dir "C:\no-ui""#));
    }

    #[test]
    fn the_installed_program_is_never_the_one_that_runs_the_installer() {
        let exe = std::env::current_exe().unwrap();
        assert!(same_file(&exe, &exe));
        assert!(!same_file(&exe, &Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")));
        assert!(!same_file(&exe, Path::new(r"C:\no\such\validator.exe")));
    }
}
