//! Windows: the service `6529-validator` (the .msi's), Windows' UAC prompt
//! for Stop and Start, the per-user Run value, one app per user, WebView2.

use crate::autostart::{approved, run_command, APPROVED_KEY, RUN_KEY, RUN_VALUE};
use crate::control::{self, Command, Manager};
use crate::instance::{self, Answer, Claim, Place, Verdict};
use crate::mend::{self, Failure};
use crate::pages::Os;
use crate::state::Service;
use crate::{Args, Setup};
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, SetLastError, ERROR_ALREADY_EXISTS, ERROR_CANCELLED, ERROR_MORE_DATA,
    ERROR_SUCCESS, HANDLE, HWND, LPARAM, RECT, WAIT_OBJECT_0,
};
use windows_sys::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DwmSetWindowAttribute, DWMWA_CLOAK, DWMWA_CLOAKED};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    AddAccessAllowedAce, GetLengthSid, GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor,
    SetSecurityDescriptorDacl, TokenUser, ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, SECURITY_ATTRIBUTES,
    SECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteKeyValueW, RegDeleteValueW, RegGetValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ, RRF_RT_DWORD,
    RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    CreateEventExW, GetCurrentProcess, GetCurrentThreadId, GetExitCodeProcess, OpenEventW, OpenProcessToken, SetEvent,
    WaitForSingleObject, EVENT_ALL_ACCESS, EVENT_MODIFY_STATE, INFINITE, SYNCHRONIZATION_SYNCHRONIZE,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, ShellExecuteW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, DestroyWindow, EnumThreadWindows, GetClassNameW, GetSystemMetrics, GetWindowRect,
    GetWindowTextLengthW, IsWindowVisible, MessageBoxW, SetWindowPos, ASFW_ANY, IDNO, IDYES, MB_ICONINFORMATION,
    MB_ICONWARNING, MB_OK, MB_SETFOREGROUND, MB_YESNOCANCEL, SM_CXSMICON, SWP_NOACTIVATE, SWP_NOMOVE,
    SWP_NOOWNERZORDER, SWP_NOZORDER, SW_HIDE, SW_SHOWNORMAL,
};

/// No console window for a program the app runs.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

pub(super) fn app_dir_impl() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join(crate::NAME)
}

/// The app's own program.
fn exe() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("validator-app.exe"))
}

/// Where the validator is: the service's folder (or `--data-dir`), and
/// `validator.exe` beside the app, as the .msi installs them.
pub fn setup(args: &Args) -> Setup {
    let program_data = std::env::var("ProgramData").ok();
    let data_dir = args.data_dir.clone().unwrap_or_else(|| crate::windows_data_dir(program_data.as_deref()));
    let validator = exe().parent().map(|d| d.join("validator.exe")).unwrap_or_else(|| PathBuf::from("validator.exe"));
    Setup { data_dir, manager: Manager::WindowsService { validator }, os: Os::Windows }
}

/// Whether this is an installed app (the .msi's, `validator.exe` beside
/// it) using the installed validator: only then does its first run turn
/// Start at login on. A build run from elsewhere never touches the Run key
/// by itself.
pub fn installed(args: &Args) -> bool {
    args.data_dir.is_none() && exe().parent().is_some_and(|d| d.join("validator.exe").is_file())
}

/// Nothing to set up on Windows: the .msi did it. No log lines.
///
/// # Errors
///
/// Never.
pub fn prepare(_setup: &Setup) -> Result<Vec<String>, super::NotPrepared> {
    Ok(Vec::new())
}

/// What the app found of the validator's agent when it opened: macOS's
/// LaunchAgent only.
pub fn agent_seen() -> Option<control::AgentSeen> {
    None
}

/// The holder's own Start, Stop or Restart worked: nothing to forget here
/// (macOS's first sighting of its agent switched off).
pub fn holder_chose() {}

/// The service's state, as the service manager reports it to any user.
pub fn service_state(_setup: &Setup) -> Service {
    use windows_service::service::{ServiceAccess, ServiceStartType, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let Ok(m) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return Service::Unknown;
    };
    let s = match m.open_service(control::WINDOWS_SERVICE, ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG) {
        Ok(s) => s,
        // ERROR_SERVICE_DOES_NOT_EXIST
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => return Service::Missing,
        Err(_) => return Service::Unknown,
    };
    match s.query_status().map(|st| st.current_state) {
        Ok(ServiceState::Running) => Service::Running,
        Ok(ServiceState::Stopped | ServiceState::Paused) => match s.query_config().map(|c| c.start_type) {
            Ok(ServiceStartType::AutoStart) => Service::Down,
            Ok(_) => Service::Stopped,
            Err(_) => Service::Down,
        },
        // Inventory A2: a stop under way read as "Starting".
        Ok(ServiceState::StopPending | ServiceState::PausePending) => Service::Stopping,
        Ok(_) => Service::Changing,
        Err(_) => Service::Unknown,
    }
}

/// Runs one command: elevated through Windows' UAC prompt, or plainly.
///
/// # Errors
///
/// The prompt was declined, the program could not start, or it failed.
pub fn run(cmd: &Command) -> Result<(), String> {
    if cmd.elevated {
        return run_elevated(cmd);
    }
    let out = std::process::Command::new(&cmd.program)
        .args(&cmd.args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("{}: {e}", cmd.program.display()))?;
    if out.status.success() {
        return Ok(());
    }
    Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
}

fn run_elevated(cmd: &Command) -> Result<(), String> {
    let verb = wide("runas");
    let file = wide(&cmd.program);
    let params = wide(control::windows_args(&cmd.args));
    // SAFETY: the structure is zeroed, sized and filled with pointers to
    // NUL-terminated wide strings that live until the call returns.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_HIDE;
    // SAFETY: as above.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        // SAFETY: no other call in between.
        let e = unsafe { GetLastError() };
        if e == ERROR_CANCELLED {
            return Err("Windows' permission prompt was closed, so nothing changed.".into());
        }
        return Err(format!("{} could not start (Windows error {e}).", cmd.program.display()));
    }
    let process: HANDLE = info.hProcess;
    if process.is_null() {
        return Ok(());
    }
    let mut code = 0u32;
    // SAFETY: a process handle ShellExecuteExW opened for us, closed once.
    unsafe {
        WaitForSingleObject(process, INFINITE);
        GetExitCodeProcess(process, &mut code);
        CloseHandle(process);
    }
    if code == 0 {
        Ok(())
    } else {
        Err(format!("validator {} ended with exit code {code}.", cmd.args.join(" ")))
    }
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: a key this program opened.
        unsafe { RegCloseKey(self.0) };
    }
}

fn open_key(path: &str, access: u32) -> Option<Key> {
    let path = wide(path);
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: a NUL-terminated name and an out pointer.
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, access, &mut key) };
    (rc == ERROR_SUCCESS).then_some(Key(key))
}

fn read_value(key: &Key, name: &str) -> Option<Vec<u8>> {
    let name = wide(name);
    let mut size = 0u32;
    // SAFETY: a size query, then a read into a buffer of that size.
    unsafe {
        if RegQueryValueExW(
            key.0,
            name.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        if RegQueryValueExW(key.0, name.as_ptr(), std::ptr::null(), std::ptr::null_mut(), buf.as_mut_ptr(), &mut size)
            != ERROR_SUCCESS
        {
            return None;
        }
        buf.truncate(size as usize);
        Some(buf)
    }
}

fn wide_text(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units).trim_end_matches('\0').to_string()
}

/// Whether the app starts at login: the Run value is there and Task
/// Manager has not switched it off.
pub fn autostart_enabled() -> bool {
    let Some(run) = open_key(RUN_KEY, KEY_QUERY_VALUE) else { return false };
    if read_value(&run, RUN_VALUE).is_none() {
        return false;
    }
    let flag = open_key(APPROVED_KEY, KEY_QUERY_VALUE).and_then(|k| read_value(&k, RUN_VALUE));
    approved(flag.as_deref())
}

/// The Run value's program, if it is set.
fn autostart_command() -> Option<String> {
    let run = open_key(RUN_KEY, KEY_QUERY_VALUE)?;
    read_value(&run, RUN_VALUE).map(|b| wide_text(&b))
}

/// Starts the app at login, or not.
///
/// # Errors
///
/// The registry refused.
pub fn set_autostart(on: bool) -> Result<(), String> {
    let run = open_key(RUN_KEY, KEY_SET_VALUE).ok_or("the Run key could not be opened")?;
    let name = wide(RUN_VALUE);
    if on {
        let data = wide(run_command(&exe()));
        let bytes = u32::try_from(data.len() * 2).map_err(|_| "too long")?;
        // SAFETY: a NUL-terminated REG_SZ of `bytes` bytes.
        let rc = unsafe { RegSetValueExW(run.0, name.as_ptr(), 0, REG_SZ, data.as_ptr().cast(), bytes) };
        if rc != ERROR_SUCCESS {
            return Err(format!("the Run value could not be written (error {rc})"));
        }
        // Task Manager's "Disabled", if it was set, would keep it off.
        let approved_key = wide(APPROVED_KEY);
        // SAFETY: NUL-terminated names; a missing value is fine.
        unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, approved_key.as_ptr(), name.as_ptr()) };
    } else {
        // SAFETY: a NUL-terminated name; a missing value is fine.
        unsafe { RegDeleteValueW(run.0, name.as_ptr()) };
    }
    Ok(())
}

/// After an update or a move: the Run value names this program again.
pub fn refresh_autostart() {
    if let Some(cmd) = autostart_command() {
        if cmd != run_command(&exe()) && installed(&Args::default()) {
            let _ = set_autostart(true);
        }
    }
}

/// Opens a web link in the default browser.
pub fn open_external(url: &str) {
    if !super::is_web_link(url) {
        return;
    }
    let (verb, file) = (wide("open"), wide(url));
    // SAFETY: NUL-terminated wide strings.
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
    }
}

/// A value under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`.
fn windows_version_value(name: &str, dword: bool) -> Option<String> {
    let key = wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let value = wide(name);
    let mut buf = [0u16; 128];
    let mut size = u32::try_from(std::mem::size_of_val(&buf)).ok()?;
    let flags = if dword { RRF_RT_REG_DWORD } else { RRF_RT_REG_SZ };
    // SAFETY: NUL-terminated names and a buffer of `size` bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    if dword {
        return Some((u32::from(buf[0]) | (u32::from(buf[1]) << 16)).to_string());
    }
    let len = (size as usize / 2).min(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]).trim_end_matches('\0').to_string())
}

/// The proxy of this Windows user's Internet Options, as Windows keeps it
/// (`ProxyServer`: `127.0.0.1:7890`, or `http=...;https=...;socks=...`),
/// while `ProxyEnable` is 1; `None` while it is off. A proxy program in
/// system-proxy mode sets them. The service runs as its own account and
/// can't read them, so the app tells it ([`crate::api::Api::system_proxy`]).
pub fn user_proxy_server() -> Option<String> {
    let key = wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    // Ok(bytes), or Err(the size it needs) when the buffer is too small.
    let get = |name: &str, flags: u32, buf: &mut [u16]| -> Option<Result<usize, usize>> {
        let value = wide(name);
        let mut size = u32::try_from(std::mem::size_of_val(buf)).ok()?;
        // SAFETY: NUL-terminated names and a buffer of `size` bytes.
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                value.as_ptr(),
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        match rc {
            ERROR_SUCCESS => Some(Ok(size as usize)),
            ERROR_MORE_DATA => Some(Err(size as usize)),
            _ => None,
        }
    };
    // A DWORD, or 4 bytes of REG_BINARY as some programs write it.
    let mut on = [0u16; 2];
    get("ProxyEnable", RRF_RT_DWORD, &mut on)?.ok()?;
    if (u32::from(on[0]) | (u32::from(on[1]) << 16)) != 1 {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let size = match get("ProxyServer", RRF_RT_REG_SZ, &mut buf)? {
        Ok(n) => n,
        // A long list of protocols: once more, as large as it says.
        Err(need) => {
            buf = vec![0u16; need / 2 + 1];
            get("ProxyServer", RRF_RT_REG_SZ, &mut buf)?.ok()?
        }
    };
    let len = (size / 2).min(buf.len());
    let server = String::from_utf16_lossy(&buf[..len]).trim_end_matches('\0').trim().to_string();
    (!server.is_empty()).then_some(server)
}

/// The Windows user the .msi let open the validator, as it recorded it in
/// HKLM\SOFTWARE\6529\Validator, `InstalledFor` (B136); readable by every
/// user, unlike the validator's folder.
pub fn installed_for() -> Option<String> {
    let key = wide(r"SOFTWARE\6529\Validator");
    let value = wide("InstalledFor");
    let mut buf = [0u16; 260];
    let mut size = u32::try_from(std::mem::size_of_val(&buf)).ok()?;
    // SAFETY: NUL-terminated names and a buffer of `size` bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let len = (size as usize / 2).min(buf.len());
    let name = String::from_utf16_lossy(&buf[..len]).trim_end_matches('\0').trim().to_string();
    (!name.is_empty()).then_some(name)
}

/// This Windows user's SID (B136), from the process's own token:
/// `GetTokenInformation(TokenUser)` and `ConvertSidToStringSidW`, never a
/// program's words, which Windows translates and its console code page
/// garbles.
fn this_user_sid() -> Result<String, String> {
    let failed = |what: &str| {
        // SAFETY: right after the call that failed.
        format!("{what}: Windows error {}", unsafe { GetLastError() })
    };
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the process's own token, for reading, closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(failed("OpenProcessToken"));
    }
    let mut len = 0u32;
    // SAFETY: a size query; it fails with the size it needs.
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len) };
    // u64s: aligned for TOKEN_USER and the SID after it.
    let mut user = vec![0u64; (len as usize).div_ceil(8).max(1)];
    let bytes = u32::try_from(user.len() * 8).unwrap_or(u32::MAX);
    // SAFETY: a buffer of `bytes` bytes.
    let read = unsafe { GetTokenInformation(token, TokenUser, user.as_mut_ptr().cast(), bytes, &mut len) };
    let read = if read == 0 { Err(failed("GetTokenInformation")) } else { Ok(()) };
    // SAFETY: the token opened above, closed once.
    unsafe { CloseHandle(token) };
    read?;
    // SAFETY: GetTokenInformation(TokenUser) wrote a TOKEN_USER at the
    // buffer's start, whose SID points into the same buffer.
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: a valid SID (above); Windows allocates the string, freed below.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(failed("ConvertSidToStringSidW"));
    }
    let mut n = 0usize;
    // SAFETY: a NUL-terminated string Windows wrote; read up to its NUL.
    while unsafe { *text.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: `n` UTF-16 units before the NUL, then freed once with
    // LocalFree, as ConvertSidToStringSidW asks.
    let sid_text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, n) });
    unsafe { LocalFree(text.cast()) };
    Ok(sid_text)
}

/// Lets this Windows user open the validator (B136): `validator.exe service
/// add-user --sid <this user>`, through Windows' UAC prompt, which asks for
/// an administrator's approval.
///
/// # Errors
///
/// No validator beside the app, the prompt was declined, or the command
/// failed.
pub fn allow_this_user(setup: &Setup) -> Result<(), String> {
    let sid = this_user_sid()?;
    let program = validator_program(setup).ok_or_else(|| "no validator.exe beside the app".to_string())?;
    run(&control::add_user_command(program, &sid))
}

/// "Windows 10.0 build 26100.2894 (24H2)", for a report (Windows 11 still
/// calls itself 10.0 there).
pub fn os_version() -> String {
    let v = |n: &str, d: bool| windows_version_value(n, d);
    let major = v("CurrentMajorVersionNumber", true).unwrap_or_else(|| "?".into());
    let minor = v("CurrentMinorVersionNumber", true).unwrap_or_else(|| "?".into());
    let build = v("CurrentBuild", false).unwrap_or_else(|| "?".into());
    let ubr = v("UBR", true).map(|u| format!(".{u}")).unwrap_or_default();
    let display = v("DisplayVersion", false).map(|d| format!(" ({d})")).unwrap_or_default();
    format!("Windows {major}.{minor} build {build}{ubr}{display}")
}

/// Puts `text` on the clipboard (Report a problem, the Log view's copy):
/// the app's own call, so the web view asks for no permission.
///
/// # Errors
///
/// The clipboard is busy or refused the text.
pub fn copy_text(text: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    /// `CF_UNICODETEXT`.
    const UNICODE_TEXT: u32 = 13;
    let units = wide(text);
    let bytes = units.len() * 2;
    // SAFETY: the clipboard is opened, filled with one moveable block of
    // `bytes` bytes holding NUL-terminated UTF-16, and closed; the block
    // belongs to the clipboard once SetClipboardData takes it, and is freed
    // here when it doesn't.
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err(format!("the clipboard is busy (Windows error {})", GetLastError()));
        }
        let done = (|| {
            if EmptyClipboard() == 0 {
                return Err(format!("the clipboard refused (Windows error {})", GetLastError()));
            }
            let block = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if block.is_null() {
                return Err("no memory for the clipboard".to_string());
            }
            let p = GlobalLock(block).cast::<u16>();
            if p.is_null() {
                GlobalFree(block);
                return Err("the clipboard's memory could not be locked".to_string());
            }
            std::ptr::copy_nonoverlapping(units.as_ptr(), p, units.len());
            GlobalUnlock(block);
            if SetClipboardData(UNICODE_TEXT, block).is_null() {
                GlobalFree(block);
                return Err(format!("the clipboard refused the text (Windows error {})", GetLastError()));
            }
            Ok(())
        })();
        CloseClipboard();
        done
    }
}

/// The user's Downloads folder.
pub fn downloads_dir() -> PathBuf {
    std::env::var_os("USERPROFILE").map(PathBuf::from).unwrap_or_else(std::env::temp_dir).join("Downloads")
}

/// Opens `dir` in Explorer (the service's log folder). The .msi lets the
/// account that installed it read the folder; for any other account
/// Explorer asks for an administrator itself.
///
/// # Errors
///
/// It is not there (or not for this Windows user), or Explorer could not be
/// started.
pub fn open_folder(dir: &std::path::Path) -> Result<(), String> {
    if !dir.is_dir() {
        return Err(format!("{} is not there, or this Windows user may not see it", dir.display()));
    }
    let (verb, file) = (wide("open"), wide(dir));
    // SAFETY: NUL-terminated wide strings.
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecuteW's result is an error code of 32 or less.
    if (r as isize) <= 32 {
        return Err(format!("Explorer could not open {} (error {})", dir.display(), r as isize));
    }
    Ok(())
}

/// The app's event in the user's session: the name every release since
/// rc.5 uses, so that a copy of any of them finds the others.
pub const INSTANCE_NAME: &str = r"Local\6529 Validator app";

/// One app per user and session: the named event, held while the app runs.
pub struct Instance(HANDLE);

// SAFETY: an event handle, used from any thread.
unsafe impl Send for Instance {}

impl Instance {
    /// From here on the app starts nothing more (instance::quitting). The
    /// event itself goes with the process, and the .msi ends a copy that
    /// hangs (CloseApp).
    pub fn let_go(&self) {
        instance::now_quitting();
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: our handle, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// `SECURITY_DESCRIPTOR_REVISION` (winnt.h).
const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

/// A security descriptor whose list grants the signed-in user, and no one
/// else, the event. Windows' default list for an object made by a copy
/// started as administrator grants Administrators and SYSTEM only, so a
/// normal start could not open the event (ERROR_ACCESS_DENIED); with this
/// list both are the same user and share it. It grants all of the event's
/// access, so that an earlier release, which asks for all of it, opens it
/// too and finds this copy running.
struct UserOnly {
    // The list the descriptor points to.
    _acl: Vec<u32>,
    sd: Box<SECURITY_DESCRIPTOR>,
}

impl UserOnly {
    fn new() -> Result<UserOnly, String> {
        let failed = |what: &str| {
            // SAFETY: right after the call that failed.
            format!("{what}: Windows error {}", unsafe { GetLastError() })
        };
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the process's own token, for reading, closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(failed("OpenProcessToken"));
        }
        let mut len = 0u32;
        // SAFETY: a size query; it fails with the size it needs.
        unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len) };
        // u64s: aligned for TOKEN_USER and the SID after it.
        let mut user = vec![0u64; (len as usize).div_ceil(8).max(1)];
        let bytes = u32::try_from(user.len() * 8).unwrap_or(u32::MAX);
        // SAFETY: a buffer of `bytes` bytes.
        let read = unsafe { GetTokenInformation(token, TokenUser, user.as_mut_ptr().cast(), bytes, &mut len) };
        let read = if read == 0 { Err(failed("GetTokenInformation")) } else { Ok(()) };
        // SAFETY: the token opened above, closed once.
        unsafe { CloseHandle(token) };
        read?;
        // SAFETY: GetTokenInformation(TokenUser) wrote a TOKEN_USER at the
        // buffer's start, whose SID points into the same buffer.
        let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        // SAFETY: a valid SID (above).
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        let acl_len = std::mem::size_of::<ACL>() + std::mem::size_of::<ACCESS_ALLOWED_ACE>()
            - std::mem::size_of::<u32>()
            + sid_len;
        let mut acl = vec![0u32; acl_len.div_ceil(4)];
        let acl_bytes = u32::try_from(acl.len() * 4).map_err(|_| "the list is too long".to_string())?;
        // SAFETY: a plain C structure, filled by InitializeSecurityDescriptor.
        let mut sd: Box<SECURITY_DESCRIPTOR> = Box::new(unsafe { std::mem::zeroed() });
        let psd = (&mut *sd as *mut SECURITY_DESCRIPTOR).cast::<c_void>();
        // SAFETY: a DWORD-aligned buffer of `acl_bytes` bytes for the list,
        // which copies the SID in; the descriptor points to the list, which
        // `UserOnly` keeps alive with it.
        unsafe {
            if InitializeAcl(acl.as_mut_ptr().cast(), acl_bytes, ACL_REVISION) == 0 {
                return Err(failed("InitializeAcl"));
            }
            if AddAccessAllowedAce(acl.as_mut_ptr().cast(), ACL_REVISION, EVENT_ALL_ACCESS, sid) == 0 {
                return Err(failed("AddAccessAllowedAce"));
            }
            if InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION) == 0 {
                return Err(failed("InitializeSecurityDescriptor"));
            }
            if SetSecurityDescriptorDacl(psd, 1, acl.as_ptr().cast(), 0) == 0 {
                return Err(failed("SetSecurityDescriptorDacl"));
            }
        }
        Ok(UserOnly { _acl: acl, sd })
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&*self.sd as *const SECURITY_DESCRIPTOR).cast_mut().cast(),
            bInheritHandle: 0,
        }
    }
}

/// The first app of this session holds the name, and `on_show` runs
/// (always with [`Answer::Show`]) whenever another start asks to be shown.
/// A later one, or one whose check failed (crate::instance), exits after
/// asking the other to show its window (unless this one was only starting
/// in the tray). With the log's line. Asking sets the first's event: it
/// never starts a program.
///
/// Unlike the Mac's, a later copy never takes over and shows no notice.
/// The .msi ends every running copy of the app before it installs another
/// (validator.wxs, CloseApp), so a newer release doesn't meet an older copy
/// that still runs. And the event carries no answer, so a later copy can't
/// tell a first copy that doesn't answer.
pub fn single_instance(background: bool, on_show: impl Fn(Answer) + Send + 'static) -> instance::Checked<Instance> {
    let (held, line) = single_instance_named(INSTANCE_NAME, background, on_show);
    instance::Checked { held, line, notice: None, again: None }
}

/// Where the app runs from: always where the .msi installed it (the
/// disk image and macOS's temporary copy are macOS's, crate::instance).
pub fn place() -> Place {
    Place::Lasting
}

/// [`single_instance`] with the event `event_name` (tests use their own).
fn single_instance_named(
    event_name: &str,
    background: bool,
    on_show: impl Fn(Answer) + Send + 'static,
) -> (Option<Instance>, String) {
    let name = wide(event_name);
    let security = UserOnly::new();
    let attributes = security.as_ref().ok().map(UserOnly::attributes);
    let attributes_ptr = attributes.as_ref().map_or(std::ptr::null(), |a| a as *const SECURITY_ATTRIBUTES);
    // SAFETY: an auto-reset event, not signalled, with a NUL-terminated
    // name; the attributes, if any, live until the call returns. Only the
    // access the app uses: wait for it, and set it.
    let (event, error) = unsafe {
        SetLastError(0);
        let event = CreateEventExW(attributes_ptr, name.as_ptr(), 0, SYNCHRONIZATION_SYNCHRONIZE | EVENT_MODIFY_STATE);
        (event, GetLastError())
    };
    let claim = match (event.is_null(), error) {
        (true, e) => Claim::Failed(instance::windows_error(e)),
        (false, ERROR_ALREADY_EXISTS) => Claim::Held,
        (false, _) => Claim::First,
    };
    let security_note = security.as_ref().err().map(|why| format!(" (with Windows' default security: {why})"));
    match instance::verdict(&claim, background) {
        Verdict::Run => {
            let waiter = event as usize;
            std::thread::spawn(move || {
                // SAFETY: the event lives as long as the process (a failed
                // wait, on a handle closed after all, ends the thread).
                while unsafe { WaitForSingleObject(waiter as *mut c_void, INFINITE) } == WAIT_OBJECT_0 {
                    on_show(Answer::Show);
                }
            });
            let line = instance::line(&claim, event_name, None) + security_note.as_deref().unwrap_or("");
            (Some(Instance(event)), line)
        }
        Verdict::Exit { show_other } => {
            let shown = show_other.then(|| show_other_copy(event, &name));
            if !event.is_null() {
                // SAFETY: our handle, closed once.
                unsafe { CloseHandle(event) };
            }
            let line = instance::line(&claim, event_name, shown) + security_note.as_deref().unwrap_or("");
            (None, line)
        }
    }
}

/// Asks the copy that holds the event to show its window: through this
/// copy's handle, or, without one (the check failed), by opening the event
/// only to set it.
fn show_other_copy(event: HANDLE, name: &[u16]) -> bool {
    // SAFETY: plain calls on handles this function holds; `name` is
    // NUL-terminated.
    unsafe {
        AllowSetForegroundWindow(ASFW_ANY);
        if !event.is_null() {
            return SetEvent(event) != 0;
        }
        let other = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
        if other.is_null() {
            return false;
        }
        let set = SetEvent(other) != 0;
        CloseHandle(other);
        set
    }
}

/// Tells `on_failure` of each failure WebView2 reports for `webview`
/// (`ProcessFailed`, with its reason and exit code when the runtime gives
/// them). It runs on the window's thread, inside WebView2's callback, so it
/// should only pass the failure on.
///
/// # Errors
///
/// WebView2 refused the handler.
pub fn watch_webview(webview: &wry::WebView, on_failure: impl Fn(Failure) + 'static) -> Result<(), String> {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2ProcessFailedEventArgs2, COREWEBVIEW2_PROCESS_FAILED_KIND, COREWEBVIEW2_PROCESS_FAILED_REASON,
    };
    use webview2_com::ProcessFailedEventHandler;
    use windows_core::Interface as _;
    use wry::WebViewExtWindows as _;
    let handler = ProcessFailedEventHandler::create(Box::new(move |_sender, args| {
        let Some(args) = args else { return Ok(()) };
        let mut kind = COREWEBVIEW2_PROCESS_FAILED_KIND::default();
        // SAFETY: an out pointer to a value of the interface's type.
        unsafe { args.ProcessFailedKind(&mut kind)? };
        let (mut reason, mut exit_code) = (None, None);
        if let Ok(more) = args.cast::<ICoreWebView2ProcessFailedEventArgs2>() {
            let mut r = COREWEBVIEW2_PROCESS_FAILED_REASON::default();
            let mut c = 0i32;
            // SAFETY: out pointers to values of the interface's types.
            unsafe {
                if more.Reason(&mut r).is_ok() {
                    reason = Some(r.0);
                }
                if more.ExitCode(&mut c).is_ok() {
                    exit_code = Some(c);
                }
            }
        }
        on_failure(mend::webview2(kind.0, reason, exit_code));
        Ok(())
    }));
    let mut token = 0i64;
    // SAFETY: a handler WebView2 keeps for the web view's life, and an out
    // pointer for its registration (never removed: it goes with the web
    // view).
    unsafe { webview.webview().add_ProcessFailed(&handler, &mut token) }.map_err(|e| e.to_string())
}

/// Drops a web view and the child window wry made for it. wry destroys
/// that window only with the window it is in (a web view built with
/// `build`, not `build_as_child`), and a new web view in the same window
/// makes another.
pub fn drop_webview(webview: wry::WebView) {
    use wry::WebViewExtWindows as _;
    let host = webview.hwnd().0;
    drop(webview);
    // SAFETY: a child window of this thread that nothing uses any more.
    unsafe { DestroyWindow(host) };
}

/// What the holder chose when the page stopped and no window could show it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageStopped {
    /// Reopen: a new window.
    Reopen,
    /// Open the page in the default browser.
    Browser,
    /// Neither (the tray icon stays).
    Cancel,
}

/// Asks what to do when the page stopped and the app has no window that
/// can show its own screen (crate::mend): that screen's words.
pub fn ask_page_stopped() -> PageStopped {
    let text = wide(
        "The page stopped. Reopen it, or open it in your browser.\n\n\
Yes: reopen it.\n\
No: open it in your browser.\n\n\
The validator service keeps signing either way.",
    );
    let title = wide(crate::NAME);
    // SAFETY: NUL-terminated wide strings; no owner window.
    let r = unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_YESNOCANCEL | MB_ICONWARNING | MB_SETFOREGROUND,
        )
    };
    match r {
        IDYES => PageStopped::Reopen,
        IDNO => PageStopped::Browser,
        _ => PageStopped::Cancel,
    }
}

/// A notice with an OK button, in front. Returns when it is closed.
pub fn show_notice(first: &str, rest: &str) {
    let text = wide(format!("{first}\n\n{rest}"));
    let title = wide(crate::NAME);
    // SAFETY: NUL-terminated wide strings; no owner window.
    unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
    }
}

/// The pixels of a small icon (the notification area's).
pub fn small_icon_px() -> u32 {
    // SAFETY: a plain query.
    u32::try_from(unsafe { GetSystemMetrics(SM_CXSMICON) }).unwrap_or(16).max(16)
}

/// The classes of the windows tao 0.37 (its event loop's message target)
/// and tray-icon 0.26 (the tray icon's) make for themselves on the event
/// loop's thread: untitled, layered and never drawn.
pub const HELPER_CLASSES: [&str; 2] = ["Tao Thread Event Target", "tray_icon_app"];

/// A top-level window as Windows reports it.
struct Look {
    class: String,
    visible: bool,
    rect: RECT,
    cloaked: bool,
}

impl Look {
    fn of(h: HWND) -> Look {
        let mut name = [0u16; 256];
        // SAFETY: a buffer of its length; a rectangle to fill.
        let (n, visible, rect) = unsafe {
            let n = GetClassNameW(h, name.as_mut_ptr(), name.len() as i32);
            let mut rect: RECT = std::mem::zeroed();
            GetWindowRect(h, &mut rect);
            (n, IsWindowVisible(h) != 0, rect)
        };
        let class = String::from_utf16_lossy(&name[..usize::try_from(n).unwrap_or(0)]);
        Look { class, visible, rect, cloaked: cloaked(h) }
    }

    fn empty(&self) -> bool {
        self.rect.right <= self.rect.left || self.rect.bottom <= self.rect.top
    }

    /// Visible to Windows, with an area on screen, not cloaked: what
    /// arranges, lists or captures windows meets it.
    fn seen(&self) -> bool {
        self.visible && !self.empty() && !self.cloaked
    }

    /// `22x22 at 0,0`.
    fn place(&self) -> String {
        let r = &self.rect;
        format!("{}x{} at {},{}", r.right - r.left, r.bottom - r.top, r.left, r.top)
    }
}

/// Whether DWM cloaks `h` (DWMWA_CLOAKED).
fn cloaked(h: HWND) -> bool {
    let mut v = 0u32;
    // SAFETY: a DWORD out value of its size.
    let hr = unsafe { DwmGetWindowAttribute(h, DWMWA_CLOAKED as u32, (&mut v as *mut u32).cast(), 4) };
    hr >= 0 && v != 0
}

/// This thread's top-level windows.
fn thread_windows() -> Vec<HWND> {
    unsafe extern "system" fn add(h: HWND, to: LPARAM) -> BOOL {
        // SAFETY: `to` is the list below, alive for the enumeration.
        unsafe { (*(to as *mut Vec<HWND>)).push(h) };
        1
    }
    let mut found: Vec<HWND> = Vec::new();
    // SAFETY: the callback only adds to `found`, which outlives the call.
    unsafe { EnumThreadWindows(GetCurrentThreadId(), Some(add), &mut found as *mut Vec<HWND> as LPARAM) };
    found
}

/// B102: tao's event-loop window is visible to Windows (WS_VISIBLE),
/// untitled, 22×22 px at the screen's top-left. It must stay visible: tao
/// ends each batch of events with a paint message to it (WM_PAINT, asked
/// for with RDW_INTERNALPAINT), Windows sends none to a hidden window (the
/// test shows it), and tao leaves its loop on Quit app only once a batch
/// has ended. So each window of [`HELPER_CLASSES`] on this thread that
/// Windows reports as visible becomes 0×0 and cloaked (DWM): its paint
/// messages still come, it has no area on screen, and what lists windows
/// by Alt+Tab's rule (visible and not cloaked) skips it. CascadeWindows
/// and TileWindows already skip it as a tool window. A hidden one, as
/// tray-icon's is, stays as it is.
///
/// Call it on the event loop's thread once the tray icon is made. The
/// log's lines: one for each window changed (none for one already 0×0 and
/// cloaked), and one for any other untitled window of this thread that is
/// on screen.
pub fn quiet_helper_windows() -> Vec<String> {
    let mut lines = Vec::new();
    for h in thread_windows() {
        let before = Look::of(h);
        if !before.visible {
            continue;
        }
        if !HELPER_CLASSES.contains(&before.class.as_str()) {
            // A menu (#32768) is on screen while it is open. The title
            // comes from the window's own procedure, on this thread.
            // SAFETY: a window of this thread.
            if before.seen() && before.class != "#32768" && unsafe { GetWindowTextLengthW(h) } == 0 {
                lines.push(format!("helper window: {}, {}, untitled: left as it is", before.class, before.place()));
            }
            continue;
        }
        if before.empty() && before.cloaked {
            continue;
        }
        let mut failed = Vec::new();
        // SAFETY: a window of this thread, resized in place, its order and
        // activation kept.
        let sized = unsafe {
            SetWindowPos(
                h,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_NOACTIVATE,
            )
        };
        if sized == 0 {
            // SAFETY: right after the call that failed.
            failed.push(format!("SetWindowPos: Windows error {}", unsafe { GetLastError() }));
        }
        let on: BOOL = 1;
        // SAFETY: a BOOL of its size.
        let hr = unsafe { DwmSetWindowAttribute(h, DWMWA_CLOAK as u32, (&on as *const BOOL).cast(), 4) };
        if hr < 0 {
            failed.push(format!("DwmSetWindowAttribute: 0x{:08X}", hr as u32));
        }
        let after = Look::of(h);
        let cloak = if after.cloaked { "cloaked" } else { "not cloaked" };
        let why = if failed.is_empty() { String::new() } else { format!(" ({})", failed.join("; ")) };
        lines.push(format!("helper window: {}, {} -> {}, {cloak}{why}", before.class, before.place(), after.place()));
    }
    lines
}

/// Whether WebView2 is installed.
pub fn webview_available() -> bool {
    wry::webview_version().is_ok()
}

/// What the holder chose when WebView2 is missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoWebView {
    /// Install it: Microsoft's download.
    Install,
    /// Open the page in the browser instead.
    Browser,
    /// Neither.
    Cancel,
}

/// Microsoft's evergreen WebView2 bootstrapper.
pub const WEBVIEW2_DOWNLOAD: &str = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";

/// Asks what to do without WebView2.
pub fn ask_no_webview() -> NoWebView {
    let text = wide(
        "6529 Validator shows its page with Microsoft Edge WebView2, which this computer does not have. \
Windows 11 and current Windows 10 include it.\n\n\
Yes: download Microsoft's WebView2 installer, run it, then open 6529 Validator again.\n\
No: open the page in your browser instead.\n\n\
The validator service keeps signing either way.",
    );
    let title = wide(crate::NAME);
    // SAFETY: NUL-terminated wide strings; no owner window.
    let r = unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_YESNOCANCEL | MB_ICONINFORMATION | MB_SETFOREGROUND,
        )
    };
    match r {
        IDYES => NoWebView::Install,
        IDNO => NoWebView::Browser,
        _ => NoWebView::Cancel,
    }
}

/// The page in the default browser, through `validator open`: the path
/// without WebView2.
pub fn open_in_browser(setup: &Setup) {
    if let Manager::WindowsService { validator } = &setup.manager {
        let mut c = std::process::Command::new(validator);
        c.arg("open").arg("--data-dir").arg(&setup.data_dir).creation_flags(CREATE_NO_WINDOW);
        let _ = c.spawn();
    }
}

/// The validator program beside the app.
pub fn validator_program(setup: &Setup) -> Option<PathBuf> {
    match &setup.manager {
        Manager::WindowsService { validator } => Some(validator.clone()),
        _ => None,
    }
}

// ------------------------------------------------------------ Update now --
// crate::update: the checked Setup.exe, its Authenticode signature, the
// copy Burn keeps of the installed release's Setup.exe, and opening it.

/// The name on `path`'s Authenticode signature, when Windows trusts the
/// signature: intact, chained to a root this computer trusts, in its
/// validity or timestamped. Revocation is not asked here (that would be a
/// request from this computer's own address); Windows checks it again when
/// the installer asks for an administrator.
///
/// # Errors
///
/// Why Windows doesn't trust it, in the page's words.
pub fn authenticode_signer(path: &std::path::Path) -> Result<String, String> {
    use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
        WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    let file = wide(path.as_os_str());
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: file.as_ptr(),
        hFile: std::ptr::null_mut(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..WINTRUST_DATA::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: the structures above live until the close below; WinVerifyTrust
    // keeps its state in data.hWVTStateData until WTD_STATEACTION_CLOSE.
    let rc = unsafe { WinVerifyTrust(std::ptr::null_mut(), &mut action, (&raw mut data).cast()) };
    let name = if rc == 0 {
        // SAFETY: the state WinVerifyTrust returned, read before it is closed.
        unsafe {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            let signer =
                if prov.is_null() { std::ptr::null_mut() } else { WTHelperGetProvSignerFromChain(prov, 0, 0, 0) };
            let cert = if signer.is_null() { std::ptr::null_mut() } else { WTHelperGetProvCertFromChain(signer, 0) };
            if cert.is_null() || (*cert).pCert.is_null() {
                None
            } else {
                let mut buf = [0u16; 256];
                let n = CertGetNameStringW(
                    (*cert).pCert,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    0,
                    std::ptr::null(),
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
    unsafe { WinVerifyTrust(std::ptr::null_mut(), &mut action, (&raw mut data).cast()) };
    match (rc, name) {
        (0, Some(n)) => Ok(n),
        (0, None) => Err("Windows couldn't read who signed the installer, so it wasn't opened.".into()),
        // TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN.
        (-2146762496 | -2146762749 | -2146762751, _) => {
            Err("The installer has no signature, so it wasn't opened.".into())
        }
        (rc, _) => {
            Err(format!("Windows doesn't trust the installer's signature (0x{:08x}), so it wasn't opened.", rc as u32))
        }
    }
}

/// An installer this app opened (crate::update): its process.
pub struct Installer(HANDLE);

impl Installer {
    /// Waits for the installer to end: its exit code (Setup.exe: 0 done,
    /// 3010 done and asks for a restart, 1602 closed by the holder).
    pub fn wait(self) -> u32 {
        let mut code = 0u32;
        // SAFETY: the process handle ShellExecuteExW opened for us, closed
        // once, here.
        unsafe {
            WaitForSingleObject(self.0, INFINITE);
            GetExitCodeProcess(self.0, &mut code);
            CloseHandle(self.0);
        }
        code
    }
}

/// Opens an installer as a double-click would: Setup.exe shows its window
/// and asks Windows for an administrator when the holder presses Install.
/// [`Installer::wait`] waits for it.
///
/// # Errors
///
/// Windows couldn't open it.
pub fn open_installer(path: &std::path::Path) -> Result<Installer, String> {
    let (verb, file) = (wide("open"), wide(path.as_os_str()));
    // Debug builds only: `VALIDATOR_APP_QA_SETUP_ARGS` (`/passive`) runs
    // Setup.exe without its clicks on a test box (packaging/QA-desktop.md).
    #[cfg(debug_assertions)]
    let args = std::env::var("VALIDATOR_APP_QA_SETUP_ARGS").ok().map(wide);
    #[cfg(not(debug_assertions))]
    let args: Option<Vec<u16>> = None;
    // SAFETY: the structure is zeroed, sized and filled with pointers to
    // NUL-terminated wide strings that live until the call returns.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = args.as_ref().map_or(std::ptr::null(), |a| a.as_ptr());
    info.nShow = SW_SHOWNORMAL;
    // SAFETY: as above.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        // SAFETY: no other call in between.
        let e = unsafe { GetLastError() };
        return Err(format!("Windows couldn't open the installer (Windows error {e})."));
    }
    if info.hProcess.is_null() {
        return Err("Windows opened the installer but gave no way to follow it.".into());
    }
    Ok(Installer(info.hProcess))
}

/// What an installer's exit code means, in the page's words
/// (crate::update::setup_result).
///
/// # Errors
///
/// Closed before it finished, or failed.
pub fn installer_result(code: u32, press: crate::update::Press) -> Result<crate::update::SetupEnd, String> {
    crate::update::setup_result(code, press)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// B136: this user's SID, from the process's own token, never whoami's
    /// words: a SID as Windows writes it.
    #[test]
    fn this_user_sid_reads_the_token() {
        let sid = this_user_sid().unwrap();
        assert!(sid.starts_with("S-1-5-"), "{sid}");
        assert!(sid[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-'), "{sid}");
    }
    use std::time::Duration;

    /// The signed Setup.exe of a release (`VALIDATOR_APP_TEST_SETUP`, a
    /// path): signed by 6529 Collection LLC, and a copy with one byte
    /// changed is not trusted. Without the variable, an unsigned file only.
    #[test]
    fn authenticode_names_6529_and_refuses_a_changed_copy() {
        let dir = std::env::temp_dir().join(format!("validator-app-authenticode-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let plain = dir.join("plain.exe");
        std::fs::write(&plain, b"MZ not a program").unwrap();
        assert_eq!(authenticode_signer(&plain).unwrap_err(), "The installer has no signature, so it wasn't opened.");
        if let Some(setup) = std::env::var_os("VALIDATOR_APP_TEST_SETUP").map(PathBuf::from) {
            assert_eq!(authenticode_signer(&setup).unwrap(), crate::update::SIGNER);
            let mut bytes = std::fs::read(&setup).unwrap();
            let at = bytes.len() / 2;
            bytes[at] ^= 1;
            let changed = dir.join("changed.exe");
            std::fs::write(&changed, bytes).unwrap();
            let e = authenticode_signer(&changed).unwrap_err();
            assert!(e.starts_with("Windows doesn't trust the installer's signature"), "{e}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn test_name(what: &str) -> String {
        format!(r"Local\6529 Validator app test {what} {}", std::process::id())
    }

    #[test]
    fn a_later_copy_shows_the_first_and_exits() {
        let name = test_name("later");
        let (tx, rx) = std::sync::mpsc::channel();
        let (first, line) = single_instance_named(&name, false, move |_| {
            let _ = tx.send(());
        });
        assert!(first.is_some(), "{line}");
        assert_eq!(line, format!("instance: the first copy ({name})"));
        let (second, line) = single_instance_named(&name, false, |_| {});
        assert!(second.is_none());
        assert!(line.contains("another copy is running") && line.contains("it was asked to show its window"), "{line}");
        rx.recv_timeout(Duration::from_secs(10)).expect("the first copy is asked to show its window");
        // Start at login while the app runs: the open window stays as it is.
        let (third, line) = single_instance_named(&name, true, |_| {});
        assert!(third.is_none() && line.contains("not asked"), "{line}");
        assert!(rx.recv_timeout(Duration::from_millis(500)).is_err());
        // The first copy holds its event for the rest of the process.
        std::mem::forget(first);
    }

    /// rc.6 ran as a second app here: an event of the same name that this
    /// user may not open (a copy started as administrator made it with
    /// Windows' default list). Here its list grants no one.
    #[test]
    fn a_refused_check_counts_as_another_copy() {
        let name = test_name("refused");
        let w = wide(&name);
        let mut acl = vec![0u32; 2];
        // SAFETY: a plain C structure, filled below.
        let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
        let psd = (&mut sd as *mut SECURITY_DESCRIPTOR).cast::<c_void>();
        // SAFETY: an 8-byte list with no entry, a descriptor pointing to it,
        // both alive until the event is made; the creator's handle has the
        // access it asks for, whatever the list.
        let held = unsafe {
            assert_ne!(InitializeAcl(acl.as_mut_ptr().cast(), 8, ACL_REVISION), 0);
            assert_ne!(InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION), 0);
            assert_ne!(SetSecurityDescriptorDacl(psd, 1, acl.as_ptr().cast(), 0), 0);
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: psd,
                bInheritHandle: 0,
            };
            CreateEventExW(&sa, w.as_ptr(), 0, SYNCHRONIZATION_SYNCHRONIZE)
        };
        assert!(!held.is_null());
        let (copy, line) = single_instance_named(&name, false, |_| panic!("never the first"));
        assert!(copy.is_none(), "{line}");
        assert_eq!(
            line,
            format!(
                "instance: the check failed ({name}: access denied, Windows error 5), so another copy is taken to \
                 be running; it could not be asked to show its window; exiting"
            )
        );
        // SAFETY: the handle made above, closed once.
        unsafe { CloseHandle(held) };
    }

    #[test]
    fn the_users_own_list_can_be_made() {
        assert!(UserOnly::new().is_ok());
    }

    mod helper_windows {
        use super::super::*;
        use windows_sys::Win32::Graphics::Gdi::{RedrawWindow, RDW_INTERNALPAINT};
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CascadeWindows, CreateWindowExW, DefWindowProcW, DispatchMessageW, GetWindow, GetWindowLongW, PeekMessageW,
            RegisterClassExW, SetWindowLongW, TileWindows, CW_USEDEFAULT, GWL_EXSTYLE, GWL_STYLE, GW_OWNER,
            MDITILE_VERTICAL, MSG, PM_REMOVE, WM_PAINT, WNDCLASSEXW, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
            WS_EX_TRANSPARENT, WS_OVERLAPPED, WS_OVERLAPPEDWINDOW, WS_POPUP, WS_VISIBLE,
        };

        /// tao 0.37's event-loop window and tray-icon 0.26's tray window:
        /// their extended styles.
        const HELPER_EX: u32 = WS_EX_NOACTIVATE | WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_TOOLWINDOW;

        /// Whether this process has a desktop a person could see: a session
        /// other than 0, on an interactive window station. A CI runner that
        /// is a Windows service has none (session 0's window station is not
        /// visible), so the tests that make windows skip there and say so;
        /// they run for real in a desktop session (packaging/QA-desktop.md).
        fn interactive_desktop() -> bool {
            use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
            use windows_sys::Win32::System::StationsAndDesktops::{
                GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, USEROBJECTFLAGS,
            };
            use windows_sys::Win32::System::Threading::GetCurrentProcessId;
            use windows_sys::Win32::UI::WindowsAndMessaging::WSF_VISIBLE;
            let mut session = 0u32;
            // SAFETY: an out value of its size.
            if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) } == 0 || session == 0 {
                return false;
            }
            // SAFETY: a plain structure, filled by Windows up to its size.
            let mut flags: USEROBJECTFLAGS = unsafe { std::mem::zeroed() };
            let mut needed = 0u32;
            // SAFETY: this process's window station (not to be closed), and
            // an out value of its size.
            let ok = unsafe {
                GetUserObjectInformationW(
                    GetProcessWindowStation(),
                    UOI_FLAGS,
                    (&mut flags as *mut USEROBJECTFLAGS).cast(),
                    std::mem::size_of::<USEROBJECTFLAGS>() as u32,
                    &mut needed,
                )
            } != 0;
            ok && flags.dwFlags & WSF_VISIBLE as u32 != 0
        }

        /// `true` where windows can be made; otherwise says the test
        /// skipped, and why.
        fn desktop(test: &str) -> bool {
            let here = interactive_desktop();
            if !here {
                eprintln!(
                    "skipped: no interactive desktop ({test} makes windows, so it runs only in a desktop session)"
                );
            }
            here
        }

        /// A window of this thread, destroyed with the value.
        struct Own(HWND);

        impl Drop for Own {
            fn drop(&mut self) {
                // SAFETY: a window this thread made, destroyed once.
                unsafe { DestroyWindow(self.0) };
            }
        }

        /// A top-level window of `class` (registered here, with Windows'
        /// own window procedure), as `CreateWindowExW` makes it.
        fn make(class: &str, ex: u32, style: u32, title: &str, at: (i32, i32, i32, i32)) -> Own {
            let (class, title) = (wide(class), wide(title));
            // SAFETY: a class structure with NUL-terminated names that live
            // until the calls return; a second registration of a class fails
            // harmlessly.
            let h = unsafe {
                let module = GetModuleHandleW(std::ptr::null());
                let wc = WNDCLASSEXW {
                    cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                    lpfnWndProc: Some(DefWindowProcW),
                    hInstance: module,
                    lpszClassName: class.as_ptr(),
                    ..std::mem::zeroed()
                };
                RegisterClassExW(&wc);
                CreateWindowExW(
                    ex,
                    class.as_ptr(),
                    if title.len() > 1 { title.as_ptr() } else { std::ptr::null() },
                    style,
                    at.0,
                    at.1,
                    at.2,
                    at.3,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    module,
                    std::ptr::null(),
                )
            };
            assert!(!h.is_null(), "CreateWindowExW: Windows error {}", unsafe { GetLastError() });
            Own(h)
        }

        /// As tao 0.37 makes its event loop's window
        /// (create_event_target_window in platform_impl/windows/event_loop.rs):
        /// WS_OVERLAPPED at 0×0, which Windows enlarges, then WS_VISIBLE |
        /// WS_POPUP, "visible to receive WM_PAINT messages".
        fn tao_like(class: &str, ex: u32) -> Own {
            let w = make(class, ex, WS_OVERLAPPED, "", (0, 0, 0, 0));
            // SAFETY: a window of this thread.
            unsafe { SetWindowLongW(w.0, GWL_STYLE, (WS_VISIBLE | WS_POPUP) as i32) };
            w
        }

        fn styles(h: HWND) -> (u32, u32) {
            // SAFETY: plain reads.
            unsafe { (GetWindowLongW(h, GWL_STYLE) as u32, GetWindowLongW(h, GWL_EXSTYLE) as u32) }
        }

        /// Whether the paint message tao asks for (RedrawWindow with
        /// RDW_INTERNALPAINT) reaches `h`.
        fn paints(h: HWND) -> bool {
            // SAFETY: a message structure to fill; a window of this thread.
            unsafe {
                let mut msg: MSG = std::mem::zeroed();
                while PeekMessageW(&mut msg, h, WM_PAINT, WM_PAINT, PM_REMOVE) != 0 {
                    DispatchMessageW(&msg);
                }
                RedrawWindow(h, std::ptr::null(), std::ptr::null_mut(), RDW_INTERNALPAINT);
                let got = PeekMessageW(&mut msg, h, WM_PAINT, WM_PAINT, PM_REMOVE) != 0;
                if got {
                    DispatchMessageW(&msg);
                }
                got
            }
        }

        /// CascadeWindows and TileWindows on `h` alone: how many windows
        /// each arranged.
        fn arrange(h: HWND) -> (u16, u16) {
            // SAFETY: a list of one window of this thread.
            unsafe {
                (
                    CascadeWindows(std::ptr::null_mut(), 0, std::ptr::null(), 1, &h),
                    TileWindows(std::ptr::null_mut(), MDITILE_VERTICAL, std::ptr::null(), 1, &h),
                )
            }
        }

        /// Whether Alt+Tab would list `h`: visible, unowned, not a tool
        /// window, not cloaked.
        fn in_alt_tab(h: HWND) -> bool {
            let l = Look::of(h);
            // SAFETY: a plain read.
            let owned = !unsafe { GetWindow(h, GW_OWNER) }.is_null();
            l.visible && !owned && styles(h).1 & WS_EX_TOOLWINDOW == 0 && !l.cloaked
        }

        /// Whether DWM answers for `h` here (it runs in every desktop
        /// session; a runner without one could not cloak).
        fn dwm_answers(h: HWND) -> bool {
            let mut v = 0u32;
            // SAFETY: a DWORD out value of its size.
            unsafe { DwmGetWindowAttribute(h, DWMWA_CLOAKED as u32, (&mut v as *mut u32).cast(), 4) >= 0 }
        }

        #[test]
        fn taos_event_window_stays_visible_and_leaves_the_screen() {
            if !desktop("taos_event_window_stays_visible_and_leaves_the_screen") {
                return;
            }
            let tao = tao_like(HELPER_CLASSES[0], HELPER_EX);
            let h = tao.0;
            let before = Look::of(h);
            let (style, ex) = styles(h);
            assert!(before.seen(), "as tao leaves it, it is on screen: {}", before.place());
            assert!(!in_alt_tab(h));
            let dwm = dwm_answers(h);
            if !dwm {
                eprintln!("DWM does not answer here: the cloak is not checked");
            }
            let painted = paints(h);
            // Why it stays visible: a hidden one gets no paint message.
            {
                let hidden = tao_like("6529 Validator test hidden", HELPER_EX);
                // SAFETY: a window of this thread.
                unsafe { SetWindowLongW(hidden.0, GWL_STYLE, WS_POPUP as i32) };
                if painted {
                    assert!(!paints(hidden.0), "a hidden window got a paint message");
                }
            }
            // CascadeWindows and TileWindows arrange such a window that is
            // no tool window; they skip a tool window.
            {
                let plain = tao_like("6529 Validator test plain", HELPER_EX & !WS_EX_TOOLWINDOW);
                assert_eq!(arrange(plain.0), (1, 1));
            }
            assert_eq!(arrange(h), (0, 0));

            let lines = quiet_helper_windows();
            assert_eq!(lines.len(), 1, "{lines:?}");
            eprintln!("{} (paint messages before: {painted}, after: {})", lines[0], paints(h));
            let cloak = if dwm { ", cloaked" } else { "" };
            assert!(
                lines[0].starts_with(&format!("helper window: Tao Thread Event Target, {} -> 0x0 at ", before.place()))
                    && lines[0].ends_with(cloak),
                "{}",
                lines[0]
            );
            let after = Look::of(h);
            assert_eq!(styles(h), (style, ex), "its styles stay tao's");
            assert!(after.visible && after.empty() && !after.seen(), "{}", after.place());
            assert_eq!((after.rect.left, after.rect.top), (before.rect.left, before.rect.top));
            assert_eq!(after.cloaked, dwm);
            assert_eq!(paints(h), painted, "tao's paint messages still come");
            assert_eq!(arrange(h), (0, 0));
            assert_eq!(Look::of(h).place(), after.place(), "arranging left it as it was");
            assert!(!in_alt_tab(h));
            if dwm {
                assert!(quiet_helper_windows().is_empty(), "a quiet window gets no second line");
            }
        }

        #[test]
        fn other_windows_stay_as_they_are() {
            if !desktop("other_windows_stay_as_they_are") {
                return;
            }
            // tray-icon 0.26's window: never shown.
            let tray = make(HELPER_CLASSES[1], HELPER_EX, WS_OVERLAPPED, "", (CW_USEDEFAULT, 0, CW_USEDEFAULT, 0));
            // The app's own window (layered, so it is never drawn here).
            let main = make(
                "6529 Validator test main",
                WS_EX_LAYERED,
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                crate::NAME,
                (100, 100, 400, 300),
            );
            // A window no crate of the app makes today.
            let other = make("6529 Validator test other", HELPER_EX, WS_POPUP | WS_VISIBLE, "", (10, 20, 30, 40));
            let looks =
                |ws: &[&Own]| ws.iter().map(|w| (Look::of(w.0).place(), Look::of(w.0).cloaked)).collect::<Vec<_>>();
            let before = looks(&[&tray, &main, &other]);
            assert!(!Look::of(tray.0).visible);
            let lines = quiet_helper_windows();
            assert_eq!(
                lines,
                [format!(
                    "helper window: 6529 Validator test other, {}, untitled: left as it is",
                    Look::of(other.0).place()
                )]
            );
            assert_eq!(looks(&[&tray, &main, &other]), before);
            assert!(in_alt_tab(main.0));
        }
    }
}
