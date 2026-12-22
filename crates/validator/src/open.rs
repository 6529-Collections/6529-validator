//! `validator open` (UI-SPEC A5; packaging/README.md, "Installers"): a fresh
//! one-time login link to the running validator's page, opened in the
//! default browser or printed.
//!
//! Every installer's launcher runs it: the macOS app, the Windows Start-menu
//! entry, the Linux desktop entry and AppImage, and on a machine with no
//! screen `validator open --print` behind an SSH tunnel.
//!
//! The link comes from node-ui's `POST /api/v1/session/login-url`, asked
//! with the admin bearer token of `run/api.json`. The token goes only to the
//! address that file names (an IP address on this machine, see
//! [`crate::api_client`]), and the link the node answers must point at that
//! same address, so a stray file cannot send the browser elsewhere. Before
//! the token goes out, the page there must show it is the validator that
//! wrote the file ([`Api::check_identity`], B130): another program that
//! took the port after the validator stopped is never opened as its page.
//!
//! A service's data directory is readable by the service account only. On
//! Linux and macOS `open` then asks for the link through `sudo -u <that
//! account>` and opens the browser as the operator. From a terminal sudo
//! may ask for the operator's password, once. Without a terminal it runs
//! `sudo -n`, which works where sudo asks for no password; otherwise it says
//! what to run.
//!
//! With `--print`, for a page that listens on this machine only, it also
//! prints the ssh line that opens a tunnel to it from another computer
//! ([`tunnel`]), with this machine's user and address where it knows them.
//! Without `--print` it prints the same where no browser opens.

use crate::api_client::{Api, ApiError};
use crate::cli::Parsed;
use crate::common::{self, Fail, Res};
use node_api::paths::ApiFile;
use node_api::DataDir;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The node's answer to `POST /api/v1/session/login-url`.
#[derive(serde::Deserialize)]
struct LoginUrl {
    url: String,
}

/// The links `open --print` gets (0.30): this computer's, and with Access
/// on another device's on the home network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Links {
    /// For a browser on this computer (or through an ssh tunnel), on the
    /// API's own address.
    pub this: String,
    /// For another device on the home network, such as a phone: at the
    /// address Settings › Access shows, for 24 hours. None with Access off,
    /// from a validator before 0.30, or when it couldn't be had.
    pub other: Option<String>,
}

/// What names each link on stderr, as the page's buttons name them.
pub const THIS_COMPUTER: &str = "This computer:";
/// The same, for another device's link.
pub const ANOTHER_DEVICE: &str = "Another device on your home network, such as a phone:";

/// Why no link was had from one data directory.
#[derive(Debug, PartialEq, Eq)]
pub enum Miss {
    /// No `run/api.json`, or nothing answers at its address: not running.
    NotRunning(String),
    /// `run/api.json` exists but this account may not read it (a service's
    /// data directory).
    Forbidden(PathBuf),
    /// The node answered, with an error or something that is not a link.
    Failed(String),
}

/// The longest `--wait`.
const WAIT_MAX: u64 = 600;

/// Reads `run/api.json` and asks the node for a login link.
///
/// # Errors
///
/// [`Miss`] says why.
pub fn login_link(data: &DataDir, timeout: Duration) -> Result<String, Miss> {
    login_links(data, timeout, false).map(|l| l.this)
}

/// [`login_link`], and with `other` another device's link too ([`Links`]),
/// asked after this computer's. Only `--print` asks for it: each link the
/// node keeps waiting takes one of its places for links.
///
/// # Errors
///
/// [`Miss`] says why there is no link for this computer; another device's
/// is never an error.
pub fn login_links(data: &DataDir, timeout: Duration, other: bool) -> Result<Links, Miss> {
    let path = data.api_file();
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(Miss::Forbidden(path)),
        Err(_) => {
            // A directory this account may not enter hides the file the same
            // way: say so rather than "not running".
            if forbidden(data.root()) {
                return Err(Miss::Forbidden(path));
            }
            return Err(Miss::NotRunning(format!("no {}", path.display())));
        }
    };
    let f: ApiFile = serde_json::from_str(&text).map_err(|e| Miss::Failed(format!("{}: {e}", path.display())))?;
    let api = Api::new(&f.url, &f.token).map_err(|e| Miss::Failed(e.to_string()))?.with_timeout(timeout);
    match api.check_identity() {
        Ok(()) => {}
        Err(ApiError::NotRunning(m)) => return Err(Miss::NotRunning(m)),
        Err(e) => return Err(Miss::Failed(e.to_string())),
    }
    let (status, body) = match api.request("POST", "/api/v1/session/login-url", Some(b"{}")) {
        Ok(r) => r,
        Err(ApiError::NotRunning(m)) => return Err(Miss::NotRunning(m)),
        Err(e) => return Err(Miss::Failed(e.to_string())),
    };
    if !(200..300).contains(&status) {
        return Err(Miss::Failed(format!("the validator answered {status}: {}", crate::api_client::error_text(&body))));
    }
    let link: LoginUrl =
        serde_json::from_slice(&body).map_err(|e| Miss::Failed(format!("the validator's answer: {e}")))?;
    check_link(&f.url, &link.url).map_err(Miss::Failed)?;
    let other = if other { other_link(&api, &f.url) } else { None };
    Ok(Links { this: link.url, other })
}

/// Another device's link (0.30), for 24 hours as this computer's: none with
/// Access off (the node's 409), from a validator before 0.30 (its answer is
/// this computer's link again, which [`check_other_link`] refuses), or on
/// any other failure, since this computer's link is had already.
fn other_link(api: &Api, api_url: &str) -> Option<String> {
    let (status, body) =
        api.request("POST", "/api/v1/session/login-url", Some(br#"{"device":"other","day":true}"#)).ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let link: LoginUrl = serde_json::from_slice(&body).ok()?;
    check_other_link(api_url, &link.url).ok()?;
    Some(link.url)
}

/// Another device's link must be `http://<IP>:<the API's port>/login?token=
/// <hex or base64url>` at an IP address, never a name, and never loopback,
/// which on a phone is the phone.
pub fn check_other_link(api_url: &str, link: &str) -> Result<(), String> {
    let api = page_addr(api_url).ok_or_else(|| format!("the validator's address {api_url:?} is not IP:port"))?;
    let at = page_addr(link).ok_or_else(|| format!("the validator's link {link:?} is not at an IP address"))?;
    if at.port() != api.port() || at.ip().is_loopback() || at.ip().is_unspecified() {
        return Err(format!("the validator's link {link:?} is not for another device on the home network"));
    }
    check_link(&format!("http://{at}"), link)
}

/// The link must be `<the API's own address>/login?token=<hex or base64url>`:
/// nothing else is opened in a browser.
pub fn check_link(api_url: &str, link: &str) -> Result<(), String> {
    let prefix = format!("{}/login?token=", api_url.trim_end_matches('/'));
    let token = link
        .strip_prefix(&prefix)
        .ok_or_else(|| format!("the validator's link {link:?} is not on its own address {api_url}: not opened"))?;
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(format!("the validator's link {link:?} has an unexpected token: not opened"));
    }
    Ok(())
}

/// Whether `dir` exists but cannot be listed by this account.
fn forbidden(dir: &Path) -> bool {
    matches!(std::fs::read_dir(dir), Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied)
}

/// Where to look: `--data-dir` (or `VALIDATOR_DATA_DIR`) alone; otherwise
/// the installed validator's data directory first ([`look_order`]).
pub fn candidates(p: &Parsed) -> Vec<DataDir> {
    let explicit =
        p.get("--data-dir").is_some() || std::env::var_os(node_api::paths::ENV_DATA_DIR).is_some_and(|v| !v.is_empty());
    let own = common::data_dir(p);
    if explicit {
        return vec![own];
    }
    let platform = crate::service::Platform::current();
    let program_data = std::env::var("ProgramData").ok();
    let service = platform.map(|pl| DataDir::new(pl.default_data_dir(program_data.as_deref())));
    look_order(platform, own, service, |d| d.exists())
}

/// The order to look in with no `--data-dir`: the installed validator's
/// first. On Windows and Linux that is the service's data directory
/// (`C:\ProgramData\6529-validator` from the .msi, `/var/lib/6529-validator`
/// from the .deb) when it exists, then your own. On macOS the app runs the
/// validator as you, in your own data directory, so yours comes first; the
/// service's (`validator service install`) first only when yours does not
/// exist and it does.
pub fn look_order(
    platform: Option<crate::service::Platform>,
    own: DataDir,
    service: Option<DataDir>,
    exists: impl Fn(&Path) -> bool,
) -> Vec<DataDir> {
    use crate::service::Platform;
    let (Some(platform), Some(service)) = (platform, service) else { return vec![own] };
    if service.root() == own.root() {
        return vec![own];
    }
    let service_first = match platform {
        Platform::Windows | Platform::Linux => exists(service.root()),
        Platform::MacOs => !exists(own.root()) && exists(service.root()),
    };
    if service_first {
        vec![service, own]
    } else {
        vec![own, service]
    }
}

/// Whether `validator` commands on this machine find `data` with no
/// `--data-dir`: the default data directory (or `VALIDATOR_DATA_DIR`'s),
/// or this platform's installed validator's (StatusSnapshot.cli_data_dir).
pub fn found_without_flag(data: &DataDir) -> bool {
    if DataDir::resolve(None).root() == data.root() {
        return true;
    }
    crate::service::Platform::current().is_some_and(|platform| {
        let program_data = std::env::var("ProgramData").ok();
        Path::new(&platform.default_data_dir(program_data.as_deref())) == data.root()
    })
}

/// The first link any candidate gives, polling for up to `wait` while
/// nothing runs. Otherwise the most telling miss: a node's error answer,
/// then the last directory this account may not read (the service's comes
/// last; a `HOME` that is not this account's can hide the first), then
/// "not running".
fn first_link(dirs: &[DataDir], wait: Duration, other: bool) -> Result<Links, Miss> {
    let end = Instant::now() + wait;
    loop {
        let (mut not_running, mut forbidden) = (None, None);
        for d in dirs {
            match login_links(d, Duration::from_secs(10), other) {
                Ok(links) => return Ok(links),
                Err(Miss::NotRunning(m)) => {
                    not_running.get_or_insert(Miss::NotRunning(m));
                }
                Err(Miss::Forbidden(p)) => forbidden = Some(Miss::Forbidden(p)),
                Err(failed) => return Err(failed),
            }
        }
        // A directory this account may not read stays so: no point waiting.
        if let Some(f) = forbidden {
            return Err(f);
        }
        if Instant::now() >= end {
            return Err(not_running.unwrap_or_else(|| Miss::NotRunning("no data directory".into())));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// `validator open`.
pub fn run(p: &Parsed) -> Res<()> {
    let wait = match p.get("--wait") {
        None => 0,
        Some(v) => match v.parse::<u64>() {
            Ok(n) if n <= WAIT_MAX => n,
            _ => return Err(Fail::usage(format!("--wait {v:?}: seconds, 0 to {WAIT_MAX}"))),
        },
    };
    let dirs = candidates(p);
    let print = p.has("--print");
    // Another device's link only where it is printed: --print, or a
    // computer with no screen, where the link is printed for want of a
    // browser. Each link the node keeps waiting takes one of its places.
    let other = (print || crate::grant::headless()) && !p.has("--this-computer");
    let links = match first_link(&dirs, Duration::from_secs(wait), other) {
        Ok(links) => links,
        Err(Miss::NotRunning(m)) => {
            let looked: Vec<String> = dirs.iter().map(|d| d.root().display().to_string()).collect();
            return Err(Fail::waiting(format!(
                "no validator is running ({m}; looked in {}). Start it (`validator run`, or the service), then \
                 run this again",
                looked.join(" and ")
            )));
        }
        Err(Miss::Failed(m)) => return Err(Fail::failed(m)),
        Err(Miss::Forbidden(path)) => through_service_account(&path, wait, other)?,
    };
    let url = links.this.clone();
    if print {
        print_links(&links);
        // Printed here only, also for a link the service account gave
        // (child_answer drops what its run printed): each line once.
        for line in print_notes(&url, links.other.is_some(), &Login::current()) {
            eprintln!("{line}");
        }
        return Ok(());
    }
    if crate::grant::open_browser(&url) {
        eprintln!("Opened the validator's page in your browser, signed in.");
        // A computer with no screen that still opened one (a text browser
        // through xdg-open): another device's link was made, so it is said.
        if let Some(other) = &links.other {
            eprintln!("{ANOTHER_DEVICE}");
            println!("{other}");
        }
    } else {
        // A computer with no screen, such as a server: what --print says.
        eprintln!("No browser could be opened here.");
        print_links(&links);
        for line in print_notes(&url, links.other.is_some(), &Login::current()) {
            eprintln!("{line}");
        }
    }
    Ok(())
}

/// `--print`'s lines, in order, each `(true, line)` for stdout and
/// `(false, line)` for stderr. Stdout holds the links alone, one a line,
/// this computer's first as before, so a script reads them as it did.
/// With another device's link, each is named on stderr just above it, as
/// the page's buttons name them.
pub fn link_lines(links: &Links) -> Vec<(bool, String)> {
    match &links.other {
        None => vec![(true, links.this.clone())],
        Some(other) => vec![
            (false, THIS_COMPUTER.to_string()),
            (true, links.this.clone()),
            (false, ANOTHER_DEVICE.to_string()),
            (true, other.clone()),
        ],
    }
}

fn print_links(links: &Links) {
    for (out, line) in link_lines(links) {
        if out {
            println!("{line}");
        } else {
            eprintln!("{line}");
        }
    }
}

/// What `open --print` writes to stderr after the link: the page's address
/// (B130: a port of this install's own), what the link is, and, for a page
/// that listens on this machine only, the ssh line that reaches it from
/// another computer.
fn print_notes(url: &str, two: bool, login: &Login) -> Vec<String> {
    let page = url.split("/login?").next().unwrap_or(url);
    let mut lines = vec![
        format!("The validator's page is at {page}."),
        if two {
            "Each one-time login link works once, within 24 hours. 6529 never asks you for one.".to_string()
        } else {
            "This one-time login link works once, within 24 hours. 6529 never asks you for it.".to_string()
        },
    ];
    // Also on a machine with a screen: --print is for a browser elsewhere,
    // and from another computer this tunnel is the only way to the page;
    // with another device's link too, from outside the home network.
    if let Some(t) = page_addr(url).and_then(|a| tunnel(a, login)) {
        lines.push(if two {
            "From outside your home network, run this on the other computer, keep it open, and open this computer's \
             link in its browser:"
                .into()
        } else {
            "From another computer, run this there, keep it open, and open the link in its browser:".into()
        });
        lines.push(format!("  {}", t.command));
        lines.extend(t.note);
    }
    lines
}

/// The address of the page a link of the validator's points at
/// (`http://IP:PORT/...`).
pub fn page_addr(url: &str) -> Option<SocketAddr> {
    url.strip_prefix("http://")?.split('/').next()?.parse().ok()
}

/// Who logs in to this machine over ssh, and at what address: the
/// `USER@ADDRESS` of the tunnel line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Login {
    /// Under sudo the user who ran it, else this account.
    pub user: Option<String>,
    /// This machine's address from `SSH_CONNECTION`, when it is public.
    pub address: Option<IpAddr>,
}

impl Login {
    /// This process's, from its environment.
    pub fn current() -> Login {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let this_account = ["USER", "LOGNAME", "USERNAME"].into_iter().find_map(var).or_else(account_name);
        Login {
            user: login_user(var("SUDO_USER").as_deref(), this_account.as_deref()),
            address: var("SSH_CONNECTION").as_deref().and_then(server_address),
        }
    }
}

/// This account's name from the system, for a shell that sets no USER or
/// LOGNAME.
fn account_name() -> Option<String> {
    let out = std::process::Command::new("id").arg("-un").output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The user to name in the tunnel line: the one who ran sudo, when this
/// runs through sudo, else this account (root too). A name of other
/// characters than letters, digits and `._@-`, or one that starts with `-`,
/// gives none, so the line can be pasted into any shell as it is.
fn login_user(sudo_user: Option<&str>, this_account: Option<&str>) -> Option<String> {
    let name = sudo_user.filter(|u| !u.is_empty()).or(this_account)?;
    let safe = |c: char| c.is_ascii_alphanumeric() || "._@-".contains(c);
    (!name.is_empty() && !name.starts_with('-') && name.chars().all(safe)).then(|| name.to_string())
}

/// This machine's address in `SSH_CONNECTION` ("client port server port"),
/// when others can reach it there. A private address is not one: a cloud
/// server's public address is often translated to a private one (AWS
/// shows its 10.x here).
fn server_address(ssh_connection: &str) -> Option<IpAddr> {
    let ip: IpAddr = ssh_connection.split_whitespace().nth(2)?.parse().ok()?;
    // An IPv4 client of an IPv6 socket shows as ::ffff:a.b.c.d.
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    is_public(ip).then_some(ip)
}

/// Whether `ip` can be a public address: not private, CGNAT (100.64/10),
/// link-local, loopback, unspecified, "this network" (0/8), IETF protocol
/// assignments (192.0.0/24), benchmarking (198.18/15), reserved (240/4,
/// broadcast too) or multicast; for IPv6 not a unique local, link-local,
/// site-local (fec0::/10), loopback, unspecified or multicast address.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let special = a == 0
                || (a == 100 && (b & 0xc0) == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b & 0xfe) == 18)
                || a >= 240;
            !(special || v4.is_private() || v4.is_link_local() || v4.is_loopback() || v4.is_multicast())
        }
        IpAddr::V6(v6) => {
            let site_local = (v6.segments()[0] & 0xffc0) == 0xfec0;
            !(site_local
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast())
        }
    }
}

/// The tunnel line's user when this machine can't name one.
pub const USER_PLACEHOLDER: &str = "YOUR_USER";
/// The tunnel line's address when ssh did not come in on a public one.
pub const ADDRESS_PLACEHOLDER: &str = "YOUR_SERVER_ADDRESS";

/// An ssh command that brings the page to another computer, ready to copy.
#[derive(Debug, PartialEq, Eq)]
pub struct Tunnel {
    /// `ssh -L PORT:127.0.0.1:PORT USER@ADDRESS`.
    pub command: String,
    /// What to put in place of a placeholder, when the command has one.
    pub note: Option<String>,
}

/// The ssh line for the page at `page`, with the page's own port and
/// address, for `open --print` and `grant sign-page`. None when the page
/// answers on another address than this machine's loopback: a browser
/// elsewhere then reaches it without a tunnel.
pub fn tunnel(page: SocketAddr, login: &Login) -> Option<Tunnel> {
    if !page.ip().is_loopback() {
        return None;
    }
    let port = page.port();
    // -L splits its fields at colons, so an IPv6 address there takes
    // brackets, and the brackets take double quotes: zsh, macOS's shell,
    // reads them as a pattern ("no matches found"). After user@, ssh takes
    // an IPv6 address bare: OpenSSH 8.9 (Ubuntu 22.04) keeps brackets there
    // as part of the host's name.
    let forward = match page.ip() {
        IpAddr::V4(v4) => format!("{port}:{v4}:{port}"),
        IpAddr::V6(v6) => format!("\"{port}:[{v6}]:{port}\""),
    };
    let user = login.user.as_deref().unwrap_or(USER_PLACEHOLDER);
    let address = login.address.map_or_else(|| ADDRESS_PLACEHOLDER.to_string(), |a| a.to_string());
    let note = match (login.user.is_none(), login.address.is_none()) {
        (false, false) => None,
        (false, true) => {
            Some(format!("Replace {ADDRESS_PLACEHOLDER} with the address you use to ssh to this computer."))
        }
        (true, false) => Some(format!("Replace {USER_PLACEHOLDER} with the user you log in to this computer as.")),
        (true, true) => Some(format!(
            "Replace {USER_PLACEHOLDER} and {ADDRESS_PLACEHOLDER} with the user and address you use to ssh to this \
             computer."
        )),
    };
    Some(Tunnel { command: format!("ssh -L {forward} {user}@{address}"), note })
}

/// The data directory a `run/api.json` path belongs to.
fn data_root(api_file: &Path) -> PathBuf {
    api_file.parent().and_then(Path::parent).map(Path::to_path_buf).unwrap_or_default()
}

/// What to run when the service's files are not this account's to read.
pub fn service_hint(data_root: &Path) -> String {
    let dir = common::shell_word(&data_root.display().to_string());
    match crate::service::Platform::current() {
        Some(crate::service::Platform::Windows) => format!(
            "only the service and Administrators may read {dir}: run `validator open --data-dir {dir}` from an \
             Administrator PowerShell, or use 6529 Validator in the Start menu"
        ),
        Some(platform) => format!(
            "only the service account may read {dir}: run `sudo -u {user} validator open --print --data-dir {dir}` \
             and open the link it prints",
            user = platform.default_user()
        ),
        None => format!("this account may not read {dir}"),
    }
}

/// The service's link, asked through `sudo -u <owner>` on Linux and macOS;
/// elsewhere a message that says what to run.
#[cfg(unix)]
fn through_service_account(api_file: &Path, wait: u64, other: bool) -> Res<Links> {
    use std::io::IsTerminal;
    use std::os::unix::fs::MetadataExt;
    let root = data_root(api_file);
    let hint = service_hint(&root);
    let owner = std::fs::metadata(&root).map_err(|e| Fail::failed(format!("{}: {e}; {hint}", root.display())))?.uid();
    if owner == 0 {
        return Err(Fail::failed(hint));
    }
    let exe = std::env::current_exe().map_err(|e| Fail::failed(format!("{e}; {hint}")))?;
    let terminal = std::io::stdin().is_terminal();
    eprintln!(
        "The validator runs as a service here; asking for the link as its account{}.",
        if terminal { " (sudo may ask for your password)" } else { " through sudo" }
    );
    let out = std::process::Command::new("sudo")
        .args(sudo_args(terminal, owner, &exe, wait, &root, other))
        .stdin(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::piped())
        .output()
        .map_err(|e| Fail::failed(format!("sudo: {e}; {hint}")))?;
    child_answer(out.status.code(), &out.stdout, &out.stderr, &sudo_hint(&hint, terminal))
}

/// What to run when sudo refused: the hint, and without a terminal where
/// sudo can ask for the password.
#[cfg(unix)]
fn sudo_hint(hint: &str, terminal: bool) -> String {
    if terminal {
        hint.to_string()
    } else {
        format!("{hint}. sudo asks for a password only in a terminal: run that in one, or over ssh with `ssh -t`")
    }
}

/// sudo's arguments for the service account's `open --print`. Without a
/// terminal (`ssh host 'validator open --print'`, a script) sudo can't ask
/// for a password, so `-n`: it runs where sudo asks for none (a cloud
/// server's first user such as EC2's ubuntu, AWS Session Manager's
/// ssm-user) and fails at once elsewhere. Root reads the folder itself.
#[cfg(unix)]
fn sudo_args(terminal: bool, owner: u32, exe: &Path, wait: u64, root: &Path, other: bool) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = Vec::new();
    if !terminal {
        args.push("-n".into());
    }
    args.extend(["-u".into(), format!("#{owner}").into(), "--".into(), exe.into()]);
    args.extend(["open", "--print", "--wait", &wait.to_string(), "--data-dir"].map(Into::into));
    args.push(root.into());
    // Its run prints, for this one to read; another device's link only when
    // this one prints it.
    if !other {
        args.push("--this-computer".into());
    }
    args
}

/// The link the service account's `open --print` printed through sudo.
/// What that run wrote to stderr is dropped on success: the caller prints
/// the page's lines itself, once, with its own tunnel line (sudo clears
/// SSH_CONNECTION). On a failure the validator's own words come back, with
/// its exit code ("no validator is running": 3); when sudo itself refused,
/// sudo's words and the hint.
#[cfg(unix)]
fn child_answer(code: Option<i32>, stdout: &[u8], stderr: &[u8], hint: &str) -> Res<Links> {
    use crate::cli::exit;
    let said = String::from_utf8_lossy(stderr);
    let said: Vec<&str> = said.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    // The validator's own lines, without a warning sudo may print first.
    let own: Vec<&str> = said.iter().filter_map(|l| l.strip_prefix("validator open: ")).collect();
    if code == Some(i32::from(exit::WAITING)) {
        let words = if own.is_empty() {
            "no validator is running (the service's account found none). Start it (`validator run`, or the \
             service), then run this again"
                .to_string()
        } else {
            own.join(" ")
        };
        return Err(Fail::waiting(words));
    }
    if code != Some(0) {
        if !own.is_empty() {
            let code = code.and_then(|c| u8::try_from(c).ok()).filter(|&c| c != 0).unwrap_or(exit::FAILED);
            return Err(Fail { code, msg: own.join(" ") });
        }
        let words = if said.is_empty() { hint.to_string() } else { format!("{}; {hint}", said.join("; ")) };
        return Err(Fail::failed(words));
    }
    // Its links, one a line: this computer's, then with Access on another
    // device's (link_lines).
    let printed = String::from_utf8_lossy(stdout);
    let mut lines = printed.lines().map(str::trim).filter(|l| !l.is_empty());
    let url = lines.next().unwrap_or("").to_string();
    let other = lines.next().map(str::to_string);
    if let Some(extra) = lines.next() {
        return Err(Fail::failed(format!("unexpected answer from the service account: {extra:?}")));
    }
    // The same check as the direct path: only a link on this machine's page.
    let base = url.split("/login?").next().unwrap_or("").to_string();
    let reach = base.strip_prefix("http://").unwrap_or("");
    if reach.parse::<SocketAddr>().is_err() {
        return Err(Fail::failed(format!("unexpected answer from the service account: {url:?}")));
    }
    check_link(&base, &url).map_err(Fail::failed)?;
    if let Some(o) = &other {
        check_other_link(&base, o).map_err(Fail::failed)?;
    }
    Ok(Links { this: url, other })
}

#[cfg(not(unix))]
fn through_service_account(api_file: &Path, _wait: u64, _other: bool) -> Res<Links> {
    Err(Fail::failed(service_hint(&data_root(api_file))))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A loopback address nothing listens on (yet).
    fn free_addr() -> std::net::SocketAddr {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("validator-open-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("run")).unwrap();
        dir
    }

    fn api_json(dir: &Path, url: &str, token: &str) {
        let f = ApiFile { url: url.to_string(), token: token.to_string(), pid: 1 };
        std::fs::write(dir.join("run").join("api.json"), serde_json::to_vec(&f).unwrap()).unwrap();
    }

    fn answer(body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
            .into_bytes()
    }

    #[test]
    fn asks_the_running_node_with_its_token_for_a_link_on_its_own_address() {
        let addr = free_addr();
        let base = format!("http://{addr}");
        let body = format!("{{\"url\":\"{base}/login?token=0f3a9c\"}}");
        let (srv, got) = serve_on(addr, Some("admin-token"), answer(&body));
        assert_eq!(srv, base);
        let dir = temp("ok");
        api_json(&dir, &base, "admin-token");
        let link = login_link(&DataDir::new(&dir), Duration::from_secs(5)).unwrap();
        assert_eq!(link, format!("{base}/login?token=0f3a9c"));
        let req = got.recv().unwrap();
        assert!(req.starts_with("POST /api/v1/session/login-url HTTP/1.1\r\n"), "{req}");
        assert!(req.contains("Authorization: Bearer admin-token\r\n"), "{req}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A validator on a chosen address, as `open` sees it: it answers the
    /// identity check for `token` (B130), then one more request with
    /// `response`, and hands that request back. With no token it is
    /// another program: it answers the first request, whatever it is.
    fn serve_on(
        addr: std::net::SocketAddr,
        token: Option<&str>,
        response: Vec<u8>,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        serve_many(addr, token, vec![response])
    }

    /// [`serve_on`], answering each request after the identity check with
    /// the next of `responses`, then no more.
    fn serve_many(
        addr: std::net::SocketAddr,
        token: Option<&str>,
        responses: Vec<Vec<u8>>,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind(addr).unwrap();
        let token = token.map(str::to_string);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut responses = responses.into_iter();
            for conn in l.incoming() {
                let Ok(mut s) = conn else { return };
                s.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let text = String::from_utf8_lossy(&req).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if body.len() >= len {
                            break;
                        }
                    }
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let req = String::from_utf8_lossy(&req).to_string();
                let challenge = req
                    .strip_prefix(&format!("GET {}?challenge=", node_ui::identity::PATH))
                    .and_then(|r| r.split(' ').next());
                if let (Some(t), Some(c)) = (&token, challenge) {
                    let body = serde_json::json!({ "proof": node_ui::identity::proof(t, c) }).to_string();
                    let _ = s.write_all(&answer(&body));
                    continue;
                }
                let _ = tx.send(req);
                let Some(response) = responses.next() else { return };
                let _ = s.write_all(&response);
                if responses.as_slice().is_empty() {
                    return;
                }
            }
        });
        (format!("http://{addr}"), rx)
    }

    /// B130: another program on the address `run/api.json` names gets the
    /// challenge alone, and its page is not opened.
    #[test]
    fn another_program_on_the_port_is_not_opened() {
        let addr = free_addr();
        let base = format!("http://{addr}");
        let (_srv, got) = serve_on(addr, None, answer(&format!("{{\"url\":\"{base}/login?token=0f3a9c\"}}")));
        let dir = temp("another-program");
        api_json(&dir, &base, "admin-token");
        let e = login_link(&DataDir::new(&dir), Duration::from_secs(5)).unwrap_err();
        assert!(matches!(&e, Miss::NotRunning(m) if m.contains("another program answers at")), "{e:?}");
        let req = got.recv().unwrap();
        assert!(req.starts_with("GET /api/v1/identity?challenge="), "{req}");
        assert!(!req.contains("admin-token"), "the token was not sent: {req}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_link_elsewhere_or_with_an_odd_token_is_never_opened() {
        let api = "http://127.0.0.1:27183";
        assert!(check_link(api, "http://127.0.0.1:27183/login?token=ab12_-Z").is_ok());
        for bad in [
            "http://127.0.0.1:27184/login?token=ab",
            "https://127.0.0.1:27183/login?token=ab",
            "http://evil.example/login?token=ab",
            "http://127.0.0.1:27183/login?token=",
            "http://127.0.0.1:27183/login?token=ab&next=http://evil.example",
            "http://127.0.0.1:27183.evil.example/login?token=ab",
            "javascript:alert(1)",
        ] {
            assert!(check_link(api, bad).is_err(), "{bad}");
        }
        // The node answering a link to another address is refused.
        let addr = free_addr();
        let (base, _rx) = serve_on(addr, Some("t"), answer("{\"url\":\"http://198.51.100.7:27183/login?token=ab\"}"));
        let dir = temp("elsewhere");
        api_json(&dir, &base, "t");
        let e = login_link(&DataDir::new(&dir), Duration::from_secs(5)).unwrap_err();
        assert!(matches!(e, Miss::Failed(ref m) if m.contains("not on its own address")), "{e:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_a_running_node_it_says_so_and_exits_3() {
        let dir = temp("down");
        // No api.json: not running.
        assert!(matches!(login_link(&DataDir::new(&dir), Duration::from_secs(1)), Err(Miss::NotRunning(_))));
        // A stale api.json whose address answers nothing: not running.
        let addr = free_addr();
        api_json(&dir, &format!("http://{addr}"), "t");
        assert!(matches!(login_link(&DataDir::new(&dir), Duration::from_secs(1)), Err(Miss::NotRunning(_))));
        let p = crate::cli::parse(&crate::cli::OPEN, &["--data-dir".into(), dir.display().to_string()]).unwrap();
        let f = run(&p).unwrap_err();
        assert_eq!(f.code, crate::cli::exit::WAITING);
        assert!(f.msg.contains("no validator is running"), "{}", f.msg);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn it_waits_for_a_validator_that_is_starting() {
        let dir = temp("starting");
        let addr = free_addr();
        let base = format!("http://{addr}");
        let d2 = dir.clone();
        let b2 = base.clone();
        let starter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(700));
            let (_srv, rx) = serve_on(addr, Some("t"), answer(&format!("{{\"url\":\"{b2}/login?token=feed\"}}")));
            api_json(&d2, &b2, "t");
            rx
        });
        let links = first_link(&[DataDir::new(&dir)], Duration::from_secs(10), false).unwrap();
        assert_eq!(links, Links { this: format!("{base}/login?token=feed"), other: None });
        let _ = starter.join();
        // Without a wait it does not.
        let empty = temp("never");
        assert!(matches!(first_link(&[DataDir::new(&empty)], Duration::ZERO, false), Err(Miss::NotRunning(_))));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&empty);
    }

    /// End to end against the real local UI (node-ui with its fake node):
    /// the link `open` gets signs a browser in, once.
    #[test]
    fn the_link_from_the_real_ui_signs_in_once() {
        use std::io::{Read, Write};
        let dir = temp("real-ui");
        let data = DataDir::new(&dir);
        let params = node_ui::UiParams { bind: "127.0.0.1:0".parse().unwrap(), lan: false, data: data.clone() };
        let fake = node_ui::fake::FakeNode::new(node_ui::fake::Scenario::ALL[0]);
        let h = node_ui::start(params, std::sync::Arc::new(fake)).unwrap();
        let link = login_link(&data, Duration::from_secs(5)).unwrap();
        assert!(link.starts_with(&format!("http://{}/login?token=", h.local_addr)), "{link}");
        let path = link.split_once(&h.local_addr.to_string()).unwrap().1.to_string();
        let get = |p: &str| {
            let mut s = std::net::TcpStream::connect(h.local_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            write!(s, "GET {p} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h.local_addr).unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        };
        let first = get(&path);
        assert!(first.to_ascii_lowercase().contains("set-cookie:"), "the link signs in: {first}");
        let second = get(&path);
        assert!(!second.to_ascii_lowercase().contains("set-cookie:"), "a link works once: {second}");
        // A second `open` gets a new link.
        assert_ne!(login_link(&data, Duration::from_secs(5)).unwrap(), link);
        drop(h);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A directory this account may not read (a service's) is reported as
    /// such, after any other candidate, and not waited for.
    #[cfg(unix)]
    #[test]
    fn a_service_directory_it_may_not_read_is_named_not_waited_for() {
        use std::os::unix::fs::PermissionsExt;
        let own = temp("own-empty");
        let service = temp("service-locked");
        api_json(&service, "http://127.0.0.1:9", "t");
        std::fs::set_permissions(&service, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&service).is_ok() {
            // Root reads anything: nothing to check here.
            std::fs::set_permissions(&service, std::fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let started = Instant::now();
        let got = first_link(&[DataDir::new(&own), DataDir::new(&service)], Duration::from_secs(30), false);
        assert!(started.elapsed() < Duration::from_secs(5), "not waited for");
        std::fs::set_permissions(&service, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(got, Err(Miss::Forbidden(service.join("run").join("api.json"))));
        let hint = service_hint(&data_root(&service.join("run").join("api.json")));
        assert!(hint.contains(&format!("--data-dir {}", service.display())), "{hint}");
        let _ = std::fs::remove_dir_all(&own);
        let _ = std::fs::remove_dir_all(&service);
    }

    #[test]
    fn flags_and_where_it_looks() {
        let bad = crate::cli::parse(&crate::cli::OPEN, &["--wait".into(), "601".into()]).unwrap();
        assert_eq!(run(&bad).unwrap_err().code, crate::cli::exit::USAGE);
        let p = crate::cli::parse(&crate::cli::OPEN, &["--data-dir".into(), "/srv/v".into()]).unwrap();
        let c = candidates(&p);
        assert_eq!(c.len(), 1, "--data-dir alone");
        assert_eq!(c[0].root(), Path::new("/srv/v"));
        if std::env::var_os(node_api::paths::ENV_DATA_DIR).is_none() {
            let c = candidates(&Parsed::default());
            let service = crate::service::Platform::current()
                .map(|pl| pl.default_data_dir(std::env::var("ProgramData").ok().as_deref()));
            let roots: Vec<String> = c.iter().map(|d| d.root().display().to_string()).collect();
            assert!(service.is_none_or(|s| roots.contains(&s)), "the service's too: {roots:?}");
        }
        let hint = service_hint(Path::new("/var/lib/6529-validator"));
        if cfg!(windows) {
            assert!(hint.contains("Administrator"), "{hint}");
        } else {
            assert!(hint.contains("validator open --print --data-dir /var/lib/6529-validator"), "{hint}");
        }
        assert_eq!(data_root(Path::new("/var/lib/6529-validator/run/api.json")), Path::new("/var/lib/6529-validator"));
    }

    /// A test install of rc.25 on AWS: SSH_CONNECTION showed the server's
    /// private 10.x, which no other computer reaches. Only a public address is
    /// named in the tunnel line.
    #[test]
    fn the_tunnel_names_a_public_server_address_only() {
        let at = |server: &str| server_address(&format!("198.51.100.20 50122 {server} 22"));
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        for public in [
            "203.0.113.7",
            "192.0.2.10",
            "2001:db8::7",
            // Just outside each range that is not public.
            "100.63.255.255",  // scrub-check: allow(ipv4)
            "100.128.0.0",     // scrub-check: allow(ipv4)
            "172.15.255.255",  // scrub-check: allow(ipv4)
            "172.32.0.0",      // scrub-check: allow(ipv4)
            "169.253.255.255", // scrub-check: allow(ipv4)
            "11.0.0.0",        // scrub-check: allow(ipv4)
            "198.17.255.255",  // scrub-check: allow(ipv4)
            "198.20.0.0",      // scrub-check: allow(ipv4)
            "223.255.255.255", // scrub-check: allow(ipv4)
            // 6to4, here of 203.0.113.7.
            "2002:cb00:7107::1", // scrub-check: allow(ipv6)
        ] {
            assert_eq!(at(public), ip(public), "{public}");
        }
        // An IPv4 client of an IPv6 socket: the IPv4 address, as such.
        assert_eq!(at("::ffff:203.0.113.7"), ip("203.0.113.7"));
        for not_public in [
            "10.0.1.5",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.50",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "127.0.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "192.0.0.8",
            "198.18.0.1",
            "198.19.255.254",
            "240.0.0.1",
            "255.255.255.255",
            "224.0.0.251",
            "239.255.255.250",
            "::ffff:10.0.1.5",
            "fd12:3456:789a::1",
            "fc00::1",
            "fe80::1",
            "fe80::1%eth0",
            "fec0::1", // scrub-check: allow(ipv6)
            "ff02::1",
            "::1",
            "::",
            "not-an-address",
        ] {
            assert_eq!(at(not_public), None, "{not_public}");
        }
        assert_eq!(server_address(""), None);
        assert_eq!(server_address("198.51.100.20 50122"), None);
    }

    /// The user is the one who ran sudo (`sudo validator open --print`),
    /// else this account, root too; a name a shell could read otherwise
    /// gives the placeholder.
    #[test]
    fn the_tunnel_names_who_ran_sudo_else_this_account() {
        assert_eq!(login_user(Some("ubuntu"), Some("root")).as_deref(), Some("ubuntu"));
        assert_eq!(login_user(None, Some("root")).as_deref(), Some("root"));
        assert_eq!(login_user(Some(""), Some("pi")).as_deref(), Some("pi"));
        for fine in ["first.last", "svc_user", "user@corp", "a-b", "Admin2"] {
            assert_eq!(login_user(None, Some(fine)).as_deref(), Some(fine));
        }
        for odd in ["two words", "-oProxyCommand=x", "a\tb", "x;rm", "$(id)", "a`b`", "o'brien", "ünal", "a*"] {
            assert_eq!(login_user(Some(odd), Some("root")), None, "{odd:?}: not root in its place");
            assert_eq!(login_user(None, Some(odd)), None, "{odd:?}");
        }
        assert_eq!(login_user(None, Some("")), None);
        assert_eq!(login_user(None, None), None);
    }

    #[test]
    fn the_tunnel_line_ready_to_copy() {
        let page = |s: &str| s.parse::<SocketAddr>().unwrap();
        let login = |user: Option<&str>, address: Option<&str>| Login {
            user: user.map(str::to_string),
            address: address.map(|a| a.parse().unwrap()),
        };
        // The page's own port, from the link.
        let from_link = page_addr("http://127.0.0.1:47641/login?token=ab12").unwrap();
        assert_eq!(from_link, page("127.0.0.1:47641"));
        let t = tunnel(from_link, &login(Some("ubuntu"), Some("203.0.113.7"))).unwrap();
        assert_eq!(t.command, "ssh -L 47641:127.0.0.1:47641 ubuntu@203.0.113.7");
        assert_eq!(t.note, None);
        // IPv6: brackets in -L's target, in double quotes so zsh leaves
        // them alone; the host after user@ bare, which every OpenSSH takes.
        let t = tunnel(page("[::1]:47641"), &login(Some("root"), Some("2001:db8::7"))).unwrap();
        assert_eq!(t.command, "ssh -L \"47641:[::1]:47641\" root@2001:db8::7");
        // No public address: the placeholder, and what to put there.
        let t = tunnel(from_link, &login(Some("pi"), None)).unwrap();
        assert_eq!(t.command, "ssh -L 47641:127.0.0.1:47641 pi@YOUR_SERVER_ADDRESS");
        assert_eq!(
            t.note.as_deref(),
            Some("Replace YOUR_SERVER_ADDRESS with the address you use to ssh to this computer.")
        );
        let t = tunnel(from_link, &login(None, None)).unwrap();
        assert_eq!(t.command, "ssh -L 47641:127.0.0.1:47641 YOUR_USER@YOUR_SERVER_ADDRESS");
        assert!(t.note.unwrap().starts_with("Replace YOUR_USER and YOUR_SERVER_ADDRESS with"));
        let t = tunnel(from_link, &login(None, Some("203.0.113.7"))).unwrap();
        assert_eq!(t.command, "ssh -L 47641:127.0.0.1:47641 YOUR_USER@203.0.113.7");
        assert!(t.note.unwrap().starts_with("Replace YOUR_USER with"));
        // A page on the home network needs no tunnel.
        assert_eq!(tunnel(page("192.0.2.5:27183"), &login(Some("pi"), None)), None);
        assert_eq!(page_addr("http://localhost:1/login?token=ab"), None);
        assert_eq!(page_addr("https://127.0.0.1:1/"), None);
    }

    /// What `open --print` writes after the link, each line once; the
    /// tunnel only for a page on this machine's loopback.
    #[test]
    fn print_writes_the_page_the_link_and_the_tunnel() {
        let login = Login { user: Some("ubuntu".into()), address: Some("203.0.113.7".parse().unwrap()) };
        let notes = print_notes("http://127.0.0.1:41234/login?token=ab12", false, &login);
        assert_eq!(
            notes,
            [
                "The validator's page is at http://127.0.0.1:41234.",
                "This one-time login link works once, within 24 hours. 6529 never asks you for it.",
                "From another computer, run this there, keep it open, and open the link in its browser:",
                "  ssh -L 41234:127.0.0.1:41234 ubuntu@203.0.113.7",
            ]
        );
        let placeholder = print_notes("http://127.0.0.1:41234/login?token=ab12", false, &Login::default());
        assert_eq!(placeholder.len(), 5, "{placeholder:?}");
        assert!(placeholder[4].starts_with("Replace YOUR_USER and YOUR_SERVER_ADDRESS"), "{placeholder:?}");
        let lan = print_notes("http://192.0.2.5:27183/login?token=ab12", false, &login);
        assert_eq!(lan.len(), 2, "no tunnel to a page on the home network: {lan:?}");
    }

    /// A test install of rc.25 on AWS: through the service account the
    /// page's lines came twice, the service account's run's, then this
    /// one's. Its run's are dropped, and this one prints them once.
    #[cfg(unix)]
    #[test]
    fn a_link_through_the_service_account_prints_its_lines_once() {
        let hint = service_hint(Path::new("/var/lib/6529-validator"));
        let url = "http://127.0.0.1:41234/login?token=ab12";
        let login = Login { user: Some("ubuntu".into()), address: None };
        // What the service account's run wrote: its own lines.
        let its_lines = print_notes(url, false, &Login::default()).join("\n");
        let got = child_answer(Some(0), format!("{url}\n").as_bytes(), its_lines.as_bytes(), &hint).unwrap();
        assert_eq!(got, Links { this: url.to_string(), other: None });
        let printed = print_notes(&got.this, false, &login);
        let page_lines = printed.iter().filter(|l| l.starts_with("The validator's page is at")).count();
        assert_eq!(page_lines, 1, "{printed:?}");
        assert!(
            printed.iter().any(|l| l == "  ssh -L 41234:127.0.0.1:41234 ubuntu@YOUR_SERVER_ADDRESS"),
            "{printed:?}"
        );
        // sudo refused (it wanted a password): its words, then what to run,
        // and without a terminal where sudo can ask.
        let f = child_answer(Some(1), b"", b"sudo: a password is required\n", &hint).unwrap_err();
        assert_eq!(f.code, crate::cli::exit::FAILED);
        assert_eq!(f.msg, format!("sudo: a password is required; {hint}"));
        assert_eq!(child_answer(None, b"", b"", &hint).unwrap_err().msg, hint);
        assert_eq!(sudo_hint(&hint, true), hint);
        let away = sudo_hint(&hint, false);
        assert!(away.starts_with(&hint) && away.ends_with("run that in one, or over ssh with `ssh -t`"), "{away}");
        // The service account read its folder and nothing runs: said once,
        // as such, exit 3, without the hint.
        let down = "validator open: no validator is running (no /var/lib/6529-validator/run/api.json). Start it\n";
        for said in [down.to_string(), format!("sudo: unable to resolve host box: Name or service not known\n{down}")] {
            let f = child_answer(Some(3), b"", said.as_bytes(), &hint).unwrap_err();
            assert_eq!(f.code, crate::cli::exit::WAITING);
            assert_eq!(f.msg, "no validator is running (no /var/lib/6529-validator/run/api.json). Start it");
        }
        let f = child_answer(Some(3), b"", b"", &hint).unwrap_err();
        assert_eq!(f.code, crate::cli::exit::WAITING);
        assert!(f.msg.starts_with("no validator is running (the service's account found none)"), "{}", f.msg);
        // The validator itself failed: its words, without its prefix, with
        // its exit code and without the hint.
        let f = child_answer(Some(1), b"", b"validator open: the validator answered 503: busy\n", &hint).unwrap_err();
        assert_eq!((f.code, f.msg.as_str()), (crate::cli::exit::FAILED, "the validator answered 503: busy"));
        // Anything but a link at an address and port is still refused.
        for odd in ["http://127.0.0.1:41234/x/login?token=ab", "javascript:alert(1)", ""] {
            assert!(child_answer(Some(0), odd.as_bytes(), b"", &hint).is_err(), "{odd}");
        }
        // 0.30: with Access on its run prints another device's link on a
        // second line; anything odd there, or a third line, is refused.
        let other = "http://192.168.1.20:41234/login?token=be11";
        let got = child_answer(Some(0), format!("{url}\n{other}\n").as_bytes(), b"", &hint).unwrap();
        assert_eq!(got, Links { this: url.to_string(), other: Some(other.to_string()) });
        for odd in [
            format!("{url}\nhttp://127.0.0.1:41234/login?token=be11\n"),
            format!("{url}\nhttp://192.168.1.20:41235/login?token=be11\n"),
            format!("{url}\n{other}\n{other}\n"),
        ] {
            assert!(child_answer(Some(0), odd.as_bytes(), b"", &hint).is_err(), "{odd}");
        }
    }

    /// An answer with a status of its own.
    fn answer_status(status: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
            .into_bytes()
    }

    fn url_answer(url: &str) -> Vec<u8> {
        answer(&serde_json::json!({ "url": url }).to_string())
    }

    /// 0.30: with Access on, `--print` asks for another device's link too,
    /// for its day, and prints both, this computer's first: each on its own
    /// stdout line, named on stderr as the page's buttons name them. With
    /// Access off (the node's 409), from a validator before 0.30 (its answer
    /// is this computer's link again), or on a failure: this computer's
    /// alone, as before. Without `--print` it asks for one link only.
    #[test]
    fn print_names_this_computers_link_and_another_devices() {
        let addr = free_addr();
        let base = format!("http://{addr}");
        let this = format!("{base}/login?token=0f3a9c");
        let other = format!("http://192.168.1.20:{}/login?token=be11", addr.port());
        let (_, got) = serve_many(addr, Some("t"), vec![url_answer(&this), url_answer(&other)]);
        let dir = temp("two-links");
        api_json(&dir, &base, "t");
        let links = login_links(&DataDir::new(&dir), Duration::from_secs(5), true).unwrap();
        assert_eq!(links, Links { this: this.clone(), other: Some(other.clone()) });
        assert!(got.recv().unwrap().ends_with("\r\n\r\n{}"), "this computer's, as before");
        let second = got.recv().unwrap();
        assert!(second.starts_with("POST /api/v1/session/login-url HTTP/1.1\r\n"), "{second}");
        assert!(second.ends_with(r#"{"device":"other","day":true}"#), "{second}");
        assert_eq!(
            link_lines(&links),
            vec![
                (false, "This computer:".to_string()),
                (true, this.clone()),
                (false, "Another device on your home network, such as a phone:".to_string()),
                (true, other.clone()),
            ]
        );
        let notes = print_notes(&this, true, &Login::default());
        assert_eq!(notes[1], "Each one-time login link works once, within 24 hours. 6529 never asks you for one.");
        assert_eq!(
            notes[2],
            "From outside your home network, run this on the other computer, keep it open, and open this computer's \
             link in its browser:"
        );
        // this computer's alone: its line only, as before
        let one = Links { this: this.clone(), other: None };
        assert_eq!(link_lines(&one), vec![(true, this.clone())]);
        for (name, second) in [
            ("Access off", answer_status("409 Conflict", r#"{"error":"Turn on Access."}"#)),
            ("before 0.30", url_answer(&format!("{base}/login?token=feed"))),
            ("a failure", answer_status("500 Internal Server Error", r#"{"error":"no"}"#)),
        ] {
            let addr = free_addr();
            let base = format!("http://{addr}");
            let this = format!("{base}/login?token=0f3a9c");
            let (_, _got) = serve_many(addr, Some("t"), vec![url_answer(&this), second]);
            api_json(&dir, &base, "t");
            let links = login_links(&DataDir::new(&dir), Duration::from_secs(5), true).unwrap();
            assert_eq!(links, Links { this, other: None }, "{name}");
        }
        // without --print: one request, no link for another device made
        let addr = free_addr();
        let base = format!("http://{addr}");
        let this = format!("{base}/login?token=0f3a9c");
        let (_, got) = serve_many(addr, Some("t"), vec![url_answer(&this), url_answer(&other)]);
        api_json(&dir, &base, "t");
        assert_eq!(login_link(&DataDir::new(&dir), Duration::from_secs(5)).unwrap(), this);
        assert!(got.recv().is_ok());
        assert!(got.recv_timeout(Duration::from_millis(300)).is_err(), "no second request");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Another device's link: at an IP address on the API's port, never
    /// loopback or a name, with a token alone.
    #[test]
    fn another_devices_link_is_checked() {
        let api = "http://127.0.0.1:27183";
        assert!(check_other_link(api, "http://192.168.1.20:27183/login?token=ab12_-Z").is_ok());
        assert!(check_other_link("http://192.168.1.20:27183", "http://192.168.1.20:27183/login?token=ab").is_ok());
        assert!(check_other_link(api, "http://[fd00::20]:27183/login?token=ab").is_ok());
        for bad in [
            "http://127.0.0.1:27183/login?token=ab",
            "http://[::1]:27183/login?token=ab",
            "http://0.0.0.0:27183/login?token=ab",
            "http://192.168.1.20:27184/login?token=ab",
            "https://192.168.1.20:27183/login?token=ab",
            "http://closet-pi.example:27183/login?token=ab",
            "http://192.168.1.20:27183/login?token=",
            "http://192.168.1.20:27183/login?token=ab&next=http://evil.example",
            "javascript:alert(1)",
        ] {
            assert!(check_other_link(api, bad).is_err(), "{bad}");
        }
    }

    /// Without a terminal sudo is told not to ask (`-n`); from a terminal
    /// it may.
    #[cfg(unix)]
    #[test]
    fn without_a_terminal_sudo_never_asks() {
        let (exe, root) = (Path::new("/usr/lib/6529-validator/validator"), Path::new("/var/lib/6529-validator"));
        let words = |terminal, other| {
            let args = sudo_args(terminal, 998, exe, 5, root, other);
            args.iter().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>()
        };
        let tail = [
            "-u",
            "#998",
            "--",
            "/usr/lib/6529-validator/validator",
            "open",
            "--print",
            "--wait",
            "5",
            "--data-dir",
            "/var/lib/6529-validator",
        ];
        assert_eq!(words(false, true), [&["-n"][..], &tail[..]].concat());
        assert_eq!(words(true, true), tail);
        // 0.30: when this run prints no link for another device, its run
        // makes none
        assert_eq!(words(true, false), [&tail[..], &["--this-computer"][..]].concat());
    }

    /// B52, the owner on Windows: `validator status` must find the
    /// installed validator with no `--data-dir`.
    #[test]
    fn the_installed_validator_comes_first() {
        use crate::service::Platform::{Linux, MacOs, Windows};
        let own = DataDir::new("/home/you/.local/share/6529-validator");
        let service = DataDir::new("/var/lib/6529-validator");
        let roots = |v: Vec<DataDir>| v.iter().map(|d| d.root().to_path_buf()).collect::<Vec<_>>();
        let (o, s) = (own.root().to_path_buf(), service.root().to_path_buf());
        let only = |p: PathBuf| move |d: &Path| d == p;
        for platform in [Windows, Linux] {
            let got = look_order(Some(platform), own.clone(), Some(service.clone()), only(s.clone()));
            assert_eq!(roots(got), [s.clone(), o.clone()], "{platform:?}: the service's when it exists");
            let both = look_order(Some(platform), own.clone(), Some(service.clone()), |_| true);
            assert_eq!(roots(both), [s.clone(), o.clone()], "{platform:?}: even when yours exists too");
            let none = look_order(Some(platform), own.clone(), Some(service.clone()), |_| false);
            assert_eq!(roots(none), [o.clone(), s.clone()], "{platform:?}: yours when no service is installed");
        }
        // macOS: the app's validator is yours.
        let both = look_order(Some(MacOs), own.clone(), Some(service.clone()), |_| true);
        assert_eq!(roots(both), [o.clone(), s.clone()]);
        let service_only = look_order(Some(MacOs), own.clone(), Some(service.clone()), only(s.clone()));
        assert_eq!(roots(service_only), [s.clone(), o.clone()]);
        assert_eq!(roots(look_order(None, own.clone(), None, |_| true)), std::slice::from_ref(&o));
        assert_eq!(roots(look_order(Some(Linux), own.clone(), Some(own.clone()), |_| true)), [o]);
    }

    /// Round 5: the page's "Check it yourself" said `--data-dir DIR`. The
    /// node now tells the page the folder to name, only when `validator`
    /// would not find it by itself.
    #[test]
    fn the_flag_is_needed_only_away_from_the_default_folders() {
        assert!(found_without_flag(&DataDir::resolve(None)));
        let elsewhere = std::env::temp_dir().join(format!("validator-open-elsewhere-{}", std::process::id()));
        assert!(!found_without_flag(&DataDir::new(elsewhere)));
        if let Some(platform) = crate::service::Platform::current() {
            let program_data = std::env::var("ProgramData").ok();
            let installed = DataDir::new(platform.default_data_dir(program_data.as_deref()));
            assert!(found_without_flag(&installed));
        }
    }
}
