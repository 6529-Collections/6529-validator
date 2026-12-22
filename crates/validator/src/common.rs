//! What the subcommands share: their errors and exit codes, the data
//! directory and its configuration, protocol time, files written safely,
//! and hex and time formatting.

use crate::cli::{self, exit, Parsed, Spec};
use node_api::{Clock, DataDir, DevnetGenesis, NetworkParams, Validated};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// A subcommand that did not finish: its exit code and what to say.
#[derive(Debug, PartialEq, Eq)]
pub struct Fail {
    /// One of [`exit`].
    pub code: u8,
    /// Plain words for stderr.
    pub msg: String,
}

impl Fail {
    /// Failed (exit 1).
    pub fn failed(msg: impl Into<String>) -> Self {
        Fail { code: exit::FAILED, msg: msg.into() }
    }

    /// A usage error (exit 2).
    pub fn usage(msg: impl Into<String>) -> Self {
        Fail { code: exit::USAGE, msg: msg.into() }
    }

    /// Waiting (exit 3).
    pub fn waiting(msg: impl Into<String>) -> Self {
        Fail { code: exit::WAITING, msg: msg.into() }
    }

    /// A part of the node not in this build (exit 4).
    pub fn not_yet(msg: impl Into<String>) -> Self {
        Fail { code: exit::NOT_YET, msg: msg.into() }
    }
}

/// A subcommand's result.
pub type Res<T> = Result<T, Fail>;

/// Parses, prints the page on `--help`, runs `body`, and turns the result
/// into the exit code. A usage error prints the short usage after it.
pub fn main_of(spec: &Spec, args: &[String], body: impl FnOnce(&Parsed) -> Res<()>) -> ExitCode {
    if cli::wants_help(args) {
        print!("{}", cli::help(spec));
        return ExitCode::SUCCESS;
    }
    let p = match cli::parse(spec, args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("validator {}: {e}\n\n{}", spec.name, cli::short_usage(spec));
            return ExitCode::from(exit::USAGE);
        }
    };
    match body(&p) {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            if !f.msg.is_empty() {
                eprintln!("validator {}: {}", spec.name, f.msg);
            }
            if f.code == exit::USAGE {
                eprintln!("\n{}", cli::short_usage(spec));
            }
            ExitCode::from(f.code)
        }
    }
}

/// `--watch SECS` of `validator status` and `validator awards`: 1 to 3,600
/// seconds, or `None` without it.
///
/// # Errors
///
/// Not a number of seconds in that range (usage).
pub fn watch_secs(p: &Parsed) -> Res<Option<u64>> {
    let Some(w) = p.get("--watch") else { return Ok(None) };
    let s: u64 = w.parse().map_err(|_| Fail::usage(format!("--watch {w:?}: seconds")))?;
    if !(1..=3600).contains(&s) {
        return Err(Fail::usage("--watch: 1 to 3,600 seconds"));
    }
    Ok(Some(s))
}

/// The data directory of `--data-dir`, `VALIDATOR_DATA_DIR` or the
/// platform's default.
pub fn data_dir(p: &Parsed) -> DataDir {
    DataDir::resolve(p.get("--data-dir").map(Path::new))
}

/// The data directory a command that reads a validator looks at, as
/// `validator open` does: `--data-dir` (or `VALIDATOR_DATA_DIR`) alone;
/// otherwise the installed validator's ([`crate::open::look_order`]): on
/// Windows and Linux the service's (`C:\ProgramData\6529-validator`,
/// `/var/lib/6529-validator`) when it exists, on macOS the app's, which is
/// your own. Round 3's Windows subject: Help offered `validator status`,
/// which looked only in `%LOCALAPPDATA%` and said to start a second
/// validator; B52, the owner: `validator status` needed `--data-dir`.
pub fn found_data_dir(p: &Parsed) -> DataDir {
    crate::open::candidates(p).into_iter().next().unwrap_or_else(|| data_dir(p))
}

/// The line a command that reads a validator starts with: which data
/// directory it read, and whose it is when it is an installed service's.
pub fn data_dir_line(data: &DataDir) -> String {
    let service = crate::service::Platform::current()
        .is_some_and(|pl| Path::new(&pl.default_data_dir(std::env::var("ProgramData").ok().as_deref())) == data.root());
    let whose = if service { " (the installed service's)" } else { "" };
    format!("Data directory: {}{whose}", data.root().display())
}

/// Stops a command that reads a validator when this account may not read
/// its data directory, the installed service's, and says how to read it.
///
/// # Errors
///
/// The directory, its `run/` files or `files` are not this account's to
/// read.
pub fn readable(data: &DataDir, command: &str, files: &[PathBuf]) -> Res<()> {
    let denied = |r: std::io::Result<()>| matches!(r, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied);
    let dir_denied = denied(std::fs::read_dir(data.root()).map(|_| ()));
    let file_denied =
        [data.api_file(), data.status_file()].iter().chain(files).any(|f| denied(std::fs::File::open(f).map(|_| ())));
    if dir_denied || file_denied {
        return Err(Fail::failed(admin_hint(crate::service::Platform::current(), data.root(), command)));
    }
    Ok(())
}

/// What to run when only the service and administrators may read `dir`.
pub fn admin_hint(platform: Option<crate::service::Platform>, dir: &Path, command: &str) -> String {
    use crate::service::Platform;
    let shown = shell_word(&dir.display().to_string());
    match platform {
        Some(Platform::Windows) => format!(
            "only the service and Administrators may read {shown}. Run PowerShell as Administrator, then run \
             `validator {command}` again"
        ),
        Some(pl @ (Platform::Linux | Platform::MacOs)) => format!(
            "only the service's account may read {shown}. Run `sudo -u {} validator {command}`",
            pl.default_user()
        ),
        None => format!("this account may not read {shown}"),
    }
}

/// A data directory's configuration, validated, and its network.
#[derive(Clone, Debug)]
pub struct Loaded {
    /// The data directory.
    pub data: DataDir,
    /// The configuration file read.
    pub config_path: PathBuf,
    /// The configuration, validated.
    pub config: Validated,
    /// Mainnet or the devnet of the genesis.
    pub network: NetworkParams,
    /// The devnet's genesis, on a devnet.
    pub genesis: Option<DevnetGenesis>,
}

impl Loaded {
    /// Protocol time: the system clock on mainnet, the devnet's clock on a
    /// devnet.
    pub fn now(&self) -> u64 {
        match &self.genesis {
            Some(g) => g.clock().map(|c| c.now()).unwrap_or_else(|_| unix_now()),
            None => unix_now(),
        }
    }

    /// The keystore password file.
    pub fn password_file(&self) -> PathBuf {
        self.data.password(&self.config.config.keys.password_file)
    }
}

/// Reads `<data>/config.toml` (or `config`), validates it, and on a devnet
/// reads its genesis (a relative path is relative to the configuration's
/// directory).
///
/// # Errors
///
/// No configuration (run `validator init`), a file that does not parse or
/// validate, or a devnet genesis that does not.
pub fn load(data: &DataDir, config: Option<&Path>) -> Res<Loaded> {
    let path = config.map(Path::to_path_buf).unwrap_or_else(|| data.config());
    // Said for a holder (language round 5: "no configuration at …").
    if !path.exists() {
        return Err(Fail::failed(format!(
            "no validator is set up in {}. Open 6529 Validator, or run validator init{}.",
            path.parent().map_or_else(|| path.display().to_string(), |p| p.display().to_string()),
            data_dir_flag(data)
        )));
    }
    let cfg = node_api::Config::load(&path).map_err(Fail::usage)?;
    let validated = cfg.validate().map_err(|e| Fail::usage(format!("{}:\n{e}", path.display())))?;
    let (network, genesis) = match &validated.config.devnet {
        None => (NetworkParams::mainnet(), None),
        Some(d) => {
            let base = path.parent().unwrap_or_else(|| Path::new("."));
            let gpath = if d.genesis.is_absolute() { d.genesis.clone() } else { base.join(&d.genesis) };
            let g = read_genesis(&gpath)?;
            if d.node_index as usize >= g.nodes.len() {
                return Err(Fail::usage(format!(
                    "devnet.node_index {} but {} lists {} nodes",
                    d.node_index,
                    gpath.display(),
                    g.nodes.len()
                )));
            }
            let net = g.network().map_err(Fail::usage)?;
            (if let Some(s) = d.switch_day { net.switching_at(s) } else { net }, Some(g))
        }
    };
    // The chain whose time it is (D168): mainnet's chain 2 from cycle 20765,
    // or chain 1 before it; a folder that ran chain 2 stays on it.
    let now = match &genesis {
        Some(g) => g.clock().map(|c| node_api::Clock::now(&c)).unwrap_or_else(|_| unix_now()),
        None => unix_now(),
    };
    let network = network.current_for(now, data);
    Ok(Loaded { data: data.clone(), config_path: path, config: validated, network, genesis })
}

/// Reads and checks a devnet genesis.
///
/// # Errors
///
/// Unreadable (exit 1, one line: round 6, a missing devnet.toml printed
/// the usage after it, exit 2), unparsable or invalid.
pub fn read_genesis(path: &Path) -> Res<DevnetGenesis> {
    let text = std::fs::read_to_string(path).map_err(|e| Fail::failed(format!("{}: {e}", path.display())))?;
    let g = DevnetGenesis::parse(&text).map_err(|e| Fail::usage(format!("{}: {e}", path.display())))?;
    g.validate().map_err(|e| Fail::usage(format!("{}:\n{e}", path.display())))?;
    Ok(g)
}

/// ` --data-dir DIR` when the directory is not the default one, for the
/// commands this prints.
pub fn data_dir_flag(data: &DataDir) -> String {
    if *data == DataDir::resolve(None) {
        String::new()
    } else {
        // One separator throughout, as the page prints it (round 6).
        format!(" --data-dir {}", shell_word(&shown(data.root())))
    }
}

/// A word quoted for a shell when it holds anything but plain characters.
pub fn shell_word(s: &str) -> String {
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:\\=@,+%".contains(c) || (!c.is_ascii() && !c.is_control()));
    if plain {
        s.to_string()
    } else {
        format!("\"{}\"", s.replace('"', "\\\""))
    }
}

/// Unix seconds now.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// `YYYY-MM-DD` of a cycle day.
pub fn date_of(day: u64) -> String {
    let d = crate::output::date_of_day(day);
    format!("{}-{}-{}", &d[..4], &d[4..6], &d[6..])
}

/// A path with this platform's separators throughout: a configured
/// `secrets/password` under a Windows data directory reads
/// `C:\...\secrets\password`, not `C:\...\secrets/password`.
pub fn native_path(p: &Path) -> PathBuf {
    p.components().collect()
}

/// `\\?\C:\x` to `C:\x`: Windows' canonical form is not what people type.
pub fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => p,
    }
}

/// A path with one separator throughout, the one it starts with: a data
/// directory given as `D:/v/me` shows its config as `D:/v/me/config.toml`,
/// not `D:/v/me\config.toml` (as an operator once saw it).
pub fn shown(p: &Path) -> String {
    let s = p.display().to_string();
    match (s.find('/'), s.find('\\')) {
        (Some(f), Some(b)) if f < b => s.replace('\\', "/"),
        (Some(_), Some(_)) => s.replace('/', "\\"),
        _ => s,
    }
}

/// `name` in the folder `given`, written as the person wrote the folder:
/// with its separator, and with no folder for the current one (round 5:
/// `cert export --out-dir cli/export` printed `cli\export\certificate-
/// 20758.ce`).
pub fn shown_in(given: &Path, name: &str) -> String {
    let g = given.to_string_lossy();
    let g = g.trim_end_matches(['/', '\\']);
    if g.is_empty() || g == "." {
        return name.to_string();
    }
    let sep = if g.contains('\\') && !g.contains('/') { '\\' } else { '/' };
    format!("{g}{sep}{name}")
}

/// A day as a holder types it: a date, `2026-11-14` (or `20261114`), or,
/// for scripts, the day's number, `20771` (days since 1 Jan 1970).
///
/// # Errors
///
/// Neither a date nor a number of a day.
pub fn parse_day(s: &str) -> Result<u32, String> {
    let t = s.trim();
    let digits: String = t.chars().filter(|c| *c != '-').collect();
    let dashed = t.len() == 10 && t.as_bytes()[4] == b'-' && t.as_bytes()[7] == b'-';
    if (dashed || t.len() == 8) && digits.len() == 8 && digits.bytes().all(|b| b.is_ascii_digit()) {
        let day = tdh_core::cycle::day_number(&digits).map_err(|_| "not a date, such as 2026-11-14".to_string())?;
        return u32::try_from(day).map_err(|_| "a date before 1970".to_string());
    }
    if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
        return t.parse().map_err(|_| "not a date, such as 2026-11-14".to_string());
    }
    Err("not a date, such as 2026-11-14".to_string())
}

/// A cycle day as the page writes it: `Sun 1 Nov`.
pub fn weekday_date_of(day: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let d = crate::output::date_of_day(day);
    let month: usize = d[4..6].parse().unwrap_or(1);
    let dom: u32 = d[6..].parse().unwrap_or(1);
    format!("{} {dom} {}", WEEKDAYS[(day % 7) as usize], MONTHS[month.clamp(1, 12) - 1])
}

/// `YYYY-MM-DD HH:MM UTC` of Unix seconds.
pub fn time_of(unix: u64) -> String {
    let s = unix % 86_400;
    format!("{} {:02}:{:02} UTC", date_of(unix / 86_400), s / 3600, (s / 60) % 60)
}

/// `HH:MM UTC` of Unix seconds.
pub fn clock_of(unix: u64) -> String {
    let s = unix % 86_400;
    format!("{:02}:{:02} UTC", s / 3600, (s / 60) % 60)
}

/// This machine's offset from UTC at `unix`, in seconds (daylight saving
/// as of that moment); 0 when it cannot tell.
pub fn local_offset_secs(unix: u64) -> i64 {
    // Tests read as on a UTC machine unless one sets an offset.
    #[cfg(test)]
    if let Some(o) = TEST_OFFSET.with(std::cell::Cell::get) {
        return o;
    }
    // The system's time zone: `TZ` first on every platform, then the
    // platform's own, /etc/localtime on Linux and macOS or Windows' zone
    // under its IANA name. An error is "cannot tell".
    i64::try_from(unix)
        .ok()
        .and_then(|t| jiff::Timestamp::from_second(t).ok())
        .zip(jiff::tz::TimeZone::try_system().ok())
        .map_or(0, |(t, tz)| i64::from(tz.to_offset(t).seconds()))
}

#[cfg(test)]
thread_local! {
    /// The local offset tests see: UTC unless a test sets one.
    pub static TEST_OFFSET: std::cell::Cell<Option<i64>> = const { std::cell::Cell::new(Some(0)) };
    /// [`set_local_time`] in a test, per test thread.
    pub static TEST_LOCAL_TIME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// `[ui] local_time` as this command read it ([`set_local_time`]).
#[cfg(not(test))]
static LOCAL_TIME: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Times in this computer's time zone beside UTC ("Show this computer's
/// time", `[ui] local_time`), as the page shows them. Off by default: every
/// time is UTC alone, so a screenshot gives away no time zone (B134).
pub fn set_local_time(on: bool) {
    #[cfg(test)]
    TEST_LOCAL_TIME.with(|c| c.set(on));
    #[cfg(not(test))]
    LOCAL_TIME.store(on, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(test)]
fn local_time_on() -> bool {
    TEST_LOCAL_TIME.with(std::cell::Cell::get)
}

#[cfg(not(test))]
fn local_time_on() -> bool {
    LOCAL_TIME.load(std::sync::atomic::Ordering::Relaxed)
}

/// `[ui] local_time` in the configuration of the validator at `data`; off
/// when it has none or the file doesn't read.
pub fn local_time_setting(data: &node_api::DataDir) -> bool {
    node_api::Config::load(&data.config()).is_ok_and(|c| c.ui.local_time)
}

/// `HH:MM UTC` (B134: UTC by default, as the page). With
/// [`set_local_time`] on and a computer not set to UTC, the owner's form,
/// `21:30 your time (19:30 UTC)` (owner, B42: "here" read as a place).
pub fn clock_here(unix: u64) -> String {
    clock_here_with(unix, if local_time_on() { local_offset_secs(unix) } else { 0 })
}

/// The date of `unix` by this computer's calendar, as a day number: UTC's
/// unless [`set_local_time`] is on (the page's `localDay`, lib.js).
pub fn local_day(unix: u64) -> u64 {
    let offset = if local_time_on() { local_offset_secs(unix) } else { 0 };
    let t = i64::try_from(unix).unwrap_or(i64::MAX).saturating_add(offset);
    u64::try_from(t).unwrap_or(0) / 86_400
}

/// [`clock_here`] at a given offset from UTC.
pub fn clock_here_with(unix: u64, offset_secs: i64) -> String {
    if offset_secs == 0 {
        return clock_of(unix);
    }
    let local = (i64::try_from(unix).unwrap_or(i64::MAX) + offset_secs).rem_euclid(86_400);
    format!("{:02}:{:02} your time ({})", local / 3600, (local / 60) % 60, clock_of(unix))
}

/// A moment as `HH:MM UTC` on the day of `now`, else with its day:
/// `Tue 3 Nov, 02:15 UTC` (round 6's operator: "Paused since 02:15 UTC"
/// on Wed 4 Nov at 02:00 read as a time to come).
pub fn when_of(unix: u64, now: u64) -> String {
    if unix / 86_400 == now / 86_400 {
        clock_here(unix)
    } else {
        format!("{}, {}", weekday_date_of(unix / 86_400), clock_here(unix))
    }
}

/// A duration in plain words: `45 s`, `12 min`, `3 h 5 min`, `2 days`.
pub fn ago(secs: u64) -> String {
    match secs {
        0..=89 => format!("{secs} s"),
        90..=5_399 => format!("{} min", (secs + 30) / 60),
        5_400..=172_799 => {
            let m = (secs + 30) / 60;
            if m.is_multiple_of(60) {
                format!("{} h", m / 60)
            } else {
                format!("{} h {} min", m / 60, m % 60)
            }
        }
        _ => format!("{} days", secs / 86_400),
    }
}

/// `0x1234…cdef`: the start and end of a long hex string.
pub fn short_hex(h: &str) -> String {
    if h.len() > 14 && h.is_char_boundary(6) && h.is_char_boundary(h.len() - 4) {
        format!("{}…{}", &h[..6], &h[h.len() - 4..])
    } else {
        h.to_string()
    }
}

/// An integer with thousands separators: `1,234,567`.
pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `part / whole` as a percentage with one decimal, `-` for an empty whole,
/// and all of it as `100%`, as the page writes it (round 6: the CLI said
/// "100.0%", the page "100%").
pub fn percent(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "-".into();
    }
    let per_mille = (u128::from(part) * 1000 + u128::from(whole) / 2) / u128::from(whole);
    if per_mille >= 1000 {
        return "100%".into();
    }
    format!("{}.{}%", per_mille / 10, per_mille % 10)
}

/// Bytes from a file holding raw bytes or hex text (`0x` optional,
/// whitespace ignored). A file is read as hex only when all of it is hex
/// digits and whitespace, with an optional `0x`.
///
/// # Errors
///
/// The file could not be read.
pub fn read_bytes_or_hex(path: &Path) -> Res<Vec<u8>> {
    let raw = std::fs::read(path).map_err(|e| Fail::failed(format!("{}: {e}", path.display())))?;
    Ok(bytes_or_hex(raw))
}

/// [`read_bytes_or_hex`] on bytes already read.
pub fn bytes_or_hex(raw: Vec<u8>) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(&raw) else { return raw };
    let compact: String = text.split_whitespace().collect();
    let digits = compact.strip_prefix("0x").unwrap_or(&compact);
    if !digits.is_empty() && digits.len().is_multiple_of(2) && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(b) = keys::hex::decode(digits) {
            return b;
        }
    }
    raw
}

/// Writes `bytes` to `path` safely: a temporary file in the same directory,
/// flushed, renamed over the target. With `private`, the file is readable
/// only by its owner on Unix (0600).
///
/// # Errors
///
/// I/O.
pub fn write_file(path: &Path, bytes: &[u8], private: bool) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut r = [0u8; 8];
    getrandom::getrandom(&mut r).map_err(|e| std::io::Error::other(e.to_string()))?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = dir.join(format!(".{name}.{}.{}.tmp", std::process::id(), keys::hex::encode(&r)));
    let result = (|| {
        let mut f = open_new(&tmp, private)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Creates a new file, 0600 on Unix when `private`.
fn open_new(path: &Path, private: bool) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if private {
            o.mode(0o600);
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    o.open(path)
}

/// Creates `dir` (and its parents), 0700 on Unix when `private`.
///
/// # Errors
///
/// I/O.
pub fn make_dir(dir: &Path, private: bool) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

/// Whether others than the owner may read `path`: its mode on Unix; on
/// Windows, whether its access list lets every user of the machine read it
/// (round 6's operator: init said "only its owner can read it" of a
/// password file outside the user profile that BUILTIN\Users could read).
pub fn readable_by_others(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
    }
    #[cfg(windows)]
    {
        windows_sddl(path).is_some_and(|s| sddl_open_to_others(&s))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

/// `path`'s access list as SDDL, from `icacls PATH /save`, which writes it
/// in language-neutral form (UTF-16: the file's name, then its SDDL).
#[cfg(windows)]
fn windows_sddl(path: &Path) -> Option<String> {
    let mut r = [0u8; 8];
    getrandom::getrandom(&mut r).ok()?;
    let tmp = std::env::temp_dir().join(format!("validator-acl-{}-{}.txt", std::process::id(), keys::hex::encode(&r)));
    let ok = std::process::Command::new(crate::service::system_program("icacls"))
        .arg(path)
        .arg("/save")
        .arg(&tmp)
        .arg("/Q")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let bytes = std::fs::read(&tmp).ok();
    let _ = std::fs::remove_file(&tmp);
    let bytes = bytes.filter(|_| ok)?;
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let text = String::from_utf16_lossy(&units);
    text.lines().find(|l| l.contains("D:")).map(str::to_string)
}

/// Whether an SDDL access list allows reading to everyone, every signed-in
/// user or every local user (`WD`, `AU`, `BU`, `IU`, or their SIDs) on the
/// object itself (an inherit-only entry does not count). Only Windows
/// reads access lists; elsewhere its tests use it.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn sddl_open_to_others(sddl: &str) -> bool {
    let dacl = sddl.split("D:").nth(1).unwrap_or("");
    let dacl = dacl.split("S:").next().unwrap_or(dacl);
    dacl.split('(').filter_map(|a| a.split(')').next()).any(|ace| {
        let f: Vec<&str> = ace.split(';').collect();
        if f.len() < 6 || f[0] != "A" || f[1].contains("IO") {
            return false;
        }
        let trustee = f[5];
        let broad = ["WD", "AU", "BU", "IU", "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4"].contains(&trustee);
        let rights = f[2];
        let reads = ["FA", "FR", "GA", "GR", "GX", "RC"].iter().any(|r| rights.contains(r))
            || rights.strip_prefix("0x").and_then(|h| u32::from_str_radix(h, 16).ok()).is_some_and(|m| {
                // FILE_READ_DATA, GENERIC_READ, GENERIC_ALL.
                m & 0x1 != 0 || m & 0x8000_0000 != 0 || m & 0x1000_0000 != 0
            });
        broad && reads
    })
}

/// The command that makes a Windows data directory readable only by this
/// user, SYSTEM and Administrators, for a holder to run.
pub fn windows_private_command(dir: &Path) -> String {
    format!(
        "icacls {} /inheritance:r /grant:r \"%USERNAME%:(OI)(CI)F\" \"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\"",
        shell_word(&dir.display().to_string())
    )
}

/// Prints `v` as pretty JSON on stdout.
pub fn print_json<T: serde::Serialize>(v: &T) {
    match serde_json::to_string_pretty(v) {
        Ok(s) => println!("{s}"),
        Err(e) => eprintln!("validator: JSON: {e}"),
    }
}

/// The 32-byte value of a `0x` hex string.
///
/// # Errors
///
/// Anything else.
pub fn parse_b32(s: &str, what: &str) -> Res<[u8; 32]> {
    node_api::hex::parse32(s).map_err(|_| Fail::usage(format!("{what} {s:?}: 0x and 64 hex digits")))
}

/// An Ethereum address.
///
/// # Errors
///
/// Not `0x` and 40 hex digits.
pub fn parse_address(s: &str) -> Res<keys::Address> {
    keys::Address::parse(s.trim()).map_err(|_| {
        Fail::usage(format!("{s:?} is not a wallet address. A wallet address is 0x followed by 40 characters."))
    })
}

/// `NUMBER:0xHASH`, a reference block.
///
/// # Errors
///
/// Anything else.
pub fn parse_ref_block(s: &str) -> Res<(u64, [u8; 32])> {
    let (n, h) = s.split_once(':').ok_or_else(|| Fail::usage(format!("--ref-block {s:?}: NUMBER:0xHASH")))?;
    let n: u64 = n
        .trim()
        .replace(['_', ','], "")
        .parse()
        .map_err(|_| Fail::usage(format!("--ref-block {s:?}: NUMBER:0xHASH")))?;
    Ok((n, parse_b32(h, "--ref-block hash")?))
}

/// Base64 (RFC 4648, with padding).
pub fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], chunk.get(1).copied().unwrap_or(0), chunk.get(2).copied().unwrap_or(0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// B52: which folder a command read, and what to run when only the
    /// service may read it.
    #[test]
    fn the_data_directory_is_named_and_a_locked_one_says_what_to_run() {
        use crate::service::Platform;
        let mine = DataDir::new(std::env::temp_dir().join(format!("validator-common-mine-{}", std::process::id())));
        assert_eq!(data_dir_line(&mine), format!("Data directory: {}", mine.root().display()));
        if let Some(pl) = Platform::current() {
            let installed = DataDir::new(pl.default_data_dir(std::env::var("ProgramData").ok().as_deref()));
            assert!(data_dir_line(&installed).ends_with(" (the installed service's)"), "{}", data_dir_line(&installed));
        }
        let win = admin_hint(Some(Platform::Windows), Path::new(r"C:\ProgramData\6529-validator"), "status");
        assert!(win.contains("Run PowerShell as Administrator, then run `validator status` again"), "{win}");
        let linux = admin_hint(Some(Platform::Linux), Path::new("/var/lib/6529-validator"), "status");
        assert!(linux.ends_with("Run `sudo -u validator6529 validator status`"), "{linux}");
        let mac = admin_hint(Some(Platform::MacOs), Path::new("/Library/Application Support/6529-validator"), "id");
        assert!(mac.contains("\"/Library/Application Support/6529-validator\""), "{mac}");
        assert!(mac.ends_with("`sudo -u _validator6529 validator id`"), "{mac}");
        // A folder this account reads is no reason to stop.
        std::fs::create_dir_all(mine.root()).unwrap();
        assert_eq!(readable(&mine, "status", &[]), Ok(()));
        let _ = std::fs::remove_dir_all(mine.root());
    }

    #[test]
    fn formatting() {
        assert_eq!(date_of(20_741), "2026-10-15");
        assert_eq!(weekday_date_of(20_758), "Sun 1 Nov");
        assert_eq!(weekday_date_of(20_757), "Sat 31 Oct");
        assert_eq!(weekday_date_of(0), "Thu 1 Jan");
        let joined = Path::new("data").join("secrets/password");
        assert_eq!(native_path(&joined), ["data", "secrets", "password"].iter().collect::<PathBuf>());
        assert_eq!(time_of(20_741 * 86_400 + 3_600 * 19 + 60 * 5), "2026-10-15 19:05 UTC");
        assert_eq!(thousands(1_234_567), "1,234,567");
        assert_eq!(thousands(12), "12");
        assert_eq!(percent(2, 3), "66.7%");
        assert_eq!(percent(1, 0), "-");
        assert_eq!(
            (percent(5, 5), percent(9_999, 10_000), percent(1, 2)),
            ("100%".into(), "100%".into(), "50.0%".into())
        );
        assert_eq!(ago(30), "30 s");
        assert_eq!(ago(600), "10 min");
        assert_eq!(ago(3 * 3600 + 300), "3 h 5 min");
        assert_eq!(ago(3 * 86_400), "3 days");
        assert_eq!(short_hex(&format!("0x{}", "ab".repeat(32))), "0xabab…abab");
        assert_eq!(shell_word("plain/path"), "plain/path");
        assert_eq!(shell_word("C:\\Program Files\\x"), "\"C:\\Program Files\\x\"");
    }

    #[test]
    fn base64_is_rfc4648() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(&[0u8; 32]).len(), 44);
    }

    #[test]
    fn bytes_or_hex_reads_both() {
        assert_eq!(bytes_or_hex(b"0x0102\n".to_vec()), vec![1, 2]);
        assert_eq!(bytes_or_hex(b"01 02".to_vec()), vec![1, 2]);
        assert_eq!(bytes_or_hex(vec![0x53, 0x03, 0xff]), vec![0x53, 0x03, 0xff]);
        assert_eq!(bytes_or_hex(b"0x1".to_vec()), b"0x1".to_vec(), "odd length is not hex");
    }

    #[test]
    fn ref_blocks_and_addresses() {
        let h = format!("0x{}", "cd".repeat(32));
        assert_eq!(parse_ref_block(&format!("23_456_789:{h}")).unwrap().0, 23_456_789);
        assert!(parse_ref_block("12").is_err());
        assert!(parse_address("0x12").is_err());
        assert!(parse_address(&format!("0x{}", "aB".repeat(20))).is_ok());
    }

    #[test]
    fn files_are_replaced_whole() {
        let dir = std::env::temp_dir().join(format!("validator-common-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let f = dir.join("sub").join("x.json");
        write_file(&f, b"one", true).unwrap();
        write_file(&f, b"two", true).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"two");
        assert_eq!(std::fs::read_dir(f.parent().unwrap()).unwrap().count(), 1, "no temporary file left");
        #[cfg(unix)]
        assert!(!readable_by_others(&f));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 5: `cert export --out-dir cli/export` echoed `cli\export\...`.
    #[test]
    fn a_file_is_shown_in_its_folder_as_the_folder_was_given() {
        assert_eq!(shown_in(Path::new("cli/export"), "certificate-20758.ce"), "cli/export/certificate-20758.ce");
        assert_eq!(shown_in(Path::new("cli/export/"), "c.ce"), "cli/export/c.ce");
        assert_eq!(shown_in(Path::new(r"cli\export"), "c.ce"), r"cli\export\c.ce");
        assert_eq!(shown_in(Path::new("."), "c.ce"), "c.ce");
        assert_eq!(shown(&Path::new("D:/v/me").join("config.toml")), "D:/v/me/config.toml");
        assert_eq!(shown(Path::new("/var/lib/6529-validator/config.toml")), "/var/lib/6529-validator/config.toml");
        assert_eq!(shown_in(Path::new(""), "c.ce"), "c.ce");
        assert_eq!(strip_verbatim(PathBuf::from(r"\\?\D:\v\validator.exe")), PathBuf::from(r"D:\v\validator.exe"));
        // Round 6: a data directory given with `/`, its node's folder
        // joined with `\`, is printed with one separator.
        assert_eq!(data_dir_flag(&DataDir::new(r"D:/v/dn\node-5")), " --data-dir D:/v/dn/node-5");
    }

    /// Round 6's operator: on Windows init said "only its owner can read it"
    /// of a password that BUILTIN\Users could read (inherited `(RX)`).
    #[test]
    fn an_access_list_open_to_every_user_is_seen() {
        // icacls /save of a file in a folder that Users may read and run.
        assert!(sddl_open_to_others("D:(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;FA;;;LA)(A;ID;0x1200a9;;;BU)"));
        assert!(sddl_open_to_others("D:PAI(A;;FR;;;WD)"));
        assert!(sddl_open_to_others("D:(A;;0x80000000;;;S-1-5-11)"));
        // The owner, SYSTEM and Administrators only: private.
        assert!(!sddl_open_to_others("D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-21-1-2-3-1001)"));
        // An inherit-only entry for Users does not apply to the file itself.
        assert!(!sddl_open_to_others("D:PAI(A;OICIIO;FR;;;BU)(A;;FA;;;SY)"));
        // A deny entry is not a grant; write-only is not reading.
        assert!(!sddl_open_to_others("D:(D;;FA;;;WD)(A;;0x2;;;BU)"));
        assert!(windows_private_command(Path::new(r"D:\v")).starts_with(r"icacls D:\v /inheritance:r"));
    }

    /// Round 6: "Times are UTC only"; "Paused since 02:15 UTC" on the next
    /// day read as a time to come.
    #[test]
    fn times_name_the_local_hour_and_their_day() {
        let t = 20_760 * 86_400 + 2 * 3600 + 15 * 60;
        assert_eq!(clock_here_with(t, 0), "02:15 UTC");
        assert_eq!(clock_here_with(t, 3600), "03:15 your time (02:15 UTC)");
        assert_eq!(clock_here_with(t, -6 * 3600), "20:15 your time (02:15 UTC)");
        assert_eq!(when_of(t, t + 3600), "02:15 UTC");
        assert_eq!(when_of(t, t + 86_400), "Tue 3 Nov, 02:15 UTC");
        // B134: UTC unless the holder chose this computer's time.
        TEST_OFFSET.with(|o| o.set(Some(3600)));
        assert_eq!(clock_here(t), "02:15 UTC");
        set_local_time(true);
        assert_eq!(clock_here(t), "03:15 your time (02:15 UTC)");
        set_local_time(false);
        TEST_OFFSET.with(|o| o.set(Some(0)));
    }

    /// This computer's offset through jiff itself, not the test hook: 0
    /// past the times jiff holds (its last second is 253_402_207_200), and
    /// within the offsets any zone has.
    #[test]
    fn the_offset_comes_from_the_system_zone() {
        TEST_OFFSET.with(|o| o.set(None));
        assert_eq!(local_offset_secs(u64::MAX), 0);
        assert_eq!(local_offset_secs(253_402_207_201), 0);
        assert!(local_offset_secs(1_800_000_000).abs() <= 26 * 3600);
        TEST_OFFSET.with(|o| o.set(Some(0)));
    }

    /// B134: `[ui] local_time` from the validator's config.toml, off when
    /// unset or unreadable.
    #[test]
    fn the_time_setting_is_read_from_the_config() {
        let dir = std::env::temp_dir().join(format!("validator-local-time-{}", std::process::id()));
        let data = node_api::DataDir::new(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::remove_file(data.config());
        assert!(!local_time_setting(&data), "no config.toml");
        std::fs::write(data.config(), "[ui]\nlan = false\n").unwrap();
        assert!(!local_time_setting(&data), "off by default");
        std::fs::write(data.config(), "[ui]\nlocal_time = true\n").unwrap();
        assert!(local_time_setting(&data));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Language round 5: a day is typed as a date; its number still works
    /// for scripts.
    #[test]
    fn a_day_is_a_date_or_its_number() {
        assert_eq!(parse_day("2026-11-14"), Ok(20_771));
        assert_eq!(parse_day("20261114"), Ok(20_771));
        assert_eq!(parse_day("20771"), Ok(20_771));
        assert_eq!(parse_day(" 2026-11-01 "), Ok(20_758));
        for bad in ["2026-13-01", "2026-02-30", "14 Nov", "", "2026/11/14", "1969-12-31"] {
            assert!(parse_day(bad).is_err(), "{bad}");
        }
        assert_eq!(date_of(20_771), "2026-11-14");
    }
}
