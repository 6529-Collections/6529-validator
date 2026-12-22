//! Arti's folders: their modes at start, a saved state Arti can no longer
//! read, and a folder Arti refuses, in words a holder can act on.
//!
//! Arti keeps its state (guards, circuit timeouts, onion-service keys) and
//! its directory cache in folders it checks with fs-mistrust: a folder
//! another user can change, or that belongs to another user, is refused,
//! and the client does not start. Two testers met it on rc.8:
//!
//! - A Mac whose `~/Library` was world-writable: "problem with filesystem
//!   permissions: Error while trying to access persistent state", and the
//!   validator stopped at every start. The data folder and everything in it
//!   were fine. [`TorSettings::checked_from`] now starts the check at the
//!   data folder, [`tighten`] takes group and world write off the folders
//!   the validator owns from there down, and a refusal that remains names
//!   the folder, what is wrong and the command that fixes it ([`Refusal`]).
//! - A Windows PC whose guard file was damaged: "corrupted data in
//!   persistent state: Error setting up the guard manager", at every start.
//!   [`set_aside`] moves the records of Arti's state manager into a folder
//!   named with the time, and the client starts fresh once
//!   ([`super::Tor::recover_state`]).

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::TorSettings;

/// What is wrong with a folder Arti refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// Users other than its owner and group can change it (`o+w`).
    WorldWritable,
    /// Its group can change it (`g+w`).
    GroupWritable,
    /// Other users can open it; Arti keeps its own folders private.
    NotPrivate,
    /// It belongs to another user (this user ID).
    OtherOwner(u32),
    /// It is not a folder, or not the kind of file Arti expects there.
    WrongType,
}

/// A file or folder Arti refused, from fs-mistrust's error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The path fs-mistrust named.
    pub path: PathBuf,
    /// Why.
    pub problem: Problem,
}

impl Refusal {
    /// The refusal in a holder's words, with the command that fixes it on
    /// this system: `home` shortens the path to `~/...`, `user` is the user
    /// the validator runs as (for `chown`).
    pub fn words(&self, home: Option<&Path>, user: Option<&str>) -> String {
        let shown = shown_path(&self.path, home);
        let arg = shell_path(&self.path, home);
        let (what, fix) = match self.problem {
            Problem::WorldWritable => ("other users can change it", Some(format!("chmod go-w {arg}"))),
            Problem::GroupWritable => ("its group can change it", Some(format!("chmod go-w {arg}"))),
            Problem::NotPrivate => ("other users can open it", Some(format!("chmod go-rwx {arg}"))),
            Problem::OtherOwner(_) => (
                "it belongs to another user",
                Some(match user {
                    Some(u) if is_plain(u) => format!("sudo chown -R {u} {arg}"),
                    _ => format!("sudo chown -R \"$(whoami)\" {arg}"),
                }),
            ),
            Problem::WrongType => ("it isn't a folder", None),
        };
        match fix {
            Some(fix) => format!("Tor can't use {shown}: {what}. To fix it, run this in {TERMINAL}: {fix}"),
            None => format!("Tor can't use {shown}: {what}."),
        }
    }
}

/// Where a holder types a command.
const TERMINAL: &str = if cfg!(target_os = "macos") { "Terminal" } else { "a terminal" };

/// Arti refused these folders; the first is the one the words name.
#[derive(Clone, Debug)]
pub struct Refused {
    /// Each path fs-mistrust named, once.
    pub refusals: Vec<Refusal>,
    /// Arti's own error, for the log.
    pub arti: arti_client::Error,
}

impl Refused {
    /// The words for people: the first refusal's, and how many more.
    pub fn words(&self) -> String {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let user = own_user().or_else(|| std::env::var("USER").or_else(|_| std::env::var("LOGNAME")).ok());
        let first = self
            .refusals
            .first()
            .map_or_else(|| "Tor can't use its folders.".to_string(), |r| r.words(home.as_deref(), user.as_deref()));
        match self.refusals.len() {
            0 | 1 => first,
            n => format!("{first} ({} more in the log)", n - 1),
        }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.words())
    }
}

/// The folders fs-mistrust refused somewhere in `e`'s chain of causes.
pub fn refusals(e: &(dyn std::error::Error + 'static)) -> Vec<Refusal> {
    let mut cur = Some(e);
    while let Some(x) = cur {
        if let Some(m) = x.downcast_ref::<fs_mistrust::Error>() {
            let mut out = Vec::new();
            for leaf in leaves(m) {
                let r = match leaf {
                    // A folder of root's (a `sudo validator ...` run leaves
                    // them): chmod can't fix it as this user; chown can.
                    fs_mistrust::Error::BadPermission(path, _, _) if foreign(path).is_some() => {
                        Refusal { path: path.clone(), problem: Problem::OtherOwner(foreign(path).unwrap_or(0)) }
                    }
                    fs_mistrust::Error::BadPermission(path, _, bad) => {
                        let problem = if bad & 0o002 != 0 {
                            Problem::WorldWritable
                        } else if bad & 0o020 != 0 {
                            Problem::GroupWritable
                        } else {
                            Problem::NotPrivate
                        };
                        Refusal { path: path.clone(), problem }
                    }
                    fs_mistrust::Error::BadOwner(path, uid) => {
                        Refusal { path: path.clone(), problem: Problem::OtherOwner(*uid) }
                    }
                    fs_mistrust::Error::BadType(path) => Refusal { path: path.clone(), problem: Problem::WrongType },
                    _ => continue,
                };
                // Another user's folder first: chmod can't fix that one.
                if !out.iter().any(|o: &Refusal| o.path == r.path && o.problem == r.problem) {
                    out.push(r);
                }
            }
            out.sort_by_key(|r| !matches!(r.problem, Problem::OtherOwner(_)));
            return out;
        }
        cur = x.source();
    }
    Vec::new()
}

/// fs-mistrust's single errors inside `e` (its lists and its "in the
/// folder's contents" wrapper opened).
fn leaves(e: &fs_mistrust::Error) -> Vec<&fs_mistrust::Error> {
    match e {
        fs_mistrust::Error::Multiple(v) => v.iter().flat_map(|e| leaves(e)).collect(),
        fs_mistrust::Error::Content(e) => leaves(e),
        e => vec![e],
    }
}

/// Whether Arti could not read its saved state (`PersistentStateCorrupted`:
/// a guard file, circuit timeouts, vanguards, or an onion service's own
/// records), the class of error [`super::Tor::recover_state`] and
/// [`super::Tor::recover_service_state`] start fresh from.
pub fn state_unreadable(e: &arti_client::Error) -> bool {
    use arti_client::HasKind;
    e.kind() == arti_client::ErrorKind::PersistentStateCorrupted
}

/// The onion service's own startup error inside `e`, when launching it is
/// what failed (not the client's first use before it).
fn service_startup(e: &arti_client::Error) -> Option<&tor_hsservice::StartupError> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(x) = cur {
        if let Some(s) = x.downcast_ref::<tor_hsservice::StartupError>() {
            return Some(s);
        }
        cur = x.source();
    }
    None
}

/// Whether launching an onion service failed in the service itself, not in
/// the client under it: its records, keys or folders. The client's guard
/// records have nothing to do with it and stay.
pub fn service_failed(e: &arti_client::Error) -> bool {
    service_startup(e).is_some()
}

/// Whether an onion service could not read its own records
/// (`hss/<nickname>/ipts.json`, `iptpub.json`: its introduction points,
/// rewritten while it runs). A Windows tester on rc.12 had one left
/// unreadable, and Arti refused the service at every start
/// ([`super::Tor::recover_service_state`] sets them aside). Its key is in
/// the keystore, apart from them.
pub fn service_state_unreadable(e: &arti_client::Error) -> bool {
    use arti_client::HasKind;
    matches!(
        service_startup(e),
        Some(tor_hsservice::StartupError::LoadState(p)) if p.kind() == arti_client::ErrorKind::PersistentStateCorrupted
    )
}

/// Whether an onion service could not be launched because the last one
/// under its name still holds its state (`LocalResourceAlreadyInUse`, "State
/// already locked"): a closed service's tasks let go of it only once they
/// end.
pub fn service_state_held(e: &arti_client::Error) -> bool {
    use arti_client::HasKind;
    matches!(
        service_startup(e),
        Some(tor_hsservice::StartupError::StateDirectoryInaccessible(p))
            if p.kind() == arti_client::ErrorKind::LocalResourceAlreadyInUse
    )
}

/// An error and its sources as one line, each text once (Arti's error
/// repeats its own detail as its first source). Arti's line alone leaves
/// out which file it could not read.
pub fn chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        let text = s.to_string();
        if !out.ends_with(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        src = s.source();
    }
    out
}

/// Arti's error, or the folders it refused when that is why. fs-mistrust
/// trusts root as an owner, so a folder of root's in Arti's (a `sudo
/// validator ...` run leaves them) is no refusal of its: Arti fails to
/// write there ("could not read/write persistent state"). When Arti could
/// not reach its state or cache, the files and folders of another user's
/// from [`TorSettings::checked_from`] down are named instead.
pub fn explain(e: arti_client::Error, s: &TorSettings) -> super::TorError {
    use arti_client::{ErrorKind as K, HasKind};
    let mut refusals = refusals(&e);
    let access = matches!(e.kind(), K::PersistentStateAccessFailed | K::CacheAccessFailed | K::FsPermissions);
    if refusals.is_empty() && access {
        refusals = others_in(s);
    }
    if refusals.is_empty() {
        super::TorError::Arti(e)
    } else {
        super::TorError::Folder(Box::new(Refused { refusals, arti: e }))
    }
}

/// The user this process runs as, by name (for `chown`).
fn own_user() -> Option<String> {
    #[cfg(unix)]
    {
        use pwd_grp::PwdGrpProvider;
        let p = pwd_grp::PwdGrp;
        p.getpwuid(p.geteuid()).ok().flatten().map(|u| u.name)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// The owner of `path` when it is not this process's user.
fn foreign(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use pwd_grp::PwdGrpProvider;
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::symlink_metadata(path).ok()?.uid();
        (owner != pwd_grp::PwdGrp.geteuid()).then_some(owner)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// The highest files and folders of another user's in Arti's state and
/// cache folders and between them and [`TorSettings::checked_from`] (one
/// `chown -R` each fixes what is below).
pub fn others_in(s: &TorSettings) -> Vec<Refusal> {
    let mut paths: Vec<PathBuf> = Vec::new();
    for top in [&s.state_dir, &s.cache_dir] {
        // The folders from the data folder down to this one, then all in it.
        let mut chain: Vec<PathBuf> = top.ancestors().map(Path::to_path_buf).collect();
        chain.reverse();
        let last = chain.len().saturating_sub(1);
        let from = s.checked_from.as_deref().map_or(last, |root| chain.iter().position(|p| p == root).unwrap_or(last));
        paths.extend(chain.into_iter().skip(from));
        if top.is_dir() {
            paths.extend(entries_in(top));
        }
    }
    let mut out: Vec<Refusal> = Vec::new();
    for path in paths {
        if out.iter().any(|r| path.starts_with(&r.path)) {
            continue;
        }
        if let Some(uid) = foreign(&path) {
            out.push(Refusal { path, problem: Problem::OtherOwner(uid) });
        }
    }
    out
}

/// Every file and folder below `top`, each folder before what is in it,
/// symbolic links not followed.
fn entries_in(top: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut dirs = vec![top.to_path_buf()];
    let mut i = 0;
    while i < dirs.len() {
        if let Ok(entries) = std::fs::read_dir(&dirs[i]) {
            for e in entries.flatten() {
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    dirs.push(e.path());
                }
                out.push(e.path());
            }
        }
        i += 1;
    }
    out
}

/// The folder above the data folder: fs-mistrust leaves it and every
/// folder above it unchecked (its `ignore_prefix`). None when there is
/// none, or it does not exist (fs-mistrust needs to resolve it).
pub(crate) fn unchecked_above(checked_from: &Path) -> Option<PathBuf> {
    let parent = checked_from.parent()?;
    (!parent.as_os_str().is_empty() && parent.is_dir()).then(|| parent.to_path_buf())
}

/// A file or folder whose mode [`tighten`] changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tightened {
    /// The path.
    pub path: PathBuf,
    /// Its mode before (permission bits).
    pub from: u32,
    /// Its mode now.
    pub to: u32,
}

/// Takes off the permission bits fs-mistrust would refuse in Arti's state
/// and cache folders, from [`TorSettings::checked_from`] down: group and
/// world write everywhere, and any access by others to the folders Arti
/// keeps private. Only what this user owns (chmod refuses the rest, and a
/// folder fs-mistrust says belongs to another user is left alone); never
/// a folder above `checked_from`. Nothing without `checked_from`, on
/// Windows (fs-mistrust checks nothing there), or with
/// `trust_all_file_permissions`.
pub fn tighten(s: &TorSettings) -> Vec<Tightened> {
    #[cfg(unix)]
    {
        tighten_unix(s)
    }
    #[cfg(not(unix))]
    {
        let _ = s;
        Vec::new()
    }
}

#[cfg(unix)]
fn tighten_unix(s: &TorSettings) -> Vec<Tightened> {
    use std::os::unix::fs::PermissionsExt;
    let Some(root) = s.checked_from.as_deref() else { return Vec::new() };
    if s.trust_all_file_permissions {
        return Vec::new();
    }
    let Ok(root) = root.canonicalize() else { return Vec::new() };
    let mut b = fs_mistrust::MistrustBuilder::default();
    if let Some(above) = unchecked_above(&root) {
        b.ignore_prefix(above);
    }
    let Ok(m) = b.build() else { return Vec::new() };
    // What fs-mistrust refuses, as Arti checks it: each folder Arti makes
    // is private (no access by others: the state and cache folders, and
    // its own folders in them: `state`, `keystore`, `pt_state`, ...), the
    // folders above them and every file closed to others' writes.
    let mut errors: Vec<fs_mistrust::Error> = Vec::new();
    for top in [&s.state_dir, &s.cache_dir] {
        if !top.is_dir() {
            continue;
        }
        for dir in folders_in(top) {
            if let Err(e) = m.verifier().all_errors().check(&dir) {
                errors.push(e);
            }
        }
        if let Err(e) = m.verifier().all_errors().check_content().check(top) {
            errors.push(e);
        }
    }
    // Each path once, by its canonical form (fs-mistrust names a folder
    // above the one checked as resolved, and the contents as reached: on a
    // Mac /var is /private/var), with every bit any check refused. Only
    // this user's, from the data folder down.
    let mut wrong: Vec<(PathBuf, u32, u32)> = Vec::new();
    for e in errors.iter().flat_map(leaves) {
        let fs_mistrust::Error::BadPermission(path, mode, bad) = e else { continue };
        let Ok(path) = path.canonicalize() else { continue };
        if !path.starts_with(&root) || foreign(&path).is_some() {
            continue;
        }
        match wrong.iter_mut().find(|w| w.0 == path) {
            Some(w) => w.2 |= bad,
            None => wrong.push((path, mode & 0o7777, *bad)),
        }
    }
    let mut out = Vec::new();
    for (path, from, bad) in wrong {
        let to = from & !bad;
        match std::fs::set_permissions(&path, std::fs::Permissions::from_mode(to)) {
            Ok(()) => out.push(Tightened { path, from, to }),
            Err(err) => tracing::warn!("could not take others' access off {}: {err}", path.display()),
        }
    }
    out
}

/// `top` and every folder below it, symbolic links not followed.
#[cfg(unix)]
fn folders_in(top: &Path) -> Vec<PathBuf> {
    let mut out = vec![top.to_path_buf()];
    let mut i = 0;
    while i < out.len() {
        if let Ok(entries) = std::fs::read_dir(&out[i]) {
            for e in entries.flatten() {
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    out.push(e.path());
                }
            }
        }
        i += 1;
    }
    out
}

/// What [`set_aside`] moved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetAside {
    /// The folder the records went to, beside the state folder.
    pub folder: PathBuf,
    /// How many record files moved.
    pub files: usize,
}

/// Moves the records of Arti's state manager (`<state_dir>/state/*.json`:
/// guards, circuit timeouts, vanguards) into `into` (this run's set-aside
/// folder, when there is one) or a new `<state_dir>-unreadable-<UTC time>`
/// beside the state folder, kept for a look later. The lock file stays (a
/// client that failed may still hold it open; Windows would refuse to move
/// it), and so does everything else in the state folder: the onion-service
/// keys (`keystore`), the services' own state and the transports' state. A
/// client made afterwards starts with fresh guards. A new folder that got
/// no record is removed again.
///
/// # Errors
///
/// The folder could not be made, or a record could not be moved; what
/// moved before stays moved.
pub fn set_aside(state_dir: &Path, into: Option<&Path>, now: SystemTime) -> std::io::Result<SetAside> {
    let records = state_dir.join("state");
    let folder = into.map_or_else(|| aside_folder(state_dir, now), Path::to_path_buf);
    make_private_dir(&folder)?;
    let mut files = 0;
    for entry in std::fs::read_dir(&records)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_file() && path.extension().is_some_and(|x| x == "json") {
            std::fs::rename(&path, folder.join(entry.file_name()))?;
            files += 1;
        }
    }
    if files == 0 && into.is_none() {
        let _ = std::fs::remove_dir(&folder);
    }
    Ok(SetAside { folder, files })
}

/// `<state_dir>-unreadable-`: the start of every set-aside folder's name.
fn aside_prefix(state_dir: &Path) -> String {
    let name = state_dir.file_name().map_or_else(|| "state".into(), |n| n.to_string_lossy().into_owned());
    format!("{name}-unreadable-")
}

/// A set-aside folder that does not exist yet: `<state_dir>-unreadable-<UTC
/// time>`, then `-2`, `-3`, ... for another one in the same second.
fn aside_folder(state_dir: &Path, now: SystemTime) -> PathBuf {
    let base = format!("{}{}", aside_prefix(state_dir), utc_stamp(now));
    let mut folder = state_dir.with_file_name(&base);
    let mut n = 2;
    while folder.exists() {
        folder = state_dir.with_file_name(format!("{base}-{n}"));
        n += 1;
    }
    folder
}

/// Moves the onion service `nickname`'s own records (`<state_dir>/hss/
/// <nickname>`: its introduction points and their replay logs) to
/// `hss/<nickname>` in `into` (this run's set-aside folder, when there is
/// one) or in a new set-aside folder. Its key stays in the keystore
/// (`<state_dir>/keystore/hss/<nickname>`), so its address does not change,
/// and its lock file (`hss/<nickname>.lock`) stays too. The service
/// launched afterwards picks new introduction points.
///
/// A move Windows refuses for a moment (a virus scanner or the search
/// indexer has a file open) is tried twice more, 100 ms apart. A new
/// folder is removed again when the move fails.
///
/// # Errors
///
/// The service has no records folder (`NotFound`), or it could not be
/// moved.
pub fn set_service_aside(
    state_dir: &Path,
    nickname: &str,
    into: Option<&Path>,
    now: SystemTime,
) -> std::io::Result<SetAside> {
    let records = state_dir.join("hss").join(nickname);
    if !std::fs::symlink_metadata(&records)?.is_dir() {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, format!("{} is no folder", records.display())));
    }
    let folder = into.map_or_else(|| aside_folder(state_dir, now), Path::to_path_buf);
    let to = folder.join("hss").join(nickname);
    let mut moved = make_private_dir(&folder.join("hss")).and_then(|()| std::fs::rename(&records, &to));
    for _ in 0..2 {
        // Only a move refused (not a folder that couldn't be made) is
        // tried again.
        if moved.is_ok() || !folder.join("hss").is_dir() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        moved = std::fs::rename(&records, &to);
    }
    if let Err(e) = moved {
        if into.is_none() {
            let _ = std::fs::remove_dir(folder.join("hss"));
            let _ = std::fs::remove_dir(&folder);
        }
        return Err(e);
    }
    Ok(SetAside { folder, files: entries_in(&to).iter().filter(|p| p.is_file()).count() })
}

/// Removes the set-aside folders beside `state_dir`, so a validator that
/// keeps meeting an unreadable state can't fill the disk with them: all but
/// `keep` (this run's, which the page's notice names) when there is one,
/// else all but the newest by the time in their names. Only folders named
/// as [`set_aside`] names them; a symbolic link is left alone. Returns the
/// ones removed.
pub fn prune_set_asides(state_dir: &Path, keep: Option<&Path>) -> Vec<PathBuf> {
    let prefix = aside_prefix(state_dir);
    let Some(parent) = state_dir.parent() else { return Vec::new() };
    let Ok(entries) = std::fs::read_dir(parent) else { return Vec::new() };
    let mut found: Vec<((String, u32), PathBuf)> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let order = aside_order(name.strip_prefix(&prefix)?)?;
            Some((order, e.path()))
        })
        .collect();
    found.sort();
    // A clock that was ahead in an earlier run names its folder later than
    // this run's: this run's stays all the same.
    let newest = if keep.is_some() { 0 } else { 1 };
    let mut removed = Vec::new();
    let keep_name = keep.and_then(Path::file_name);
    for (_, path) in found.iter().rev().skip(newest).filter(|(_, p)| keep_name.is_none() || p.file_name() != keep_name)
    {
        match std::fs::remove_dir_all(path) {
            Ok(()) => removed.push(path.clone()),
            Err(e) => tracing::warn!("could not remove {}: {e}", path.display()),
        }
    }
    removed
}

/// `20261106T080413Z` or `20261106T080413Z-2`: the time and the number (1
/// for none), in order; anything else is no set-aside folder's.
fn aside_order(rest: &str) -> Option<(String, u32)> {
    let (stamp, n) = match rest.split_once('-') {
        Some((stamp, n)) => (stamp, n.parse::<u32>().ok().filter(|v| *v >= 2 && v.to_string() == n)?),
        None => (rest, 1),
    };
    let b = stamp.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    (b.len() == 16 && digits(0..8) && b[8] == b'T' && digits(9..15) && b[15] == b'Z').then(|| (stamp.to_string(), n))
}

fn make_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
}

/// `20261106T080413Z`: a time in UTC for a file name (no `:`, which
/// Windows refuses).
pub fn utc_stamp(t: SystemTime) -> String {
    let secs = t.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", rem / 3_600, rem % 3_600 / 60, rem % 60)
}

/// `path` below `home`, as given or as both resolve (a home reached
/// through a symbolic link).
fn below_home(path: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let home = home?;
    if let Ok(rest) = path.strip_prefix(home) {
        return Some(rest.to_path_buf());
    }
    let (p, h) = (path.canonicalize().ok()?, home.canonicalize().ok()?);
    p.strip_prefix(h).ok().map(Path::to_path_buf)
}

/// `path` with the home folder as `~`.
fn shown_path(path: &Path, home: Option<&Path>) -> String {
    match below_home(path, home) {
        Some(rest) if rest.as_os_str().is_empty() => "~".into(),
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

/// `path` as a shell argument: `~/` left out of the quotes so the shell
/// expands it, the rest single-quoted when it needs quotes.
fn shell_path(path: &Path, home: Option<&Path>) -> String {
    let quote = |s: &str| {
        if is_plain(s) {
            s.to_string()
        } else {
            format!("'{}'", s.replace('\'', r"'\''"))
        }
    };
    match below_home(path, home) {
        Some(rest) if rest.as_os_str().is_empty() => "~".into(),
        Some(rest) => format!("~/{}", quote(&rest.to_string_lossy())),
        None => quote(&path.to_string_lossy()),
    }
}

/// Safe in a shell without quotes.
fn is_plain(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+,@%".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(path: &str, problem: Problem) -> Refusal {
        Refusal { path: PathBuf::from(path), problem }
    }

    #[test]
    fn a_refusal_names_the_folder_what_is_wrong_and_the_command() {
        let home = Path::new("/Users/holder");
        let w = refusal("/Users/holder/Library", Problem::WorldWritable).words(Some(home), Some("holder"));
        assert_eq!(
            w,
            format!("Tor can't use ~/Library: other users can change it. To fix it, run this in {TERMINAL}: chmod go-w ~/Library")
        );
        let w = refusal("/Users/holder/Library/Application Support", Problem::GroupWritable)
            .words(Some(home), Some("holder"));
        assert!(w.contains("~/Library/Application Support: its group can change it"), "{w}");
        assert!(w.ends_with("chmod go-w ~/'Library/Application Support'"), "{w}");
        let w =
            refusal("/var/lib/6529-validator/tor/state", Problem::OtherOwner(0)).words(None, Some("6529-validator"));
        assert!(w.contains("/var/lib/6529-validator/tor/state: it belongs to another user"), "{w}");
        assert!(w.ends_with("sudo chown -R 6529-validator /var/lib/6529-validator/tor/state"), "{w}");
        let w = refusal("/srv/it's here", Problem::OtherOwner(501)).words(None, None);
        assert!(w.ends_with(r#"sudo chown -R "$(whoami)" '/srv/it'\''s here'"#), "{w}");
        let w = refusal("/srv/v/tor/state", Problem::NotPrivate).words(None, None);
        assert!(w.ends_with("chmod go-rwx /srv/v/tor/state"), "{w}");
        assert_eq!(
            refusal("/srv/v/tor", Problem::WrongType).words(None, None),
            "Tor can't use /srv/v/tor: it isn't a folder."
        );
        assert_eq!(
            refusal("/Users/holder", Problem::GroupWritable).words(Some(home), None).split(": ").next(),
            Some("Tor can't use ~")
        );
    }

    #[test]
    fn refusals_come_from_fs_mistrusts_error_anywhere_in_the_chain() {
        use fs_mistrust::Error as M;
        let lib = PathBuf::from("/Users/holder/Library");
        let state = PathBuf::from("/Users/holder/Library/v/tor/state");
        let e = M::Multiple(vec![
            Box::new(M::BadPermission(lib.clone(), 0o40777, 0o022)),
            Box::new(M::Content(Box::new(M::BadOwner(state.clone(), 0)))),
            Box::new(M::BadPermission(state.clone(), 0o40750, 0o050)),
            Box::new(M::NotFound(PathBuf::from("/nowhere"))),
        ]);
        // Wrapped, as tor-persist and arti-client wrap it.
        #[derive(Debug)]
        struct Wrap(M);
        impl fmt::Display for Wrap {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("Error while trying to access persistent state")
            }
        }
        impl std::error::Error for Wrap {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let r = refusals(&Wrap(e));
        assert_eq!(
            r,
            [
                refusal("/Users/holder/Library/v/tor/state", Problem::OtherOwner(0)),
                refusal("/Users/holder/Library", Problem::WorldWritable),
                refusal("/Users/holder/Library/v/tor/state", Problem::NotPrivate),
            ]
        );
        let g = refusals(&M::BadPermission(lib, 0o40775, 0o020));
        assert_eq!(g[0].problem, Problem::GroupWritable);
        assert!(refusals(&std::io::Error::other("no")).is_empty());
    }

    /// A folder of another user's that others can change (root's, left by
    /// a `sudo validator ...` run) gets chown's fix, not a chmod this user
    /// can't run.
    #[cfg(unix)]
    #[test]
    fn another_users_folder_gets_chown_not_chmod() {
        use fs_mistrust::Error as M;
        let root_owned = Path::new("/");
        let r = refusals(&M::BadPermission(root_owned.into(), 0o40777, 0o022));
        match foreign(root_owned) {
            Some(0) => assert_eq!(r, [refusal("/", Problem::OtherOwner(0))]),
            None => assert_eq!(r, [refusal("/", Problem::WorldWritable)], "running as root: chmod works"),
            other => panic!("/ owned by {other:?}"),
        }
        // This user's own folders are never another user's.
        let mine = std::env::temp_dir().join(format!("p2p-own-{}", std::process::id()));
        std::fs::create_dir_all(mine.join("state")).unwrap();
        assert_eq!(foreign(&mine), None);
        let s = TorSettings::in_dir(&mine);
        assert!(others_in(&s.checked_from(&mine)).is_empty());
        let _ = std::fs::remove_dir_all(&mine);
    }

    /// Run as root (some CI containers): a folder of another user's in the
    /// state folder is named, the highest one only.
    #[cfg(unix)]
    #[test]
    fn others_in_names_the_highest_folder_of_another_users() {
        let dir = std::env::temp_dir().join(format!("p2p-others-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("tor/state/state")).unwrap();
        std::fs::write(dir.join("tor/state/state/guards.json"), "{}").unwrap();
        let s = TorSettings::in_dir(dir.join("tor")).checked_from(&dir);
        assert!(others_in(&s).is_empty());
        if std::os::unix::fs::chown(dir.join("tor/state"), Some(65_534), None).is_ok() {
            let _ = std::os::unix::fs::chown(dir.join("tor/state/state"), Some(65_534), None);
            assert_eq!(others_in(&s), [Refusal { path: dir.join("tor/state"), problem: Problem::OtherOwner(65_534) }]);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stamp_is_utc_without_colons() {
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_793_952_253);
        assert_eq!(utc_stamp(t), "20261106T080413Z");
        assert_eq!(utc_stamp(SystemTime::UNIX_EPOCH), "19700101T000000Z");
    }

    #[test]
    fn set_aside_moves_the_records_and_keeps_the_keys_and_the_lock() {
        let dir = std::env::temp_dir().join(format!("p2p-set-aside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = dir.join("state");
        std::fs::create_dir_all(state.join("state")).unwrap();
        std::fs::create_dir_all(state.join("keystore/hss/n")).unwrap();
        std::fs::write(state.join("state/guards.json"), [0u8; 64]).unwrap();
        std::fs::write(state.join("state/circuit_timeouts.json"), "{}").unwrap();
        std::fs::write(state.join("state/state.lock"), "").unwrap();
        std::fs::write(state.join("keystore/hss/n/ks_hs_id.ed25519_expanded_private"), "key").unwrap();
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_793_952_253);
        let a = set_aside(&state, None, t).unwrap();
        assert_eq!(a, SetAside { folder: dir.join("state-unreadable-20261106T080413Z"), files: 2 });
        assert_eq!(std::fs::read(a.folder.join("guards.json")).unwrap(), [0u8; 64], "kept as it was");
        assert!(a.folder.join("circuit_timeouts.json").is_file());
        assert!(!state.join("state/guards.json").exists());
        assert!(state.join("state/state.lock").is_file(), "the lock stays");
        assert_eq!(
            std::fs::read_to_string(state.join("keystore/hss/n/ks_hs_id.ed25519_expanded_private")).unwrap(),
            "key"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("p2p-set-aside-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("state")).unwrap();
        dir
    }

    #[test]
    fn a_service_is_set_aside_whole_and_its_key_and_lock_stay() {
        let dir = scratch("service");
        let state = dir.join("state");
        let hss = state.join("hss");
        std::fs::create_dir_all(hss.join("v/iptreplay")).unwrap();
        std::fs::write(hss.join("v/ipts.json"), [0u8; 64]).unwrap();
        std::fs::write(hss.join("v/iptpub.json"), "{}").unwrap();
        std::fs::write(hss.join("v/iptreplay/log"), "x").unwrap();
        std::fs::write(hss.join("v.lock"), "").unwrap();
        std::fs::create_dir_all(hss.join("other")).unwrap();
        std::fs::create_dir_all(state.join("keystore/hss/v")).unwrap();
        std::fs::write(state.join("keystore/hss/v/ks_hs_id.ed25519_expanded_private"), "key").unwrap();
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_793_952_253);
        let a = set_service_aside(&state, "v", None, t).unwrap();
        assert_eq!(a, SetAside { folder: dir.join("state-unreadable-20261106T080413Z"), files: 3 });
        assert_eq!(std::fs::read(a.folder.join("hss/v/ipts.json")).unwrap(), [0u8; 64], "kept as it was");
        assert!(!hss.join("v").exists());
        assert!(hss.join("v.lock").is_file(), "the lock stays");
        assert!(hss.join("other").is_dir(), "another service's records stay");
        assert!(state.join("keystore/hss/v/ks_hs_id.ed25519_expanded_private").is_file(), "the key stays");
        // Into this run's folder; none to move is an error.
        std::fs::create_dir_all(hss.join("w")).unwrap();
        let b = set_service_aside(&state, "w", Some(&a.folder), t).unwrap();
        assert_eq!(b.folder, a.folder);
        assert!(a.folder.join("hss/w").is_dir());
        let none = set_service_aside(&state, "v", None, t).unwrap_err();
        assert_eq!(none.kind(), std::io::ErrorKind::NotFound);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_second_set_aside_in_the_same_second_gets_a_folder_of_its_own() {
        let dir = scratch("same-second");
        let state = dir.join("state");
        std::fs::create_dir_all(state.join("state")).unwrap();
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_793_952_253);
        std::fs::write(state.join("state/guards.json"), "x").unwrap();
        let a = set_aside(&state, None, t).unwrap();
        std::fs::write(state.join("state/guards.json"), "y").unwrap();
        let b = set_aside(&state, None, t).unwrap();
        assert_eq!(b.folder, dir.join("state-unreadable-20261106T080413Z-2"));
        assert_eq!(std::fs::read_to_string(a.folder.join("guards.json")).unwrap(), "x", "nothing overwritten");
        assert_eq!(std::fs::read_to_string(b.folder.join("guards.json")).unwrap(), "y");
        // No record: a new folder goes again, this run's stays.
        let none = set_aside(&state, None, t).unwrap();
        assert_eq!(none.files, 0);
        assert!(!none.folder.exists());
        assert_eq!(set_aside(&state, Some(&a.folder), t).unwrap().files, 0);
        assert!(a.folder.is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pruning_keeps_the_newest_set_aside_folder_and_nothing_else_goes() {
        let dir = scratch("prune");
        let state = dir.join("state");
        let names = [
            "state-unreadable-20261109T003745Z",
            "state-unreadable-20261109T003837Z",
            "state-unreadable-20261109T003837Z-2",
            "state-unreadable-20261109T003837Z-10",
            "state-unreadable-20261108T235959Z",
        ];
        for n in names {
            std::fs::create_dir_all(dir.join(n).join("hss")).unwrap();
            std::fs::write(dir.join(n).join("guards.json"), "x").unwrap();
        }
        // Not set-aside folders: left alone.
        let others = [
            "state-unreadable-",
            "state-unreadable-20261109T003837Z-1",
            "state-unreadable-20261109T003837Z-x",
            "state-unreadable-2026110T003837Z",
            "cache-unreadable-20261109T003837Z",
            "state",
        ];
        for n in others {
            std::fs::create_dir_all(dir.join(n)).unwrap();
        }
        std::fs::write(dir.join("state-unreadable-20261109T010000Z"), "a file").unwrap();
        // This run's folder, older by its name than one a clock that was
        // ahead made: this run's stays, alone.
        let this_run = dir.join(names[4]);
        let mut removed = prune_set_asides(&state, Some(&this_run));
        removed.sort();
        let mut gone: Vec<PathBuf> = names[..4].iter().map(|n| dir.join(n)).collect();
        gone.sort();
        assert_eq!(removed, gone);
        assert!(this_run.is_dir());
        for n in others {
            assert!(dir.join(n).is_dir(), "{n}");
        }
        assert!(dir.join("state-unreadable-20261109T010000Z").is_file());
        assert!(prune_set_asides(&state, Some(&this_run)).is_empty());
        // Without one, the newest stays.
        for n in names {
            std::fs::create_dir_all(dir.join(n)).unwrap();
        }
        let removed = prune_set_asides(&state, None);
        assert_eq!(removed.len(), 4);
        assert!(dir.join("state-unreadable-20261109T003837Z-10").is_dir(), "the newest stays");
        assert!(prune_set_asides(&state, None).is_empty(), "one left");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_aside_names_are_read_back_in_order() {
        assert_eq!(aside_order("20261109T003837Z"), Some(("20261109T003837Z".into(), 1)));
        assert_eq!(aside_order("20261109T003837Z-2"), Some(("20261109T003837Z".into(), 2)));
        assert!(aside_order("20261109T003837Z-10") > aside_order("20261109T003837Z-9"));
        assert!(aside_order("20261109T003838Z") > aside_order("20261109T003837Z-9"));
        for bad in [
            "",
            "20261109T003837",
            "20261109X003837Z",
            "2026110aT003837Z",
            "20261109T003837Z-",
            "20261109T003837Z-1",
            "20261109T003837Z-02",
            "20261109T003837Z-+3",
        ] {
            assert_eq!(aside_order(bad), None, "{bad}");
        }
    }
}
