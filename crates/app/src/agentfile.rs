//! The LaunchAgent files the app writes on macOS: the validator's agent
//! (`sys::prepare`), the updater's (`sys::prepare_updater`) and Start at
//! login's (`sys::set_autostart`).
//!
//! Each is written whole, into a new file in the same folder that is then
//! renamed over the old one. launchd never reads half a file, and a file
//! that belongs to another account (root's, left by a tool run with sudo)
//! is replaced by the holder's own, with no password, as long as the folder
//! is the holder's. When it isn't, the holder gets the one Terminal line
//! that gives it back, and the log gets the owner, mode and flags of the
//! folder and the file.
//!
//! Plain logic over std, tested on every platform. Owners and modes are
//! read on Unix only; elsewhere a refusal keeps the plain error.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

/// What `ls -ldO` shows of a file or folder: its owner's user ID, its mode
/// (type and permission bits) and its macOS flags (`uchg`, `schg`, ...).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    pub uid: u32,
    pub mode: u32,
    pub flags: u32,
}

/// Who the words are for: the app's own user ID (`getuid`), the home
/// folder (`~` in a Terminal line) and the item the file is, in the words'
/// "can't add ..." ("its background item").
#[derive(Clone, Copy, Debug)]
pub struct For<'a> {
    pub me: u32,
    pub home: &'a Path,
    pub item: &'a str,
}

/// A LaunchAgent file that wasn't written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotWritten {
    /// For the window: when the owner or the mode of the folder or the
    /// file explains a refusal, what it means and the line to run in
    /// Terminal; otherwise the path and the error, as before.
    pub words: String,
    /// For the log: the path and the error, and for a refusal the app's
    /// user and the owner, mode and flags of the folder and the file.
    pub log: String,
}

/// Writes the LaunchAgent file `path`: its folder made first (a folder that
/// couldn't be made is the error, not the write after it), then `text`
/// written whole ([`write`]).
///
/// # Errors
///
/// The folder or the file couldn't be written, in the holder's words and
/// the log's.
pub fn write_agent(path: &Path, text: &str, to: For<'_>) -> Result<(), NotWritten> {
    let dir = folder(path);
    if let Err(e) = std::fs::create_dir_all(dir) {
        // The deepest folder there is: the one that refused the new one.
        let there = dir.ancestors().skip(1).find(|a| a.is_dir()).unwrap_or(dir);
        return Err(not_written(dir, &e, there, None, to));
    }
    write(path, text).map_err(|e| not_written(path, &e, dir, Some(path), to))
}

/// Writes `text` to `path` whole: into a new file beside it (`.<name>.<pid>.tmp`,
/// which launchd skips), then renamed over `path`. The new file is the app
/// user's, with mode 0644 at most, so launchd takes it; whoever owned the
/// old one doesn't matter while the folder lets the app add files. A file
/// left half written stays the temporary one, and is removed.
///
/// When the folder refuses the new file, or refuses the rename over the old
/// one, and the old file is one the app may write: it is written in place,
/// as before rc.24, so a folder root took over after the app's file was
/// there keeps working.
///
/// # Errors
///
/// The rename's error when neither way wrote the file.
pub fn write(path: &Path, text: &str) -> io::Result<()> {
    match by_rename(path, text) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied && path.is_file() => {
            std::fs::write(path, text).map_err(|_| e)
        }
        wrote => wrote,
    }
}

fn by_rename(path: &Path, text: &str) -> io::Result<()> {
    let tmp = beside(path)?;
    // One left by an earlier copy with this process ID that ended mid-write.
    let _ = std::fs::remove_file(&tmp);
    let wrote = new_file(&tmp)
        .and_then(|mut f| {
            f.write_all(text.as_bytes())?;
            // Best effort: the rename already keeps launchd from reading
            // half a file, and a network home folder can refuse the sync
            // where rc.23's plain write worked.
            let _ = f.sync_all();
            Ok(())
        })
        .and_then(|()| std::fs::rename(&tmp, path));
    if wrote.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    wrote
}

fn folder(path: &Path) -> &Path {
    path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

fn beside(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("{} names no file", path.display())))?;
    let mut tmp = std::ffi::OsString::from(".");
    tmp.push(name);
    tmp.push(format!(".{}.tmp", std::process::id()));
    Ok(path.with_file_name(tmp))
}

#[cfg(unix)]
fn new_file(p: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(p)
}

#[cfg(not(unix))]
fn new_file(p: &Path) -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new().write(true).create_new(true).open(p)
}

/// The error of a write into `dir` (of `file`, when it was there) that
/// failed: the explained words for a refusal, else the plain ones.
fn not_written(path: &Path, e: &io::Error, dir: &Path, file: Option<&Path>, to: For<'_>) -> NotWritten {
    let plain = format!("{}: {e}", path.display());
    // EACCES and EPERM both: a mode or an owner, or a flag or an ACL.
    if e.kind() != io::ErrorKind::PermissionDenied {
        return NotWritten { words: plain.clone(), log: plain };
    }
    let dir_facts = facts(dir, true);
    let file_facts = file.map(|f| (f, facts(f, false)));
    let words = denied_words(dir, dir_facts, file_facts.and_then(|(f, x)| x.map(|x| (f, x))), to);
    let mut log = format!("{plain}; the app runs as user {}; {}", to.me, facts_words("folder", dir, dir_facts));
    if let Some((f, x)) = file_facts {
        log.push_str(&format!("; {}", facts_words("file", f, x)));
    }
    NotWritten { words: words.unwrap_or(plain), log }
}

/// The holder's words for a write into `dir` that was refused, when who
/// owns what explains it: the folder belongs to another account, or is the
/// holder's but doesn't let them add files, or the file (`file`, with its
/// facts) belongs to another account. Otherwise none, and the plain error
/// stays: a flag that blocks changes (chown and chmod would fail too, even
/// with sudo), an ACL, or a folder outside a real home folder (no advice
/// to hand a system folder to one account). The log shows the facts.
pub fn denied_words(dir: &Path, dir_facts: Option<Facts>, file: Option<(&Path, Facts)>, to: For<'_>) -> Option<String> {
    let home = to.home;
    if home.as_os_str().is_empty() || home == Path::new("/") || !dir.starts_with(home) {
        return None;
    }
    if dir_facts.into_iter().chain(file.map(|(_, x)| x)).any(|x| x.flags & BLOCKING_FLAGS != 0) {
        return None;
    }
    let name = dir.file_name().map_or_else(|| dir.display().to_string(), |n| n.to_string_lossy().into_owned());
    let item = to.item;
    if let Some(d) = dir_facts {
        if d.uid != to.me {
            return Some(format!(
                "Your {name} folder belongs to another account ({}), so 6529 Validator can't add {item}. {QUIT}, \
                 run this line in Terminal ({PASSWORD}), then open the app again: sudo chown \"$(id -un)\" {}",
                account(d.uid),
                shell_path(dir, home)
            ));
        }
        // The owner's write and search bits: both are needed to add a file.
        if d.mode & 0o300 != 0o300 {
            return Some(format!(
                "Your {name} folder doesn't let you add files, so 6529 Validator can't add {item}. {QUIT}, run \
                 this line in Terminal, then open the app again: chmod u+rwx {}",
                shell_path(dir, home)
            ));
        }
    }
    let (f, x) = file?;
    if x.uid == to.me {
        return None;
    }
    let file_name = f.file_name().map_or_else(|| f.display().to_string(), |n| n.to_string_lossy().into_owned());
    Some(format!(
        "The file {file_name} in your {name} folder belongs to another account ({}), so 6529 Validator can't \
         update {item}. {QUIT}, run this line in Terminal ({PASSWORD}), then open the app again: sudo chown \
         \"$(id -un)\" {}",
        account(x.uid),
        shell_path(f, home)
    ))
}

/// The words' steps. The Terminal line goes last, with nothing after it, so
/// a selection to the end copies it whole. Quit first: an app that is still
/// running only shows its window again, and writes the file when it opens.
const QUIT: &str = "Quit 6529 Validator from the menu bar (Quit app)";
const PASSWORD: &str = "it asks for an administrator's password";

/// The macOS flags that block a change of the file or folder, its owner or
/// its mode, for root too (sys/stat.h): uchg, uappnd, schg, sappnd,
/// restricted, sunlnk.
const BLOCKING_FLAGS: u32 = 0x0000_0002 | 0x0000_0004 | 0x0002_0000 | 0x0004_0000 | 0x0008_0000 | 0x0010_0000;

/// The account a user ID names in the holder's words: root by name, any
/// other by its number (the fix runs as the holder, so it needs no name).
fn account(uid: u32) -> String {
    if uid == 0 {
        "root".into()
    } else {
        format!("user ID {uid}")
    }
}

/// The facts of `p` (`follow`: of what a symlink points to), on Unix. None
/// when it isn't there or can't be looked at, and on other systems.
#[cfg(unix)]
pub fn facts(p: &Path, follow: bool) -> Option<Facts> {
    use std::os::unix::fs::MetadataExt as _;
    let m = if follow { std::fs::metadata(p) } else { std::fs::symlink_metadata(p) }.ok()?;
    Some(Facts { uid: m.uid(), mode: m.mode(), flags: st_flags(&m) })
}

/// The facts of `p`: none, off Unix.
#[cfg(not(unix))]
pub fn facts(_p: &Path, _follow: bool) -> Option<Facts> {
    None
}

#[cfg(target_os = "macos")]
fn st_flags(m: &std::fs::Metadata) -> u32 {
    use std::os::macos::fs::MetadataExt as _;
    m.st_flags()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn st_flags(_m: &std::fs::Metadata) -> u32 {
    0
}

/// The log's words for one file or folder: "folder <path>: owner 0,
/// drwxr-xr-x, flags -".
pub fn facts_words(what: &str, p: &Path, f: Option<Facts>) -> String {
    match f {
        Some(f) => {
            format!("{what} {}: owner {}, {}, flags {}", p.display(), f.uid, mode_string(f.mode), flag_words(f.flags))
        }
        None => format!("{what} {}: not there", p.display()),
    }
}

/// A mode as `ls -l` shows it: "drwxr-xr-x", "-rw-r--r--".
pub fn mode_string(mode: u32) -> String {
    let mut s = String::with_capacity(10);
    s.push(match mode & 0o170_000 {
        0o040_000 => 'd',
        0o120_000 => 'l',
        0o100_000 => '-',
        _ => '?',
    });
    // Owner, group, others, each with its special bit: set-user-ID,
    // set-group-ID, sticky.
    for (shift, special, set) in [(6, 0o4000, 's'), (3, 0o2000, 's'), (0, 0o1000, 't')] {
        let bits = (mode >> shift) & 0o7;
        s.push(if bits & 0o4 != 0 { 'r' } else { '-' });
        s.push(if bits & 0o2 != 0 { 'w' } else { '-' });
        s.push(match (mode & special != 0, bits & 0o1 != 0) {
            (false, true) => 'x',
            (false, false) => '-',
            (true, true) => set,
            (true, false) => set.to_ascii_uppercase(),
        });
    }
    s
}

/// macOS file flags by `chflags`' names (sys/stat.h), "-" for none; any
/// other bits in hex.
pub fn flag_words(flags: u32) -> String {
    const NAMED: [(u32, &str); 7] = [
        (0x0000_0002, "uchg"),
        (0x0000_0004, "uappnd"),
        (0x0000_8000, "hidden"),
        (0x0002_0000, "schg"),
        (0x0004_0000, "sappnd"),
        (0x0008_0000, "restricted"),
        (0x0010_0000, "sunlnk"),
    ];
    if flags == 0 {
        return "-".into();
    }
    let mut words: Vec<String> =
        NAMED.iter().filter(|(bit, _)| flags & bit != 0).map(|(_, n)| (*n).to_string()).collect();
    let rest = NAMED.iter().fold(flags, |left, (bit, _)| left & !bit);
    if rest != 0 {
        words.push(format!("{rest:#x}"));
    }
    words.join(",")
}

/// `p` as a Terminal line names it: `~/...` under the home folder, the rest
/// in single quotes when it has a character the shell would read.
pub fn shell_path(p: &Path, home: &Path) -> String {
    let under_home = !home.as_os_str().is_empty() && home != Path::new("/");
    let (head, rest) = match p.strip_prefix(home) {
        Ok(r) if under_home => {
            let parts: Vec<String> = r.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
            if parts.is_empty() {
                return "~".into();
            }
            ("~/", parts.join("/"))
        }
        _ => ("", p.to_string_lossy().into_owned()),
    };
    if rest.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+".contains(c)) {
        format!("{head}{rest}")
    } else {
        format!("{head}'{}'", rest.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh folder of the test's own.
    fn dir(what: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("va-agentfile-{what}-{}", std::process::id()));
        if d.exists() {
            make_writable(&d);
            let _ = std::fs::remove_dir_all(&d);
        }
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Lets the folder and what is in it be removed again.
    fn make_writable(d: &Path) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            set_read_only(&e.path(), false);
        }
        set_read_only(d, false);
    }

    fn set_read_only(p: &Path, on: bool) {
        let Ok(m) = std::fs::metadata(p) else { return };
        let mut perm = m.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir_bits = if m.is_dir() { 0o111 } else { 0 };
            perm.set_mode(if on { 0o444 | dir_bits & 0o555 } else { 0o644 | dir_bits | 0o200 });
        }
        #[cfg(not(unix))]
        perm.set_readonly(on);
        std::fs::set_permissions(p, perm).unwrap();
    }

    fn names_in(d: &Path) -> Vec<String> {
        let mut v: Vec<String> =
            std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    const HOME: &str = "/Users/holder";
    const ITEM: &str = "its background item";

    fn to(me: u32) -> For<'static> {
        For { me, home: Path::new(HOME), item: ITEM }
    }

    fn agents() -> PathBuf {
        Path::new(HOME).join("Library").join("LaunchAgents")
    }

    fn plist() -> PathBuf {
        agents().join("io.6529.validator.agent.plist")
    }

    const MINE: u32 = 501;
    const DIR_755: Facts = Facts { uid: MINE, mode: 0o040_755, flags: 0 };
    const FILE_644: Facts = Facts { uid: MINE, mode: 0o100_644, flags: 0 };

    /// The folder is writable: a missing file is written, and nothing else
    /// stays beside it.
    #[test]
    fn a_missing_file_is_written_whole_with_nothing_left_beside_it() {
        let d = dir("new");
        let p = d.join("io.6529.validator.agent.plist");
        write(&p, "<plist>one</plist>\n").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "<plist>one</plist>\n");
        assert_eq!(names_in(&d), ["io.6529.validator.agent.plist"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The folder is writable: a file that differs is replaced whole, by
    /// the rename, and the temporary file is gone.
    #[test]
    fn a_file_that_differs_is_replaced_whole() {
        let d = dir("replace");
        let p = d.join("io.6529.validator.agent.plist");
        std::fs::write(&p, "old, and longer than the new one\n").unwrap();
        write(&p, "new\n").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new\n");
        assert_eq!(names_in(&d), ["io.6529.validator.agent.plist"]);
        // A temporary file a crashed copy with this process ID left.
        std::fs::write(beside(&p).unwrap(), "half").unwrap();
        write(&p, "newer\n").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "newer\n");
        assert_eq!(names_in(&d), ["io.6529.validator.agent.plist"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The temporary file sits in the same folder (a rename within one
    /// volume), hidden, and doesn't end in .plist.
    #[test]
    fn the_temporary_file_is_hidden_beside_the_file() {
        let t = beside(Path::new("/a/b/io.6529.validator.agent.plist")).unwrap();
        assert_eq!(t.parent(), Some(Path::new("/a/b")));
        let name = t.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with(".io.6529.validator.agent.plist."), "{name}");
        assert!(name.ends_with(".tmp"), "{name}");
        assert!(beside(Path::new("/")).is_err());
    }

    /// A folder that isn't there is made first; one that can't be made is
    /// the error, with its path, not the write after it.
    #[test]
    fn the_folder_is_made_first_and_its_failure_is_the_error() {
        let d = dir("folder");
        let p = d.join("Library").join("LaunchAgents").join("io.6529.validator.agent.plist");
        write_agent(&p, "x\n", to(MINE)).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "x\n");
        // A file where the folder would go.
        let blocked = d.join("blocked");
        std::fs::write(&blocked, "").unwrap();
        let q = blocked.join("LaunchAgents").join("io.6529.validator.agent.plist");
        let e = write_agent(&q, "x\n", to(MINE)).unwrap_err();
        let folder = blocked.join("LaunchAgents");
        assert!(e.words.starts_with(&format!("{}: ", folder.display())), "{}", e.words);
        assert_eq!(e.log, e.words);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The file is there and read-only, in a folder that is writable: the
    /// rename replaces it (a plain write is refused), and the new file is
    /// the app user's, rw-r--r-- at most. What heals a plist root left in
    /// the holder's own folder. Unix's rename; Windows refuses to rename
    /// over a read-only file, and the app writes none there.
    #[cfg(unix)]
    #[test]
    fn a_read_only_file_in_a_writable_folder_is_replaced() {
        let d = dir("read-only-file");
        let p = d.join("io.6529.validator.agent.plist");
        std::fs::write(&p, "old\n").unwrap();
        set_read_only(&p, true);
        let me = facts(&d, true).unwrap().uid;
        if me != 0 {
            // root writes through any mode; anyone else is refused.
            assert_eq!(std::fs::write(&p, "new\n").unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
        write(&p, "new\n").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new\n");
        let f = facts(&p, false).unwrap();
        assert_eq!(f.uid, me);
        assert_eq!(f.mode & 0o7777 & !0o644, 0, "{}", mode_string(f.mode));
        assert_eq!(names_in(&d), ["io.6529.validator.agent.plist"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The folder doesn't let the app add files, but its file is one the
    /// app may write: written in place, as before rc.24, and nothing is
    /// left beside it. Not as root, whom no mode refuses.
    #[cfg(unix)]
    #[test]
    fn a_writable_file_in_a_folder_that_isnt_is_written_in_place() {
        let d = dir("in-place");
        let p = d.join("io.6529.validator.agent.plist");
        std::fs::write(&p, "old\n").unwrap();
        set_read_only(&d, true);
        if facts(&p, false).unwrap().uid != 0 {
            assert_eq!(by_rename(&p, "new\n").unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
        write(&p, "new\n").unwrap();
        make_writable(&d);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new\n");
        assert_eq!(names_in(&d), ["io.6529.validator.agent.plist"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The folder is the holder's but doesn't let them add files, and its
    /// file is read-only: the write is refused, nothing changes or is left
    /// behind, the words give the chmod line, and the log has the owner,
    /// mode and flags of both. Not as root, whom no mode refuses.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_isnt_writable_is_explained() {
        let d = dir("read-only-folder");
        let agents = d.join("LaunchAgents");
        std::fs::create_dir_all(&agents).unwrap();
        let p = agents.join("io.6529.validator.agent.plist");
        std::fs::write(&p, "old\n").unwrap();
        let me = facts(&p, false).unwrap().uid;
        set_read_only(&p, true);
        set_read_only(&agents, true);
        if me == 0 {
            make_writable(&agents);
            let _ = std::fs::remove_dir_all(&d);
            return;
        }
        let e = write_agent(&p, "new\n", For { me, home: &d, item: ITEM }).unwrap_err();
        assert_eq!(
            e.words,
            "Your LaunchAgents folder doesn't let you add files, so 6529 Validator can't add its background \
             item. Quit 6529 Validator from the menu bar (Quit app), run this line in Terminal, then open the \
             app again: chmod u+rwx ~/LaunchAgents"
        );
        assert_eq!(
            e.log,
            format!(
                "{}: Permission denied (os error 13); the app runs as user {me}; folder {}: owner {me}, \
                 dr-xr-xr-x, flags -; file {}: owner {me}, -r--r--r--, flags -",
                p.display(),
                agents.display(),
                p.display()
            )
        );
        make_writable(&agents);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "old\n");
        assert_eq!(names_in(&agents), ["io.6529.validator.agent.plist"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The tester's case (a): the folder belongs to root. The words name
    /// it and give the line that gives it back.
    #[test]
    fn a_folder_of_root_gives_the_chown_line() {
        let root_dir = Facts { uid: 0, ..DIR_755 };
        assert_eq!(
            denied_words(&agents(), Some(root_dir), None, to(MINE)).as_deref(),
            Some(
                "Your LaunchAgents folder belongs to another account (root), so 6529 Validator can't add its \
                 background item. Quit 6529 Validator from the menu bar (Quit app), run this line in Terminal \
                 (it asks for an administrator's password), then open the app again: sudo chown \"$(id -un)\" \
                 ~/Library/LaunchAgents"
            )
        );
        // The folder first, whoever owns the file.
        let root_file = Facts { uid: 0, ..FILE_644 };
        let both = denied_words(&agents(), Some(root_dir), Some((&plist(), root_file)), to(MINE)).unwrap();
        assert!(both.starts_with("Your LaunchAgents folder belongs to another account (root)"), "{both}");
        // Another account than root, by its number.
        let other = denied_words(&agents(), Some(Facts { uid: 502, ..DIR_755 }), None, to(MINE)).unwrap();
        assert!(other.starts_with("Your LaunchAgents folder belongs to another account (user ID 502), "), "{other}");
    }

    /// The holder's folder without the owner's write or search bit.
    #[test]
    fn a_folder_without_write_gives_the_chmod_line() {
        for mode in [0o040_555, 0o040_655, 0o040_455] {
            let w = denied_words(&agents(), Some(Facts { mode, ..DIR_755 }), None, to(MINE)).unwrap();
            assert!(w.ends_with(", then open the app again: chmod u+rwx ~/Library/LaunchAgents"), "{mode:o}: {w}");
        }
    }

    /// The tester's case (b) where the rename can't heal it, which in the
    /// holder's own folder takes an ACL that denies it: the file's own
    /// owner and its own line.
    #[test]
    fn a_file_of_root_in_the_holders_folder_gives_the_files_line() {
        let root_file = Facts { uid: 0, ..FILE_644 };
        assert_eq!(
            denied_words(&agents(), Some(DIR_755), Some((&plist(), root_file)), to(MINE)).as_deref(),
            Some(
                "The file io.6529.validator.agent.plist in your LaunchAgents folder belongs to another account \
                 (root), so 6529 Validator can't update its background item. Quit 6529 Validator from the menu \
                 bar (Quit app), run this line in Terminal (it asks for an administrator's password), then open \
                 the app again: sudo chown \"$(id -un)\" ~/Library/LaunchAgents/io.6529.validator.agent.plist"
            )
        );
    }

    /// The Terminal line is the words' end, with nothing after it: a
    /// selection to the end copies it whole, with no comma or full stop.
    #[test]
    fn the_terminal_line_ends_the_words() {
        let root_dir = Facts { uid: 0, ..DIR_755 };
        let root_file = Facts { uid: 0, ..FILE_644 };
        for w in [
            denied_words(&agents(), Some(root_dir), None, to(MINE)),
            denied_words(&agents(), Some(Facts { mode: 0o040_555, ..DIR_755 }), None, to(MINE)),
            denied_words(&agents(), Some(DIR_755), Some((&plist(), root_file)), to(MINE)),
        ] {
            let w = w.unwrap();
            let (_, line) = w.rsplit_once("then open the app again: ").unwrap();
            assert!(line.starts_with("sudo chown \"$(id -un)\" ~/") || line.starts_with("chmod u+rwx ~/"), "{w}");
            assert!(!line.ends_with('.') && !line.ends_with(','), "{w}");
        }
    }

    /// A flag that blocks changes (uchg, schg, ...) on the folder or the
    /// file: chown and chmod would fail too, even with sudo, so no line.
    #[test]
    fn a_blocking_flag_gives_no_line() {
        for flags in [0x2, 0x4, 0x2_0000, 0x4_0000, 0x8_0000, 0x10_0000] {
            let root_dir = Facts { uid: 0, flags, ..DIR_755 };
            assert_eq!(denied_words(&agents(), Some(root_dir), None, to(MINE)), None, "{flags:#x}");
            let shut = Facts { mode: 0o040_555, flags, ..DIR_755 };
            assert_eq!(denied_words(&agents(), Some(shut), None, to(MINE)), None, "{flags:#x}");
            let root_file = Facts { uid: 0, flags, ..FILE_644 };
            assert_eq!(denied_words(&agents(), Some(DIR_755), Some((&plist(), root_file)), to(MINE)), None);
            // A blocking flag on the file holds back the folder's line too.
            let root_dir = Facts { uid: 0, ..DIR_755 };
            assert_eq!(denied_words(&agents(), Some(root_dir), Some((&plist(), root_file)), to(MINE)), None);
        }
        // hidden (and nodump, ...) block nothing.
        let hidden = Facts { uid: 0, flags: 0x8000, ..DIR_755 };
        assert!(denied_words(&agents(), Some(hidden), None, to(MINE)).is_some());
    }

    /// No real home folder (HOME unset: "/", or empty), or a folder outside
    /// it: no line that would hand a system folder to one account.
    #[test]
    fn a_folder_outside_the_home_folder_gives_no_line() {
        let root_dir = Facts { uid: 0, ..DIR_755 };
        let system = Path::new("/Library/LaunchAgents");
        for home in ["/", ""] {
            let to = For { me: MINE, home: Path::new(home), item: ITEM };
            assert_eq!(denied_words(system, Some(root_dir), None, to), None, "{home:?}");
        }
        assert_eq!(denied_words(system, Some(root_dir), None, to(MINE)), None);
        let other = Path::new("/Users/holder2/Library/LaunchAgents");
        assert_eq!(denied_words(other, Some(root_dir), None, to(MINE)), None);
    }

    /// The plist is a symlink: the rename replaces the link with a file of
    /// the app user's, and what it pointed to stays as it was.
    #[cfg(unix)]
    #[test]
    fn a_symlink_is_replaced_by_a_file() {
        let d = dir("symlink");
        let elsewhere = d.join("elsewhere.plist");
        std::fs::write(&elsewhere, "old\n").unwrap();
        let p = d.join("io.6529.validator.agent.plist");
        std::os::unix::fs::symlink(&elsewhere, &p).unwrap();
        write(&p, "new\n").unwrap();
        assert!(std::fs::symlink_metadata(&p).unwrap().file_type().is_file());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new\n");
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "old\n");
        assert_eq!(names_in(&d), ["elsewhere.plist", "io.6529.validator.agent.plist"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Everything is the holder's and writable (a flag, an ACL), or nothing
    /// could be looked at: no guess, the plain error stays.
    #[test]
    fn nothing_explained_keeps_the_plain_error() {
        assert_eq!(denied_words(&agents(), Some(DIR_755), Some((&plist(), FILE_644)), to(MINE)), None);
        let locked = Facts { flags: 0x2, ..FILE_644 };
        assert_eq!(denied_words(&agents(), Some(DIR_755), Some((&plist(), locked)), to(MINE)), None);
        assert_eq!(denied_words(&agents(), None, None, to(MINE)), None);
        // Other errors keep their words, and log them as they are.
        let e = io::Error::new(io::ErrorKind::StorageFull, "No space left on device");
        let n = not_written(&plist(), &e, &agents(), Some(&plist()), to(MINE));
        assert_eq!(n.words, format!("{}: No space left on device", plist().display()));
        assert_eq!(n.log, n.words);
    }

    /// A refusal is logged with the app's user and the facts of the folder
    /// and the file, whatever the words.
    #[test]
    fn a_refusal_is_logged_with_owners_modes_and_flags() {
        let e = io::Error::from(io::ErrorKind::PermissionDenied);
        let n = not_written(&plist(), &e, &agents(), Some(&plist()), to(MINE));
        assert!(n.log.starts_with(&format!("{}: ", plist().display())), "{}", n.log);
        assert!(
            n.log.contains(&format!("; the app runs as user {MINE}; folder {}: ", agents().display())),
            "{}",
            n.log
        );
        assert!(n.log.contains(&format!("; file {}: ", plist().display())), "{}", n.log);
        assert_eq!(
            facts_words("folder", &agents(), Some(Facts { uid: 0, mode: 0o040_755, flags: 0x2 })),
            format!("folder {}: owner 0, drwxr-xr-x, flags uchg", agents().display())
        );
        assert_eq!(facts_words("file", &plist(), None), format!("file {}: not there", plist().display()));
    }

    #[test]
    fn modes_read_as_ls_shows_them() {
        assert_eq!(mode_string(0o040_755), "drwxr-xr-x");
        assert_eq!(mode_string(0o100_644), "-rw-r--r--");
        assert_eq!(mode_string(0o040_555), "dr-xr-xr-x");
        assert_eq!(mode_string(0o041_777), "drwxrwxrwt");
        assert_eq!(mode_string(0o041_776), "drwxrwxrwT");
        assert_eq!(mode_string(0o106_755), "-rwsr-sr-x");
        assert_eq!(mode_string(0o120_777), "lrwxrwxrwx");
    }

    #[test]
    fn flags_read_as_chflags_names_them() {
        assert_eq!(flag_words(0), "-");
        assert_eq!(flag_words(0x2), "uchg");
        assert_eq!(flag_words(0x2_0002), "uchg,schg");
        assert_eq!(flag_words(0x10_0000), "sunlnk");
        assert_eq!(flag_words(0x8040), "hidden,0x40");
    }

    #[test]
    fn paths_read_as_terminal_lines() {
        let home = Path::new(HOME);
        assert_eq!(shell_path(&agents(), home), "~/Library/LaunchAgents");
        assert_eq!(shell_path(home, home), "~");
        assert_eq!(shell_path(&home.join("Library").join("Launch Agents"), home), "~/'Library/Launch Agents'");
        assert_eq!(shell_path(&home.join("it's"), home), r"~/'it'\''s'");
        assert_eq!(shell_path(Path::new("/Library/LaunchAgents"), home), "/Library/LaunchAgents");
        // No home: never "~".
        assert_eq!(shell_path(Path::new("/Library/LaunchAgents"), Path::new("/")), "/Library/LaunchAgents");
    }
}
