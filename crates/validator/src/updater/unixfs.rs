//! Access to the node's data folder as root (Linux) or as the user (the
//! Mac app), without following links in that folder.

use std::fs::File;
use std::path::Path;

/// Open one name relative to an already open folder.
fn open_child(dir: &File, name: &std::ffi::OsStr, directory: bool) -> std::io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    // O_PATH permits search-only folders. O_DIRECTORY also excludes the
    // link itself when used with O_PATH and O_NOFOLLOW.
    #[cfg(target_os = "linux")]
    const FOLDER: libc::c_int = libc::O_PATH | libc::O_DIRECTORY;
    #[cfg(not(target_os = "linux"))]
    const FOLDER: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY;
    let name = std::ffi::CString::new(name.as_bytes()).map_err(std::io::Error::other)?;
    let access = if directory { FOLDER } else { libc::O_RDONLY };
    let flags = access | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    // SAFETY: a live folder descriptor and a NUL-terminated component.
    // These flags never request creation, so no mode argument is needed.
    #[allow(unsafe_code)]
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the newly opened descriptor is now owned by this file.
    #[allow(unsafe_code)]
    let file = unsafe { File::from_raw_fd(fd) };
    Ok(file)
}

/// Return the file and the exact folder used for the final open. Keep
/// each parent open until its child is open, including for ownership checks.
pub(super) fn open_below(data: &Path, path: &Path) -> std::io::Result<(File, File)> {
    #[cfg(not(target_os = "linux"))]
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;
    let outside = || std::io::Error::other("outside the validator's data folder");
    let below = path.strip_prefix(data).map_err(|_| outside())?;
    let mut parts = below.components();
    let Some(Component::Normal(name)) = parts.next_back() else { return Err(outside()) };
    if data.as_os_str().is_empty() || parts.clone().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(outside());
    }

    // The privileged Linux updater walks from / or the working directory.
    #[cfg(target_os = "linux")]
    let mut dir = {
        let mut folder = File::open(if data.is_absolute() { "/" } else { "." })?;
        for part in data.components() {
            if matches!(part, Component::Normal(_) | Component::ParentDir) {
                folder = open_child(&folder, part.as_os_str(), true)?;
            }
        }
        folder
    };
    // The Mac app runs as the user. Preserve system aliases above the
    // configured folder, but open the folder itself without following a link.
    #[cfg(not(target_os = "linux"))]
    let mut dir = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(data.components().collect::<std::path::PathBuf>())?;

    for part in parts {
        dir = open_child(&dir, part.as_os_str(), true)?;
    }
    Ok((open_child(&dir, name, false)?, dir))
}

/// Writes `bytes` as `name` in the folder `dir`, as root writes into the
/// node's folder: the folder opened without following a link, a new file
/// beside `name` made there (`O_NOFOLLOW`, `O_EXCL`), given `owner`'s
/// `(uid, gid, mode)`, then renamed over `name` relative to the same
/// folder. A link at `name` is replaced, never followed.
pub fn write_in(dir: &Path, name: &str, bytes: &[u8], owner: Option<(u32, u32, u32)>) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    let c = |p: &[u8]| std::ffi::CString::new(p).map_err(std::io::Error::other);
    let dir_c = c(dir.as_os_str().as_bytes())?;
    let tmp = format!(".{name}.6529-back.{}", std::process::id());
    let (tmp_c, name_c) = (c(tmp.as_bytes())?, c(name.as_bytes())?);
    // SAFETY: a NUL-terminated path; the descriptor is owned by `d` below.
    #[allow(unsafe_code)]
    let fd =
        unsafe { libc::open(dir_c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a descriptor just opened, owned from here on.
    #[allow(unsafe_code)]
    let d = unsafe { std::fs::File::from_raw_fd(fd) };
    // SAFETY: an open folder and a NUL-terminated name.
    #[allow(unsafe_code)]
    let _ = unsafe { libc::unlinkat(d.as_raw_fd(), tmp_c.as_ptr(), 0) };
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: an open folder and a NUL-terminated name; the new descriptor
    // is owned by `f` below.
    #[allow(unsafe_code)]
    let tfd = unsafe { libc::openat(d.as_raw_fd(), tmp_c.as_ptr(), flags, 0o600 as libc::c_uint) };
    if tfd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `tfd` is a descriptor just opened, owned from here on.
    #[allow(unsafe_code)]
    let mut f = unsafe { std::fs::File::from_raw_fd(tfd) };
    let written = (|| -> std::io::Result<()> {
        f.write_all(bytes)?;
        // Root with no owner kept: the folder's, so the node can use it.
        let owner = owner.or_else(|| {
            use std::os::unix::fs::MetadataExt;
            (is_root()).then(|| d.metadata().ok().map(|m| (m.uid(), m.gid(), 0o600))).flatten()
        });
        if let Some((uid, gid, mode)) = owner {
            // SAFETY: an open descriptor; no pointers.
            #[allow(unsafe_code)]
            if is_root() && unsafe { libc::fchown(f.as_raw_fd(), uid, gid) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: as above.
            #[allow(unsafe_code)]
            if unsafe { libc::fchmod(f.as_raw_fd(), (mode & 0o777) as libc::mode_t) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        f.sync_all()?;
        // SAFETY: an open folder and two NUL-terminated names in it.
        #[allow(unsafe_code)]
        if unsafe { libc::renameat(d.as_raw_fd(), tmp_c.as_ptr(), d.as_raw_fd(), name_c.as_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // In place: a folder that can't be flushed now changes nothing.
        let _ = d.sync_all();
        Ok(())
    })();
    if written.is_err() {
        // SAFETY: an open folder and a NUL-terminated name.
        #[allow(unsafe_code)]
        let _ = unsafe { libc::unlinkat(d.as_raw_fd(), tmp_c.as_ptr(), 0) };
    }
    written
}

/// The owner and mode of the open file `f`: `(uid, gid, mode)`.
pub fn owner_of(f: &std::fs::File) -> Option<(u32, u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    f.metadata().ok().map(|m| (m.uid(), m.gid(), m.mode() & 0o7777))
}

#[allow(unsafe_code)]
fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and can't fail.
    unsafe { libc::geteuid() == 0 }
}
