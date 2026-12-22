//! The 6529 chain's threads below normal priority (ENGINE.md 1): the
//! `chain` thread and `chain-days` call [`below_normal`] first, so block
//! checks and execution, catch-up replay and the TDH derivation leave the
//! cores to the daily path's computation and its vote.
//!
//! Each system's own call, for the calling thread alone:
//! - **Windows:** `SetThreadPriority`, `THREAD_PRIORITY_BELOW_NORMAL`, as
//!   the lane's builds run.
//! - **Linux:** the thread's nice value, 10. A Linux thread has its own, set
//!   through its thread id. A thread already nicer than 10 stays as it is.
//! - **macOS:** the thread's quality-of-service class, utility: work the
//!   holder isn't waiting on. A nice value there is the whole process's.

/// Lowers the calling thread's priority below normal. A system that
/// refuses is logged, and the thread runs at its priority.
pub fn below_normal() {
    if let Err(e) = os::lower() {
        let name = std::thread::current().name().map(str::to_string).unwrap_or_default();
        tracing::warn!("the {name} thread runs at normal priority: {e}");
    }
}

/// Whether the calling thread runs below normal, by its system's reading;
/// `None` where this build reads none.
#[cfg_attr(not(test), allow(dead_code))]
pub fn is_below_normal() -> Option<bool> {
    os::is_lowered()
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod os {
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, GetThreadPriority, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
    };

    pub fn lower() -> Result<(), String> {
        // SAFETY: GetCurrentThread gives this thread's pseudo handle, which
        // needs no closing; SetThreadPriority only reads it.
        let ok = unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    }

    pub fn is_lowered() -> Option<bool> {
        // SAFETY: as above; GetThreadPriority only reads the handle.
        let p = unsafe { GetThreadPriority(GetCurrentThread()) };
        Some(p <= THREAD_PRIORITY_BELOW_NORMAL)
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod os {
    /// The nice value the thread takes.
    const NICE: libc::c_int = 10;

    fn tid() -> libc::id_t {
        // SAFETY: gettid takes no argument and can't fail.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) };
        tid as libc::id_t
    }

    pub fn lower() -> Result<(), String> {
        // SAFETY: setpriority reads its arguments only.
        if unsafe { libc::setpriority(libc::PRIO_PROCESS, tid(), NICE) } == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        // Already nicer than 10: going back to 10 would raise it, which an
        // unprivileged process may not; it is below normal already.
        if matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM)) && is_lowered() == Some(true) {
            return Ok(());
        }
        Err(e.to_string())
    }

    pub fn is_lowered() -> Option<bool> {
        // SAFETY: getpriority reads its arguments only. -1 is a valid nice
        // value as well as the error; either reads as not lowered.
        let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, tid()) };
        Some(nice >= NICE)
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod os {
    use libc::qos_class_t::{QOS_CLASS_UNSPECIFIED, QOS_CLASS_UTILITY};

    pub fn lower() -> Result<(), String> {
        // SAFETY: sets the calling thread's own class; reads its arguments
        // only.
        let r = unsafe { libc::pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0) };
        if r != 0 {
            return Err(std::io::Error::from_raw_os_error(r).to_string());
        }
        Ok(())
    }

    pub fn is_lowered() -> Option<bool> {
        let (mut class, mut relative) = (QOS_CLASS_UNSPECIFIED, 0);
        // SAFETY: both out-pointers are to locals that outlive the call.
        let r = unsafe { libc::pthread_get_qos_class_np(libc::pthread_self(), &mut class, &mut relative) };
        Some(r == 0 && (class as u32) <= (QOS_CLASS_UTILITY as u32) && (class as u32) != 0)
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod os {
    pub fn lower() -> Result<(), String> {
        Err("this system has no call for it in this build".into())
    }

    pub fn is_lowered() -> Option<bool> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A thread that calls it runs below normal; the thread that spawned it
    /// keeps its priority.
    #[test]
    fn a_thread_that_calls_it_runs_below_normal_and_no_other() {
        let before = is_below_normal();
        let lowered = std::thread::spawn(|| {
            below_normal();
            is_below_normal()
        })
        .join()
        .unwrap();
        assert_eq!(lowered, Some(true));
        assert_eq!(is_below_normal(), before, "the calling thread alone");
    }
}
