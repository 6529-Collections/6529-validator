//! The Windows service's job object: `validator run` and every program it
//! starts end together, when the service stops and when the wrapper
//! itself ends.
//!
//! The wrapper (`validator service run`) starts `validator run` suspended,
//! puts it in a job that ends every process in it when its last handle
//! closes (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), and only then lets it
//! run, so every program it starts is in the job from its first
//! instruction: Tor's bridge program (lyrebird), the Python reference when
//! it is on, a helper. The job lets no process leave it (no
//! `JOB_OBJECT_LIMIT_BREAKAWAY_OK`). Nothing the run starts has to outlive
//! the service: the updater is Windows' scheduled task, and the app runs
//! in the holder's session.
//!
//! The wrapper itself is not in the job. On Stop it ends the job and waits
//! for it to be empty before it tells Windows the service stopped, so an
//! installer that replaces the program finds nothing of the old one
//! running. When the wrapper ends any other way (ended by hand, or a
//! fault), Windows closes its handle and the job ends with it.
//!
//! The wrapper runs as the same account as `validator run`. A run that
//! someone took over can still act on the wrapper's process, and through
//! it on the job, or have another Windows service (the Task Scheduler,
//! WMI) start a program for it outside the job. The job ends what a run
//! leaves behind, not code that sets out to escape it.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::os::windows::process::CommandExt as _;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, CREATE_SUSPENDED, THREAD_SUSPEND_RESUME};

/// A job object that ends every process in it when its last handle
/// closes: when this value is dropped, or when this process ends.
pub struct Job(OwnedHandle);

impl Job {
    /// A new, empty job. Its handle is not inherited and it has no name,
    /// so no other process can open it.
    ///
    /// # Errors
    ///
    /// Windows refused to make it or to set its limit.
    pub fn new() -> io::Result<Self> {
        // SAFETY: no attributes and no name; the handle is checked below.
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a handle just returned to this process, closed only by
        // the OwnedHandle.
        let job = Self(unsafe { OwnedHandle::from_raw_handle(raw) });
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the structure this information class takes, with its size.
        let set = unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limits).cast::<c_void>(),
                size_of_u32::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(),
            )
        };
        if set == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    /// Starts `cmd` with the creation `flags` inside this job: suspended,
    /// put in the job, then let run.
    ///
    /// # Errors
    ///
    /// It didn't start, or it couldn't be put in the job or let run; it is
    /// then ended before it ran an instruction of its own.
    pub fn spawn(&self, cmd: &mut Command, flags: u32) -> io::Result<Child> {
        let mut child = cmd.creation_flags(flags | CREATE_SUSPENDED).spawn()?;
        // SAFETY: both handles are open for the call.
        let put = if unsafe { AssignProcessToJobObject(self.raw(), child.as_raw_handle()) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            resume(child.id())
        };
        if let Err(e) = put {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        Ok(child)
    }

    /// Ends every process in the job, then waits up to `limit` for all of
    /// them to be gone; whether they are.
    pub fn end(&self, limit: Duration) -> bool {
        // SAFETY: the job's handle is open. A refusal shows below, as
        // processes still in the job.
        unsafe { TerminateJobObject(self.raw(), 1) };
        let start = Instant::now();
        loop {
            match self.active() {
                Ok(0) => return true,
                Ok(_) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(20)),
                Ok(_) | Err(_) => return false,
            }
        }
    }

    /// How many processes are in the job now.
    ///
    /// # Errors
    ///
    /// Windows wouldn't say.
    pub fn active(&self) -> io::Result<u32> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: the structure this information class fills, with its size.
        let ok = unsafe {
            QueryInformationJobObject(
                self.raw(),
                JobObjectBasicAccountingInformation,
                std::ptr::from_mut(&mut info).cast::<c_void>(),
                size_of_u32::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info.ActiveProcesses)
    }

    fn raw(&self) -> HANDLE {
        self.0.as_raw_handle()
    }
}

/// A structure's size, as Windows' calls take it.
fn size_of_u32<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(u32::MAX)
}

/// Lets the suspended process `pid` run: resumes its thread, which
/// Windows' list of threads names (a process started suspended has only
/// the one).
fn resume(pid: u32) -> io::Result<()> {
    // SAFETY: plain call; the handle is checked, then owned.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a handle just returned to this process, closed only by the
    // OwnedHandle.
    let snap = unsafe { OwnedHandle::from_raw_handle(snap) };
    let mut entry = THREADENTRY32 { dwSize: size_of_u32::<THREADENTRY32>(), ..THREADENTRY32::default() };
    let mut resumed = 0;
    // SAFETY: an open snapshot, and an entry with its size set.
    let mut more = unsafe { Thread32First(snap.as_raw_handle(), &mut entry) } != 0;
    while more {
        if entry.th32OwnerProcessID == pid {
            // SAFETY: plain call; the handle is checked, then owned.
            let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
            if thread.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: as for the snapshot's handle.
            let thread = unsafe { OwnedHandle::from_raw_handle(thread) };
            // SAFETY: an open thread handle with THREAD_SUSPEND_RESUME.
            if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
                return Err(io::Error::last_os_error());
            }
            resumed += 1;
        }
        // SAFETY: as for Thread32First.
        more = unsafe { Thread32Next(snap.as_raw_handle(), &mut entry) } != 0;
    }
    if resumed == 0 {
        return Err(io::Error::other(format!("Windows lists no thread of process {pid} to let run")));
    }
    Ok(())
}

/// What the service's stop ended within its time.
pub struct Ended {
    /// `validator run` itself.
    pub run: bool,
    /// Every other process in its job; true without a job, where none is
    /// known.
    pub rest: bool,
}

/// The service's stop: ends `run` (`validator run`) and every other
/// process in its `job`, and waits up to `limit` in all.
pub fn end_run(run: &mut Child, job: Option<&Job>, limit: Duration) -> Ended {
    let start = Instant::now();
    let _ = run.kill();
    let rest = job.is_none_or(|j| j.end(limit));
    Ended { run: super::wait_exit(run, limit.saturating_sub(start.elapsed())), rest }
}

#[cfg(test)]
mod tests {
    use super::{end_run, Job};
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use std::os::windows::process::CommandExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::JobObjects::IsProcessInJob;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE,
    };

    /// Set in the processes these tests start: the file the stand-in run
    /// writes its programs' IDs to.
    const PIDS: &str = "VALIDATOR_JOB_TEST_PIDS";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    /// `ERROR_ACCESS_DENIED`: what Windows answers a process that asks to
    /// leave a job that doesn't allow it.
    const ACCESS_DENIED: i32 = 5;

    /// This test program, running only the test `name`.
    fn this_test(name: &str) -> Command {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", &format!("service::job::tests::{name}"), "--ignored", "--test-threads=1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c
    }

    /// Stands in for `validator run`: starts a program of its own (as the
    /// run starts Tor's bridge program), asks to start one more outside the
    /// job, writes both answers to the file `PIDS` names, and waits for its
    /// program.
    #[test]
    #[ignore = "started by the tests below as the run"]
    fn a_run_that_starts_programs() {
        let Some(file) = std::env::var_os(PIDS).map(PathBuf::from) else { return };
        let mut helper = this_test("a_program_that_waits").creation_flags(CREATE_NO_WINDOW).spawn().unwrap();
        let outside = match this_test("a_program_that_waits")
            .creation_flags(CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB)
            .spawn()
        {
            Ok(c) => c.id().to_string(),
            Err(e) => format!("refused-{}", e.raw_os_error().unwrap_or(0)),
        };
        let part = file.with_extension("part");
        std::fs::write(&part, format!("{} {outside}", helper.id())).unwrap();
        std::fs::rename(&part, &file).unwrap();
        // It waits as long as its program does.
        let _ = helper.wait();
    }

    /// A program the stand-in run starts: it waits.
    #[test]
    #[ignore = "started by a_run_that_starts_programs"]
    fn a_program_that_waits() {
        if std::env::var_os(PIDS).is_some() {
            std::thread::sleep(Duration::from_secs(120));
        }
    }

    /// A process these tests started, opened while it ran (so its ID can't
    /// have gone to another), and ended when dropped if it still runs.
    struct Process(OwnedHandle);

    impl Process {
        fn open(pid: u32) -> Self {
            let access = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;
            // SAFETY: plain call; the handle is checked, then owned.
            let h = unsafe { OpenProcess(access, 0, pid) };
            assert!(!h.is_null(), "process {pid}: {}", std::io::Error::last_os_error());
            // SAFETY: a handle just opened by this process, closed only by the OwnedHandle.
            Self(unsafe { OwnedHandle::from_raw_handle(h) })
        }

        fn ended_within(&self, limit: Duration) -> bool {
            let ms = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX);
            // SAFETY: the handle is open.
            unsafe { WaitForSingleObject(self.0.as_raw_handle(), ms) == WAIT_OBJECT_0 }
        }

        fn in_job(&self, job: &Job) -> bool {
            let mut inside = 0;
            // SAFETY: both handles are open; `inside` is written.
            let ok = unsafe { IsProcessInJob(self.0.as_raw_handle(), job.raw(), &mut inside) };
            ok != 0 && inside != 0
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            if !self.ended_within(Duration::ZERO) {
                // SAFETY: the handle is open, with PROCESS_TERMINATE.
                unsafe { TerminateProcess(self.0.as_raw_handle(), 1) };
            }
        }
    }

    /// The stand-in run and what it started.
    struct Started {
        run: Child,
        run_process: Process,
        helper: Process,
        /// The program asked for outside the job, or Windows' error code.
        outside: Result<Process, i32>,
    }

    fn start(job: &Job, dir: &Path) -> Started {
        let file = dir.join("pids");
        let mut cmd = this_test("a_run_that_starts_programs");
        cmd.env(PIDS, &file);
        let run = job.spawn(&mut cmd, CREATE_NO_WINDOW).unwrap();
        let run_process = Process::open(run.id());
        let deadline = Instant::now() + Duration::from_secs(60);
        let text = loop {
            if let Ok(t) = std::fs::read_to_string(&file) {
                break t;
            }
            assert!(Instant::now() < deadline, "the stand-in run wrote no IDs in 60 s");
            std::thread::sleep(Duration::from_millis(50));
        };
        let (helper, outside) = text.split_once(' ').unwrap();
        let outside = match outside.strip_prefix("refused-") {
            Some(code) => Err(code.parse().unwrap()),
            None => Ok(Process::open(outside.parse().unwrap())),
        };
        Started { run, run_process, helper: Process::open(helper.parse().unwrap()), outside }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("validator-job-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The wrapper ended any other way (ended by hand, or a fault): Windows
    /// closes its handle to the job, and the run and every program it
    /// started end with it.
    #[test]
    fn closing_the_job_ends_the_run_and_every_program_it_started() {
        let dir = scratch("close");
        let job = Job::new().unwrap();
        let s = start(&job, &dir);
        let inside = s.helper.in_job(&job);
        drop(job);
        assert!(s.run_process.ended_within(Duration::from_secs(10)), "the run ended when the job closed");
        assert!(s.helper.ended_within(Duration::from_secs(10)), "the program the run started ended too");
        assert!(inside, "a program the run starts is in the job");
        assert_eq!(s.outside.as_ref().err(), Some(&ACCESS_DENIED), "no program may leave the job");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The service's Stop: the run and every program it started have ended
    /// before the wrapper tells Windows the service stopped.
    #[test]
    fn the_stop_ends_the_run_and_every_program_it_started() {
        let dir = scratch("stop");
        let job = Job::new().unwrap();
        let mut s = start(&job, &dir);
        let ended = end_run(&mut s.run, Some(&job), Duration::from_secs(20));
        assert!(ended.run, "the run ended");
        // Gone from the job's count; its handle is signaled as it ends,
        // which may come a moment after.
        assert!(s.helper.ended_within(Duration::from_secs(1)), "the program the run started ended with the stop");
        assert!(ended.rest, "the stop saw the job empty");
        assert_eq!(job.active().unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
