//! Native descendant custody. Only the process created here is ever attached.
//!
//! Spawn suspended, attach before any user code runs, then resume its thread.
//! Closing the last job handle also kills descendants after an abrupt owner exit.

use std::{
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    process::{Child, Command},
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
        },
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation, OpenJobObjectW,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        },
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, OpenThread, ResumeThread, THREAD_SUSPEND_RESUME,
        },
    },
};

pub struct WindowsJob {
    handle: OwnedHandle,
}

/// Start a persistent desktop supervisor without opening a console. Its own
/// worker Job Object, rather than this caller's lifetime, owns command custody.
pub fn spawn_hidden(command: &mut Command) -> io::Result<Child> {
    command.creation_flags(CREATE_NO_WINDOW).spawn()
}

impl WindowsJob {
    /// Exact randomly named custody for a durable supervisor journal. Names are
    /// platform-generated and retained privately before spawn, never model input.
    pub fn spawn_named(command: &mut Command, name: &str) -> io::Result<(Child, Self)> {
        let job = Self::create_named(Some(name))?;
        let mut child = command
            .creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW)
            .spawn()?;
        if let Err(error) = job.attach_suspended(child.as_raw_handle(), child.id()) {
            let _ = job.terminate(Duration::from_secs(5));
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok((child, job))
    }
    /// Read-only recovery. A named job remains an object while associated live
    /// processes exist, even after its creator's handle closes. Never kills.
    pub fn named_idle(name: &str) -> io::Result<bool> {
        let text = job_name(name)?;
        // SAFETY: text is validated, NUL-terminated UTF-16 and remains live;
        // only query access is requested, never termination or mutation rights.
        let raw = unsafe {
            OpenJobObjectW(0x0004 /* JOB_OBJECT_QUERY */, 0, text.as_ptr())
        };
        if raw.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(2) {
                Ok(true)
            } else {
                Err(error)
            };
        }
        // SAFETY: OpenJobObjectW returned this new owned non-null handle.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let job = Self { handle };
        Ok(job.active_processes()? == 0)
    }
    /// Launch without an attach-before-execution race or an extra console window.
    pub fn spawn(command: &mut Command) -> io::Result<(Child, Self)> {
        let job = Self::create()?;
        let mut child = command
            .creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW)
            .spawn()?;
        if let Err(error) = job.attach_suspended(child.as_raw_handle(), child.id()) {
            let _ = job.terminate(Duration::from_secs(5));
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok((child, job))
    }

    pub(crate) fn create() -> io::Result<Self> {
        Self::create_named(None)
    }
    fn create_named(name: Option<&str>) -> io::Result<Self> {
        let text = name.map(job_name).transpose()?;
        // SAFETY: Null security/name pointers request an anonymous non-inheritable job.
        let raw =
            unsafe { CreateJobObjectW(null(), text.as_ref().map_or(null(), |text| text.as_ptr())) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateJobObjectW returned this new owned handle.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        if name.is_some() && io::Error::last_os_error().raw_os_error() == Some(183) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Named process custody already exists",
            ));
        }
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: The handle and fully initialized information structure remain valid.
        if unsafe {
            SetInformationJobObject(
                raw,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle })
    }

    /// The asynchronous equivalent of `spawn`, using the same existing Job
    /// Object custody and hidden/suspended process launch.
    pub fn spawn_async(
        command: &mut tokio::process::Command,
    ) -> io::Result<(tokio::process::Child, Self)> {
        let job = Self::create()?;
        let mut child = command
            .creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW)
            .kill_on_drop(true)
            .spawn()?;
        let handle = child
            .raw_handle()
            .ok_or_else(|| io::Error::other("Created process handle unavailable"))?;
        let id = child
            .id()
            .ok_or_else(|| io::Error::other("Created process identity unavailable"))?;
        if let Err(error) = job.attach_suspended(handle, id) {
            let _ = child.start_kill();
            return Err(error);
        }
        Ok((child, job))
    }

    /// Attach one newly created suspended process before resuming its thread.
    /// The caller retains the process handle and cleans it up on failure.
    pub(crate) fn attach_suspended(&self, process: HANDLE, process_id: u32) -> io::Result<()> {
        // SAFETY: The caller supplies its live, newly created suspended process;
        // this anonymous job is the exact owned descendant scope.
        if unsafe { AssignProcessToJobObject(self.handle.as_raw_handle(), process) } == 0 {
            return Err(io::Error::last_os_error());
        }
        resume_created_process(process_id)
    }

    pub fn active_processes(&self) -> io::Result<u32> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: The output buffer has the exact requested type and size.
        if unsafe {
            QueryInformationJobObject(
                self.handle.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(info.ActiveProcesses)
    }

    /// Stop only this job's descendants, and confirm their exit within the bound.
    pub fn terminate(&self, timeout: Duration) -> io::Result<()> {
        // SAFETY: This owned handle refers only to the anonymous job created here.
        if unsafe { TerminateJobObject(self.handle.as_raw_handle(), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let deadline = Instant::now() + timeout;
        loop {
            if self.active_processes()? == 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Native job cleanup timed out",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}
fn job_name(name: &str) -> io::Result<Vec<u16>> {
    let suffix = name
        .strip_prefix("Local\\LocalAI.Project.")
        .ok_or_else(|| io::Error::other("Invalid private process custody name"))?;
    if suffix.len() != 32 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::other("Invalid private process custody identity"));
    }
    Ok(std::ffi::OsStr::new(name)
        .encode_wide()
        .chain(Some(0))
        .collect())
}

fn resume_created_process(process_id: u32) -> io::Result<()> {
    // SAFETY: No pointers are passed; this creates an owned thread snapshot.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Snapshot creation returned this valid owned handle.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    // SAFETY: The writable entry buffer includes its required size.
    let mut available = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) };
    let mut child_threads = Vec::new();
    while available != 0 {
        if entry.th32OwnerProcessID == process_id {
            child_threads.push(entry.th32ThreadID);
        }
        entry.dwSize = size_of::<THREADENTRY32>() as u32;
        // SAFETY: Snapshot and initialized writable entry remain valid.
        available = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) };
    }
    resume_suspended_child_thread(child_threads, |thread_id| {
        // SAFETY: Open only the thread belonging to our still-suspended new child.
        let thread_handle = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, thread_id) };
        if thread_handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: The valid thread handle is exclusively used for resuming this child.
        let previous = unsafe { ResumeThread(thread_handle) };
        let error = if previous == u32::MAX {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        // SAFETY: OpenThread transferred this handle; it is closed exactly once.
        unsafe { CloseHandle(thread_handle as HANDLE) };
        error.map_or(Ok(previous), Err)
    })
}

fn resume_suspended_child_thread(
    threads: impl IntoIterator<Item = u32>,
    mut resume: impl FnMut(u32) -> io::Result<u32>,
) -> io::Result<()> {
    for thread in threads {
        // A process may have an already-running injected/helper thread before
        // its suspended entry thread. ResumeThread returning zero changes
        // nothing; it is not evidence that the created process can execute.
        // Keep searching the exact child's snapshot until a suspended thread
        // has actually been resumed, rather than reporting a false start.
        if resume(thread)? > 0 {
            return Ok(());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "Suspended child thread was not found",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, process::Stdio};

    #[test]
    fn running_helper_before_entry_thread_does_not_report_a_false_start() {
        let mut resumed = Vec::new();
        resume_suspended_child_thread([21, 22, 23], |thread| {
            resumed.push(thread);
            Ok(if thread == 22 { 1 } else { 0 })
        })
        .unwrap();
        assert_eq!(resumed, vec![21, 22]);
    }

    #[test]
    fn no_suspended_thread_does_not_report_success() {
        let error = resume_suspended_child_thread([21, 22], |_| Ok(0)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn child_streams_then_the_exact_job_can_be_stopped() {
        let mut command = Command::new("cmd.exe");
        command
            .args(["/D", "/C", "echo ready & ping -n 31 127.0.0.1 >nul"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .stdin(Stdio::null());
        let (mut child, job) = WindowsJob::spawn(&mut command).unwrap();
        let mut ready = [0; 8];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(&ready, b"ready \r\n");
        assert!(job.active_processes().unwrap() >= 1);
        job.terminate(Duration::from_secs(5)).unwrap();
        assert!(!child.wait().unwrap().success());
        assert_eq!(job.active_processes().unwrap(), 0);
    }

    #[test]
    fn dropping_the_only_job_handle_closes_descendant_pipes() {
        let mut command = Command::new("cmd.exe");
        command
            .args([
                "/D",
                "/C",
                "start /b ping -n 31 127.0.0.1 >nul & echo ready & ping -n 31 127.0.0.1 >nul",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .stdin(Stdio::null());
        let (mut child, job) = WindowsJob::spawn(&mut command).unwrap();
        let mut ready = [0; 8];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(&ready, b"ready \r\n");
        assert!(job.active_processes().unwrap() >= 2);
        let started = Instant::now();
        drop(job);
        child.wait().unwrap();
        let mut bytes = Vec::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.is_empty());
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
