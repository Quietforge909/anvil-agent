//! Native ConPTY handle ownership beneath the platform's existing terminal contracts.
//!
//! Output is the raw merged UTF-8/VT byte stream. A dedicated drain thread calls
//! the supplied sink; capture limits and evidence remain the caller's concern.
//! The sink must return promptly. An error disables delivery but does not stop
//! pipe drainage, so closing ConPTY cannot deadlock behind an undrained frame.
//! This primitive alone is not the restart-adoptable terminal supervisor.
use crate::windows_job::WindowsJob;
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString, c_void},
    fs::File,
    io::{self, Read, Write},
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    thread::{self, JoinHandle},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Globalization::CompareStringOrdinal,
    System::{
        Console::{COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole},
        Pipes::CreatePipe,
        Threading::{
            CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
            INFINITE, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
            STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
        },
    },
};

#[derive(Clone, Debug)]
pub struct WindowsTerminalSpec {
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
    pub environment: BTreeMap<OsString, OsString>,
    pub current_directory: PathBuf,
    pub rows: u16,
    pub columns: u16,
}

pub struct WindowsTerminal {
    console: Option<PseudoConsole>,
    input: Option<File>,
    output: Option<JoinHandle<io::Result<()>>>,
    process: Option<OwnedHandle>,
    process_id: u32,
    job: Option<WindowsJob>,
    startup_pipes: Option<(OwnedHandle, OwnedHandle)>,
}

impl WindowsTerminal {
    /// The sink reads chunks, not character boundaries. Decode incrementally
    /// above this boundary; ANSI/VT sequences and split UTF-8 are preserved.
    pub fn spawn<F>(spec: &WindowsTerminalSpec, sink: F) -> io::Result<Self>
    where
        F: FnMut(&[u8]) -> io::Result<()> + Send + 'static,
    {
        Self::spawn_inner(spec, None, sink)
    }

    /// Initialize only this new ConPTY's code pages using an already verified
    /// native helper. The selected target's executable, argv and PID are kept
    /// unchanged. The caller owns the helper's pinned image guard.
    pub fn spawn_with_initializer<F>(
        spec: &WindowsTerminalSpec,
        initializer: &Path,
        control_wait: Duration,
        sink: F,
    ) -> io::Result<Self>
    where
        F: FnMut(&[u8]) -> io::Result<()> + Send + 'static,
    {
        if control_wait.is_zero() {
            return Err(invalid(
                "Console initialization observation wait must be positive",
            ));
        }
        Self::spawn_inner(spec, Some((initializer, control_wait)), sink)
    }

    fn spawn_inner<F>(
        spec: &WindowsTerminalSpec,
        initializer: Option<(&Path, Duration)>,
        sink: F,
    ) -> io::Result<Self>
    where
        F: FnMut(&[u8]) -> io::Result<()> + Send + 'static,
    {
        let size = dimensions(spec.rows, spec.columns)?;
        // Keep validation and pinned custody canonical above this boundary.
        // Legacy Windows shells interpret verbatim paths differently: Windows
        // PowerShell cannot initialize from a verbatim argv0, and CMD treats
        // a verbatim cwd as unsupported UNC and falls back to Windows' folder.
        let native_program = crate::shell_path(&spec.program)?;
        let native_directory = crate::shell_path(&spec.current_directory)?;
        let application = wide_zero(native_program.as_os_str())?;
        let directory = wide_zero(native_directory.as_os_str())?;
        let mut command_line = quoted(native_program.as_os_str())?;
        for arg in &spec.arguments {
            command_line.push(b' ' as u16);
            command_line.extend(quoted(arg)?);
        }
        command_line.push(0);
        if command_line.len() > 32767 {
            return Err(invalid(
                "Terminal command line exceeds the Windows UTF-16 limit",
            ));
        }
        let environment = environment_block(&spec.environment)?;
        let initializer = initializer
            .map(|(path, wait)| -> io::Result<_> {
                let path = crate::shell_path(path)?;
                let application = wide_zero(path.as_os_str())?;
                let mut command = quoted(path.as_os_str())?;
                command.extend(" --initialize-console-utf8".encode_utf16());
                command.push(0);
                Ok((application, command, wait))
            })
            .transpose()?;
        let (input_read, input_write) = pipe()?;
        let (output_read, output_write) = pipe()?;
        let mut console = 0;
        // SAFETY: Both pipe handles and output storage remain live for this
        // call; flags=0 does not request a cursor-position handshake.
        hresult(unsafe {
            CreatePseudoConsole(
                size,
                input_read.as_raw_handle(),
                output_write.as_raw_handle(),
                0,
                &mut console,
            )
        })?;
        let console = PseudoConsole(console);
        let output = thread::Builder::new()
            .name("native-conpty-output".into())
            .spawn(move || drain(File::from(output_read), sink))?;
        let mut terminal = Self {
            console: Some(console),
            input: Some(File::from(input_write)),
            output: Some(output),
            process: None,
            process_id: 0,
            job: None,
            startup_pipes: Some((input_read, output_write)),
        };
        let attributes = Attributes::new(terminal.console.as_ref().unwrap().0)?;
        let startup = STARTUPINFOEXW {
            StartupInfo: windows_sys::Win32::System::Threading::STARTUPINFOW {
                cb: size_of::<STARTUPINFOEXW>() as u32,
                // Suppress Windows' legacy duplication of redirected parent
                // stdio even when bInheritHandles=false. Null std handles let
                // the attached pseudoconsole establish its own console handles.
                dwFlags: STARTF_USESTDHANDLES,
                ..Default::default()
            },
            lpAttributeList: attributes.pointer(),
        };
        terminal.job = Some(WindowsJob::create()?);
        let job = terminal.job.as_ref().unwrap();
        if let Some((application, mut command, wait)) = initializer {
            let (process, _) = create_attached_process(
                &application,
                &mut command,
                &environment,
                &directory,
                &startup,
                job,
            )?;
            let milliseconds = u32::try_from(wait.as_millis())
                .unwrap_or(INFINITE - 1)
                .min(INFINITE - 1);
            match wait_process(&process, milliseconds)? {
                Some(0) => (),
                Some(code) => {
                    return Err(io::Error::other(format!(
                        "Console initializer exited with code {code}"
                    )));
                }
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Console initializer did not finish within its observation wait; target was not started",
                    ));
                }
            }
        }
        let (process, process_id) = create_attached_process(
            &application,
            &mut command_line,
            &environment,
            &directory,
            &startup,
            job,
        )?;
        terminal.process = Some(process);
        terminal.process_id = process_id;
        // The pseudoconsole keeps its own copies. Retaining our copies would
        // prevent the output worker from observing EOF during teardown.
        terminal.startup_pipes.take();
        Ok(terminal)
    }

    #[must_use]
    pub fn process_id(&self) -> u32 {
        self.process_id
    }

    pub fn try_wait(&self) -> io::Result<Option<u32>> {
        self.wait_milliseconds(0)
    }

    pub fn wait(&self, timeout: Duration) -> io::Result<Option<u32>> {
        let milliseconds = u32::try_from(timeout.as_millis())
            .unwrap_or(INFINITE - 1)
            .min(INFINITE - 1);
        self.wait_milliseconds(milliseconds)
    }

    fn wait_milliseconds(&self, milliseconds: u32) -> io::Result<Option<u32>> {
        let Some(process) = self.process.as_ref() else {
            return Ok(None);
        };
        wait_process(process, milliseconds)
    }

    /// Clone only the input pipe, so blocking writes need not hold the
    /// terminal supervisor's mutex. Closing the console breaks those writes.
    pub fn input_writer(&self) -> io::Result<File> {
        self.input.as_ref().ok_or_else(closed)?.try_clone()
    }

    pub fn write_input(&mut self, bytes: &[u8]) -> io::Result<()> {
        let input = self.input.as_mut().ok_or_else(closed)?;
        input.write_all(bytes)?;
        input.flush()
    }

    pub fn resize(&mut self, rows: u16, columns: u16) -> io::Result<()> {
        let console = self.console.as_ref().ok_or_else(closed)?;
        let size = dimensions(rows, columns)?;
        // SAFETY: The live owned pseudoconsole receives a valid COORD.
        hresult(unsafe { ResizePseudoConsole(console.0, size) })
    }

    pub fn terminate(&mut self, timeout: Duration) -> io::Result<()> {
        let result = match self.job.as_ref() {
            Some(job) => job.terminate(timeout),
            None => Ok(()),
        };
        let cleanup = self.close();
        result.and(cleanup)
    }

    /// End this exact process tree and close the console while its reader
    /// drains final frames. Idempotent; process exit status stays observable.
    pub fn close(&mut self) -> io::Result<()> {
        self.input.take();
        self.startup_pipes.take();
        self.job.take(); // Existing KILL_ON_JOB_CLOSE custody.
        if let Some(process) = &self.process {
            // A failed attach may leave our child suspended outside the job.
            // SAFETY: This handle names only the exact child created here.
            if unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } == WAIT_TIMEOUT {
                // SAFETY: Cleanup is restricted to this owned process.
                unsafe {
                    TerminateProcess(process.as_raw_handle(), 1);
                }
            }
        }
        self.console.take(); // Reader remains alive throughout ClosePseudoConsole.
        let waited = if self.process.is_some() {
            self.wait_milliseconds(INFINITE).map(|_| ())
        } else {
            Ok(())
        };
        let output = match self.output.take() {
            Some(reader) => reader
                .join()
                .map_err(|_| io::Error::other("Terminal output sink panicked"))
                .and_then(|r| r),
            None => Ok(()),
        };
        waited.and(output)
    }
}

impl Drop for WindowsTerminal {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

struct PseudoConsole(HPCON);
impl Drop for PseudoConsole {
    fn drop(&mut self) {
        // SAFETY: This value owns the handle exactly once; a separate output
        // reader remains draining, or its pipe has already closed after error.
        unsafe {
            ClosePseudoConsole(self.0);
        }
    }
}

struct Attributes {
    storage: Vec<usize>,
    initialized: bool,
}
impl Attributes {
    fn new(console: HPCON) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: Null list requests the allocation size for one attribute.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
        }
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut value = Self {
            storage: vec![0; size.div_ceil(size_of::<usize>())],
            initialized: false,
        };
        // SAFETY: usize allocation is pointer-aligned and has the requested size.
        if unsafe { InitializeProcThreadAttributeList(value.pointer(), 1, 0, &mut size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        value.initialized = true;
        // SAFETY: The initialized list owns one entry and the live HPCON is
        // passed as its value (not a pointer to a temporary handle variable).
        if unsafe {
            UpdateProcThreadAttribute(
                value.pointer(),
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                console as *const c_void,
                size_of::<HPCON>(),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    }
    fn pointer(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_ptr().cast_mut().cast()
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: The initialized list remains in its original allocation.
            unsafe {
                DeleteProcThreadAttributeList(self.pointer());
            }
        }
    }
}

fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut read: HANDLE = null_mut();
    let mut write: HANDLE = null_mut();
    // SAFETY: Null security attributes create non-inheritable handles; both
    // output slots are writable and converted into exclusive owners on success.
    if unsafe { CreatePipe(&mut read, &mut write, null(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful CreatePipe returns two independently owned handles.
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        )
    })
}

fn drain<F>(mut reader: File, mut sink: F) -> io::Result<()>
where
    F: FnMut(&[u8]) -> io::Result<()>,
{
    let mut first_error = None;
    let mut bytes = [0u8; 8192];
    loop {
        match reader.read(&mut bytes) {
            Ok(0) => break,
            Ok(count) => {
                if first_error.is_none()
                    && let Err(error) = sink(&bytes[..count]) {
                    first_error = Some(error);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => break,
            Err(error) => return Err(error),
        }
    }
    first_error.map_or(Ok(()), Err)
}
fn dimensions(rows: u16, columns: u16) -> io::Result<COORD> {
    if rows == 0 || columns == 0 {
        return Err(invalid("Terminal dimensions must be positive"));
    }
    Ok(COORD {
        X: i16::try_from(columns).map_err(|_| invalid("Terminal width exceeds native COORD"))?,
        Y: i16::try_from(rows).map_err(|_| invalid("Terminal height exceeds native COORD"))?,
    })
}
fn wide_zero(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide = value.encode_wide().collect::<Vec<_>>();
    if wide.contains(&0) {
        return Err(invalid("Native terminal text contains NUL"));
    }
    wide.push(0);
    Ok(wide)
}
fn quoted(value: &OsStr) -> io::Result<Vec<u16>> {
    let wide = wide_zero(value)?;
    let wide = &wide[..wide.len() - 1];
    if !wide.is_empty() && !wide.iter().any(|c| [9, 32, 34].contains(c)) {
        return Ok(wide.to_vec());
    }
    let mut result = vec![34];
    let mut slashes = 0;
    for c in wide {
        if *c == 92 {
            slashes += 1;
            continue;
        }
        result.extend(std::iter::repeat_n(
            92,
            if *c == 34 { slashes * 2 + 1 } else { slashes },
        ));
        result.push(*c);
        slashes = 0;
    }
    result.extend(std::iter::repeat_n(92, slashes * 2));
    result.push(34);
    Ok(result)
}
fn environment_block(environment: &BTreeMap<OsString, OsString>) -> io::Result<Vec<u16>> {
    let mut entries = Vec::new();
    for (key, value) in environment {
        let name = wide_zero(key)?;
        let value = wide_zero(value)?;
        if name.len() == 1 || name[..name.len() - 1].contains(&61) {
            return Err(invalid("Invalid native terminal environment name"));
        }
        let length = i32::try_from(name.len() - 1)
            .map_err(|_| invalid("Environment name exceeds native range"))?;
        entries.push((name, length, value));
    }
    entries.sort_by(|a, b| ordinal(&a.0, a.1, &b.0, b.1));
    for pair in entries.windows(2) {
        if ordinal(&pair[0].0, pair[0].1, &pair[1].0, pair[1].1).is_eq() {
            return Err(invalid("Duplicate native environment name"));
        }
    }
    let mut result = Vec::new();
    for (key, _, value) in entries {
        result.extend_from_slice(&key[..key.len() - 1]);
        result.push(61);
        result.extend(value);
    }
    if result.is_empty() {
        result.push(0);
    }
    result.push(0);
    Ok(result)
}
fn ordinal(a: &[u16], a_len: i32, b: &[u16], b_len: i32) -> std::cmp::Ordering {
    // SAFETY: Each immutable UTF-16 slice has the validated supplied length;
    // ordinal ignore-case sorting is the Windows environment block contract.
    match unsafe { CompareStringOrdinal(a.as_ptr(), a_len, b.as_ptr(), b_len, 1) } {
        1 => std::cmp::Ordering::Less,
        2 => std::cmp::Ordering::Equal,
        3 => std::cmp::Ordering::Greater,
        _ => a.cmp(b),
    }
}
fn hresult(result: i32) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::other(format!(
            "Native ConPTY failed: HRESULT 0x{:08X}",
            result as u32
        )))
    } else {
        Ok(())
    }
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "Terminal is closed")
}

/// Read the attached process's console dimensions for native terminal clients.
/// This does not inspect another application's window or change its state.
pub fn current_console_size() -> io::Result<(u16, u16)> {
    use windows_sys::Win32::System::Console::{
        CONSOLE_SCREEN_BUFFER_INFO, GetConsoleScreenBufferInfo, GetStdHandle, STD_OUTPUT_HANDLE,
    };
    // SAFETY: GetStdHandle borrows this process's existing output handle.
    let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    // SAFETY: The writable output structure is fully allocated for this call.
    if unsafe { GetConsoleScreenBufferInfo(handle, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        u16::try_from(info.dwSize.Y).map_err(io::Error::other)?,
        u16::try_from(info.dwSize.X).map_err(io::Error::other)?,
    ))
}

fn create_attached_process(
    application: &[u16],
    command_line: &mut [u16],
    environment: &[u16],
    directory: &[u16],
    startup: &STARTUPINFOEXW,
    job: &WindowsJob,
) -> io::Result<(OwnedHandle, u32)> {
    let mut information = PROCESS_INFORMATION::default();
    // SAFETY: NUL-terminated application/cwd/environment and writable command
    // storage remain live. Attributes refer to the owned ConPTY; no inherited
    // handles or new console UI are requested.
    if unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            directory.as_ptr(),
            &startup.StartupInfo,
            &mut information,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful CreateProcessW returned independently owned handles.
    let process = unsafe { OwnedHandle::from_raw_handle(information.hProcess) };
    // SAFETY: The primary thread handle is owned exactly once.
    let _thread = unsafe { OwnedHandle::from_raw_handle(information.hThread) };
    if let Err(error) = job.attach_suspended(process.as_raw_handle(), information.dwProcessId) {
        // SAFETY: Only the exact suspended child created here is terminated.
        unsafe {
            TerminateProcess(process.as_raw_handle(), 1);
            WaitForSingleObject(process.as_raw_handle(), INFINITE);
        }
        return Err(error);
    }
    Ok((process, information.dwProcessId))
}

fn wait_process(process: &OwnedHandle, milliseconds: u32) -> io::Result<Option<u32>> {
    // SAFETY: The owned process handle remains live for the complete wait.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), milliseconds) } {
        WAIT_OBJECT_0 => {
            let mut code = 0;
            // SAFETY: The process is signaled and the output pointer is writable.
            if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(code))
        }
        WAIT_TIMEOUT => Ok(None),
        WAIT_FAILED => Err(io::Error::last_os_error()),
        _ => Err(io::Error::other("Unexpected native terminal wait status")),
    }
}

/// Called by the trusted helper only after it is attached to its private new
/// ConPTY. This configures that console, never the desktop service's console.
pub fn initialize_current_console_utf8() -> io::Result<()> {
    use windows_sys::Win32::System::Console::{SetConsoleCP, SetConsoleOutputCP};
    // SAFETY: These APIs affect only the helper's attached console. The native
    // launcher invokes this function in the newly created private ConPTY client.
    if unsafe { SetConsoleCP(65001) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Same private attached console as the preceding successful call.
    if unsafe { SetConsoleOutputCP(65001) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Read this process's attached-console code pages without changing them.
/// Windows returns zero when this process has no associated console.
pub fn current_console_codepages() -> (u32, u32) {
    use windows_sys::Win32::System::Console::{GetConsoleCP, GetConsoleOutputCP};
    // SAFETY: Both calls only query the calling process's existing association.
    unsafe { (GetConsoleCP(), GetConsoleOutputCP()) }
}
