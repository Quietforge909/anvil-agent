//! ConPTY launch/resize/custody beneath the retained bounded PTY contracts.
use super::*;
use local_ai_host::windows_terminal::{WindowsTerminal, WindowsTerminalSpec};
use std::os::windows::process::ExitStatusExt as _;

impl BoundedPtyChild {
    pub fn spawn(spec: &BoundedPtySpec) -> Result<Self, BoundedPtyError> {
        validate_spec(spec)?;
        if spec.environment.len() > 256
            || spec.environment.iter().any(|(name, value)| {
                name.is_empty()
                    || name.to_string_lossy().contains(['\0', '='])
                    || value.to_string_lossy().contains('\0')
            })
        {
            return Err(BoundedPtyError::InvalidSpec);
        }
        if let Some((path, control_wait)) = &spec.initializer {
            let metadata = std::fs::symlink_metadata(path)?;
            if !path.is_absolute()
                || path.canonicalize()? != *path
                || metadata.file_type().is_symlink()
                || !metadata.is_file()
                || control_wait.is_zero()
            {
                return Err(BoundedPtyError::InvalidSpec);
            }
        }
        let capture = Arc::new(Mutex::new(PtyCapture::new(spec.max_output_bytes)));
        let reader_capture = Arc::clone(&capture);
        let terminal_spec = WindowsTerminalSpec {
            program: spec.program.clone(),
            arguments: spec.arguments.clone(),
            environment: spec.environment.clone(),
            current_directory: spec.current_directory.clone(),
            rows: spec.rows,
            columns: spec.columns,
        };
        let sink = move |bytes: &[u8]| {
            reader_capture
                .lock()
                .map_err(|_| io::Error::other("PTY capture mutex poisoned"))?
                .push(bytes);
            Ok(())
        };
        let mut terminal = match &spec.initializer {
            Some((path, control_wait)) => {
                WindowsTerminal::spawn_with_initializer(&terminal_spec, path, *control_wait, sink)
            }
            None => WindowsTerminal::spawn(&terminal_spec, sink),
        }
        .map_err(BoundedPtyError::Spawn)?;
        let controller = match terminal.input_writer() {
            Ok(writer) => writer,
            Err(error) => {
                let _ = terminal.close();
                return Err(error.into());
            }
        };
        let process_id = terminal.process_id();
        let started = Instant::now();
        let terminal = Arc::new(Mutex::new(terminal));
        let supervisor_state = Arc::new(AtomicU8::new(SUPERVISOR_RUNNING));
        let worker_state = Arc::clone(&supervisor_state);
        let process = SupervisedPtyProcess {
            terminal: Arc::clone(&terminal),
            started,
            timeout: spec.timeout,
            terminate_grace: spec.terminate_grace,
        };
        let supervisor = match thread::Builder::new()
            .name("bounded-pty-supervisor".into())
            .spawn(move || supervise_pty_process(process, &worker_state))
        {
            Ok(supervisor) => supervisor,
            Err(error) => {
                drop(controller);
                if let Ok(mut terminal) = terminal.lock() {
                    let _ = terminal.close();
                }
                return Err(BoundedPtyError::SupervisorSpawn(error));
            }
        };
        Ok(Self {
            controller: Some(controller),
            process_id,
            terminal,
            started,
            supervisor_state,
            supervisor: Some(supervisor),
            max_input_bytes: spec.max_input_bytes,
            input_bytes: 0,
            capture,
            reader: None,
            final_receipt: None,
        })
    }
}

pub(super) fn process_try_wait(
    process: &mut SupervisedPtyProcess,
) -> io::Result<Option<ExitStatus>> {
    Ok(process
        .terminal
        .lock()
        .map_err(|_| io::Error::other("PTY terminal mutex poisoned"))?
        .try_wait()?
        .map(ExitStatus::from_raw))
}
pub(super) fn process_completed(process: &mut SupervisedPtyProcess) -> io::Result<()> {
    process
        .terminal
        .lock()
        .map_err(|_| io::Error::other("PTY terminal mutex poisoned"))?
        .close()
}
pub(super) fn terminate_supervised_process(
    process: &mut SupervisedPtyProcess,
    termination: BoundedPtyTermination,
) -> io::Result<SupervisedPtyExit> {
    let mut terminal = process
        .terminal
        .lock()
        .map_err(|_| io::Error::other("PTY terminal mutex poisoned"))?;
    // Windows Job termination is forced, unlike Linux SIGTERM. Keep that fact
    // explicit in the existing receipt rather than reporting a graceful exit.
    terminal.terminate(process.terminate_grace)?;
    let status = terminal.wait(process.terminate_grace)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "ConPTY process did not exit after job termination",
        )
    })?;
    let elapsed_ms = duration_millis(process.started.elapsed());
    terminal.close()?;
    Ok(SupervisedPtyExit {
        status: ExitStatus::from_raw(status),
        termination,
        forced_kill: true,
        elapsed_ms,
    })
}
pub(super) fn exit_signal(_status: ExitStatus) -> Option<i32> {
    None
}
