use super::{PlaywrightProcessConfig, PlaywrightProcessEngineError};
#[cfg(windows)]
use std::io;
use std::{
    process::{Child, Command, Stdio},
    time::Duration,
};

#[cfg(unix)]
mod unix {
    use super::*;
    use rustix::process::{Pid, Signal, kill_process_group};
    use std::{os::unix::process::CommandExt, process::Output, thread, time::Instant};
    pub(in crate::playwright_process) type ProcessScope = Pid;
    pub(in crate::playwright_process) fn spawn_adapter(
        config: &PlaywrightProcessConfig,
        scope: &str,
    ) -> Result<(Child, ProcessScope), PlaywrightProcessEngineError> {
        ensure_scope_inactive(config, scope)?;
        let child = guarded_adapter_command(config, scope).spawn()?;
        let group = Pid::from_child(&child);
        Ok((child, group))
    }
    pub(in crate::playwright_process) fn stop_scope(
        config: &PlaywrightProcessConfig,
        scope: &str,
        group: &ProcessScope,
    ) -> bool {
        if ensure_scope_inactive(config, scope).is_ok() {
            return true;
        }
        let _ = kill_process_group(*group, Signal::KILL);
        ensure_scope_inactive(config, scope).is_ok()
    }
    fn guarded_adapter_command(config: &PlaywrightProcessConfig, scope_unit: &str) -> Command {
        let mut command = Command::new(&config.setpriv_executable);
        command
            .arg("--pdeathsig=KILL")
            .arg(&config.systemd_run_executable)
            .args(["--user", "--scope", "--collect", "--quiet"])
            .arg(format!("--unit={scope_unit}"))
            .arg("--property=KillMode=control-group")
            .arg("--property=SendSIGKILL=yes")
            .arg(format!(
                "--property=TimeoutStopSec={}ms",
                config.scope_control_timeout_ms
            ))
            .arg("--")
            .arg(&config.python_executable)
            .args(crate::ISOLATED_JSON_PYTHON_FLAGS)
            .arg(&config.adapter_script)
            .arg("--browser-executable")
            .arg(&config.browser_executable)
            .arg("--download-root")
            .arg(&config.download_staging_root)
            .current_dir(&config.runtime_state_root)
            .env_clear()
            .env("HOME", &config.runtime_state_root)
            .env("LANG", "C.UTF-8")
            .env("LC_ALL", "C.UTF-8")
            .env("PATH", "/usr/bin:/bin")
            .env("TZ", "UTC")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        for (name, value) in &config.control_environment {
            command.env(name, value);
        }
        command
    }

    fn control_command(
        config: &PlaywrightProcessConfig,
        arguments: &[&str],
    ) -> Result<Output, PlaywrightProcessEngineError> {
        let mut command = Command::new(&config.systemctl_executable);
        command
            .args(["--user", "--no-ask-password"])
            .args(arguments)
            .env_clear()
            .env("LANG", "C.UTF-8")
            .env("LC_ALL", "C.UTF-8")
            .env("PATH", "/usr/bin:/bin")
            .env("TZ", "UTC")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (name, value) in &config.control_environment {
            command.env(name, value);
        }
        let mut child = command.spawn()?;
        let deadline = Instant::now() + Duration::from_millis(config.scope_control_timeout_ms);
        loop {
            if child.try_wait()?.is_some() {
                return Ok(child.wait_with_output()?);
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(PlaywrightProcessEngineError::ScopeControl(
                    "systemctl exceeded its configured deadline".into(),
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn scope_state(
        config: &PlaywrightProcessConfig,
        scope_unit: &str,
    ) -> Result<(&'static str, String), PlaywrightProcessEngineError> {
        let output = control_command(
            config,
            &[
                "show",
                scope_unit,
                "--property=LoadState",
                "--property=ActiveState",
                "--value",
            ],
        )?;
        if !output.status.success() {
            return Err(PlaywrightProcessEngineError::ScopeControl(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        let text = String::from_utf8(output.stdout).map_err(|error| {
            PlaywrightProcessEngineError::ScopeControl(format!(
                "systemctl returned non-UTF-8 state: {error}"
            ))
        })?;
        let mut lines = text.lines();
        let load = lines.next().unwrap_or_default();
        let active = lines.next().unwrap_or_default().to_owned();
        if lines.next().is_some() || !matches!(load, "loaded" | "not-found") || active.is_empty() {
            return Err(PlaywrightProcessEngineError::ScopeControl(format!(
                "systemctl returned an invalid scope state: {text:?}"
            )));
        }
        Ok((
            if load == "loaded" {
                "loaded"
            } else {
                "not-found"
            },
            active,
        ))
    }

    fn ensure_scope_inactive(
        config: &PlaywrightProcessConfig,
        scope_unit: &str,
    ) -> Result<(), PlaywrightProcessEngineError> {
        let (load, active) = scope_state(config, scope_unit)?;
        if load == "not-found" || active == "inactive" {
            return Ok(());
        }
        let stopped = control_command(config, &["stop", scope_unit])?;
        if !stopped.status.success() {
            let (_, current) = scope_state(config, scope_unit)?;
            if current == "inactive" {
                return Ok(());
            }
            return Err(PlaywrightProcessEngineError::ScopeControl(
                String::from_utf8_lossy(&stopped.stderr).trim().to_owned(),
            ));
        }
        let deadline = Instant::now() + Duration::from_millis(config.scope_control_timeout_ms);
        loop {
            let (current_load, current_active) = scope_state(config, scope_unit)?;
            if current_load == "not-found" || current_active == "inactive" {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(PlaywrightProcessEngineError::ScopeControl(format!(
                    "scope {scope_unit} remained {current_active} after stop"
                )));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}
#[cfg(unix)]
pub(super) use unix::{ProcessScope, spawn_adapter, stop_scope};

#[cfg(windows)]
pub(super) type ProcessScope = local_ai_host::windows_job::WindowsJob;
#[cfg(any(windows, test))]
#[path="temp_path.rs"]
mod temp_path;

#[cfg(windows)]
pub(super) fn spawn_adapter(
    config: &PlaywrightProcessConfig,
    _scope: &str,
) -> Result<(Child, ProcessScope), PlaywrightProcessEngineError> {
    let child_temp = temp_path::for_child(&config.runtime_state_root)?;
    let mut command = Command::new(&config.python_executable);
    command
        .args(crate::ISOLATED_JSON_PYTHON_FLAGS)
        .arg(&config.adapter_script)
        .arg("--browser-executable")
        .arg(&config.browser_executable)
        .arg("--download-root")
        .arg(&config.download_staging_root)
        .current_dir(&config.runtime_state_root)
        .env_clear()
        .env("HOME", &config.runtime_state_root)
        .env("USERPROFILE", &config.runtime_state_root)
        .env("TEMP", &child_temp)
        .env("TMP", &child_temp)
        .env("PYTHONIOENCODING", "utf-8")
        .env("TZ", "UTC")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Windows/Python/Chromium require the native system DLL and font location.
    // Forward only this OS-owned path, never arbitrary inherited environment.
    let system_root = std::env::var_os("SystemRoot")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Windows SystemRoot is missing"))?;
    command
        .env("SystemRoot", &system_root)
        .env("WINDIR", system_root);
    for (name, value) in &config.control_environment {
        command.env(name, value);
    }
    Ok(ProcessScope::spawn(&mut command)?)
}
#[cfg(windows)]
pub(super) fn stop_scope(
    config: &PlaywrightProcessConfig,
    _scope: &str,
    scope: &ProcessScope,
) -> bool {
    scope
        .terminate(Duration::from_millis(config.scope_control_timeout_ms))
        .is_ok()
}
