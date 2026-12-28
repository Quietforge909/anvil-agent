use local_ai_isolation::{BoundedChild, BoundedCommandSpec};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::Result;
use super::types::{Active, Finished, Outcome, ServiceExit};

const PROPERTIES: &str = "Id,LoadState,ActiveState,SubState,Description,Transient,InvocationID,Result,ExecMainCode,ExecMainStatus,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic,CPUUsageNSec,MemoryPeak,ControlGroup,RuntimeMaxUSec,TimeoutStopUSec,KillMode,Restart";

fn management(program: &str, arguments: Vec<OsString>) -> Result<(bool, String, String)> {
    let environment = ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"]
        .into_iter()
        .filter_map(|key| std::env::var_os(key).map(|value| (key.into(), value)))
        .chain([(OsString::from("LC_ALL"), OsString::from("C"))])
        .collect();
    let receipt = BoundedChild::spawn(&BoundedCommandSpec {
        program: PathBuf::from(program),
        arguments,
        environment,
        current_directory: PathBuf::from("/"),
        timeout: Duration::from_secs(10),
        terminate_grace: Duration::from_secs(1),
        readiness_timeout: Duration::from_secs(1),
        readiness_prefix: None,
        max_stdout_bytes: 64 * 1024,
        max_stderr_bytes: 64 * 1024,
    })?
    .wait(&mut || false)?;
    if receipt.stdout.truncated || receipt.stderr.truncated {
        return Err("systemd management response exceeded capture bound".into());
    }
    Ok((
        receipt.passed(),
        String::from_utf8(receipt.stdout.retained_bytes())?,
        String::from_utf8(receipt.stderr.retained_bytes())?,
    ))
}

pub fn encode_path(path: &Path) -> String {
    use std::fmt::Write as _;
    let mut result = String::new();
    for byte in path.as_os_str().as_bytes() {
        write!(result, "{byte:02x}").expect("write to string");
    }
    result
}

pub fn decode_path(encoded: &OsStr) -> Result<PathBuf> {
    let encoded = encoded.to_str().ok_or("invalid encoded dispatch path")?;
    if encoded.len() > 32_768
        || !encoded.len().is_multiple_of(2)
        || !encoded.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("invalid encoded dispatch path".into());
    }
    let bytes = (0..encoded.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&encoded[i..i + 2], 16))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(PathBuf::from(OsString::from_vec(bytes)))
}

pub fn launch(active: &Active, executable: &Path, root: &Path, seconds: u64) -> Result<()> {
    let executable_text = executable.to_str().ok_or("runner path is not UTF-8")?;
    // v249 lacks --expand-environment=no. Arbitrary task arguments travel in
    // dispatch.json and are exec'd directly; systemd sees only these safe args.
    if !executable_text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
    {
        return Err("place the runner executable at a simple absolute path".into());
    }
    let mut args: Vec<OsString> = [
        "--user",
        "--no-ask-password",
        "--quiet",
        "--service-type=exec",
        "--property=Restart=no",
        "--property=KillMode=control-group",
        "--property=SendSIGKILL=yes",
        "--property=TimeoutStopSec=3",
        "--property=TimeoutStartSec=10",
        "--property=StandardInput=null",
        "--property=CPUAccounting=yes",
        "--property=MemoryAccounting=yes",
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    args.extend([
        format!("--unit={}", active.unit).into(),
        format!("--description={}", active.description).into(),
        format!("--property=RuntimeMaxSec={seconds}").into(),
        format!(
            "--property=ExecStopPost={executable_text} __settled {}",
            encode_path(root)
        )
        .into(),
    ]);
    for (property, file) in [
        ("StandardOutput", "stdout.log"),
        ("StandardError", "stderr.log"),
    ] {
        let path = root.join(file);
        let path = path
            .to_str()
            .ok_or("log path is not UTF-8")?
            .replace('%', "%%");
        args.push(format!("--property={property}=append:{path}").into());
    }
    args.extend([
        executable.as_os_str().to_owned(),
        "__execute".into(),
        encode_path(&root.join("dispatch.json")).into(),
    ]);
    let (success, _, error) = management("/usr/bin/systemd-run", args)?;
    if !success {
        return Err(format!("service launch failed: {error}").into());
    }
    Ok(())
}

pub fn inspect(active: &Active) -> Result<BTreeMap<String, String>> {
    let (success, output, error) = management(
        "/usr/bin/systemctl",
        vec![
            "--user".into(),
            "--no-ask-password".into(),
            "show".into(),
            "--no-pager".into(),
            format!("--property={PROPERTIES}").into(),
            "--".into(),
            active.unit.clone().into(),
        ],
    )?;
    let properties: BTreeMap<_, _> = output
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    if properties
        .get("LoadState")
        .is_some_and(|v| v == "not-found")
    {
        return Ok(properties);
    }
    if !success {
        return Err(format!("cannot inspect owned service: {error}").into());
    }
    if properties.get("Id") != Some(&active.unit)
        || properties.get("Description") != Some(&active.description)
        || properties.get("Transient").is_none_or(|v| v != "yes")
        || active
            .invocation_id
            .as_ref()
            .is_some_and(|id| properties.get("InvocationID") != Some(id))
    {
        return Err("service identity differs; no unrelated service was stopped".into());
    }
    Ok(properties)
}

pub fn terminal(
    active: &Active,
    root: &Path,
    mut properties: BTreeMap<String, String>,
) -> Result<Option<Finished>> {
    let exit_path = root.join("terminal.json");
    if exit_path.exists() {
        let exit: ServiceExit = super::store::read(&exit_path)?;
        if exit.active.unit != active.unit
            || exit.active.description != active.description
            || exit.active.started_at_ms != active.started_at_ms
            || active
                .invocation_id
                .as_ref()
                .is_some_and(|id| id != &exit.invocation_id)
        {
            return Err("terminal service receipt identity differs".into());
        }
        let status = exit.exit_status.parse::<i32>().ok();
        let outcome = if exit.service_result == "timeout" {
            Outcome::TimedOut
        } else if exit.service_result == "success"
            && exit.exit_code == "exited"
            && status == Some(0)
        {
            Outcome::Completed
        } else {
            Outcome::Failed
        };
        let mut result = Finished::simple(
            outcome,
            format!("systemd result: {}", exit.service_result),
            Some(active.clone()),
        )?;
        result.ended_at_ms = exit.settled_at_ms;
        result.exit_code = if exit.exit_code == "exited" {
            status
        } else {
            None
        };
        result.exit_signal = if exit.exit_code == "exited" {
            None
        } else {
            properties
                .get("ExecMainStatus")
                .and_then(|value| value.parse::<i32>().ok())
        };
        properties.extend([
            ("SERVICE_RESULT".into(), exit.service_result),
            ("EXIT_CODE".into(), exit.exit_code),
            ("EXIT_STATUS".into(), exit.exit_status),
            ("InvocationID".into(), exit.invocation_id),
        ]);
        result.unit_properties = properties;
        return Ok(Some(result));
    }
    let value = |key| properties.get(key).map_or("", String::as_str);
    if value("LoadState") == "not-found" {
        return Ok(Some(Finished::simple(
            Outcome::Interrupted,
            "owned service absent on recovery; attempt retained without replay".into(),
            Some(active.clone()),
        )?));
    }
    if !matches!(value("ActiveState"), "inactive" | "failed") && value("SubState") != "exited" {
        return Ok(None);
    }
    let code = value("ExecMainCode").parse::<i32>().ok();
    let status = value("ExecMainStatus").parse::<i32>().ok();
    let mut result = Finished::simple(
        Outcome::InfrastructureError,
        format!(
            "service ended without durable terminal receipt; systemd result: {}",
            value("Result")
        ),
        Some(active.clone()),
    )?;
    result.exit_code = (code == Some(1)).then_some(status).flatten();
    result.exit_signal = matches!(code, Some(2 | 3)).then_some(status).flatten();
    result.unit_properties = properties;
    Ok(Some(result))
}

pub fn cleanup(active: &Active) -> Result<()> {
    let before = inspect(active)?;
    if before.get("LoadState").is_some_and(|v| v == "not-found") {
        return Ok(());
    }
    let (success, _, error) = management(
        "/usr/bin/systemctl",
        vec![
            "--user".into(),
            "--no-ask-password".into(),
            "stop".into(),
            "--".into(),
            active.unit.clone().into(),
        ],
    )?;
    if !success {
        return Err(format!("owned service cleanup failed: {error}").into());
    }
    let after = inspect(active)?;
    if after.get("LoadState").is_some_and(|v| v == "not-found") {
        return Ok(());
    }
    if after
        .get("ActiveState")
        .is_none_or(|v| !matches!(v.as_str(), "inactive" | "failed"))
    {
        return Err("owned service is not stopped after cleanup".into());
    }
    // Retain the terminal observation first; reset only this exact failed unit.
    let (success, _, error) = management(
        "/usr/bin/systemctl",
        vec![
            "--user".into(),
            "--no-ask-password".into(),
            "reset-failed".into(),
            "--".into(),
            active.unit.clone().into(),
        ],
    )?;
    if !success
        && inspect(active)?
            .get("LoadState")
            .is_none_or(|v| v != "not-found")
    {
        return Err(format!("owned service reset failed: {error}").into());
    }
    Ok(())
}
