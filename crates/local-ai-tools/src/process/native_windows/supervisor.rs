use super::{
    CANCEL, LOCK, OutputRecord, PROGRESS, REQUEST, RESULT, RequestRecord, Result,
    WindowsProcessError, completion_digest, digest, read, read_optional,
    validate_execution_overlay, validate_profile, verify_executable, write,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use local_ai_core::Sha256Digest;
use local_ai_host::windows_job::WindowsJob;
use local_ai_host::{filesystem::Root, private_fs};
use local_ai_store::EvidenceStore;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::{self, BufRead, BufReader, Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::Path,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    bytes: String,
    total: u64,
}

/// Run one exact prepared attempt. The private launch claim prevents duplicate
/// entry even after an uncertain crash. This does not replay command effects.
pub fn run_supervisor(path: &Path, expected: Sha256Digest) -> Result<bool> {
    if path.file_name().is_none_or(|n| n != REQUEST) {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let root = Root::open(path.parent().ok_or(WindowsProcessError::IdentityMismatch)?)?;
    let (record, observed) = read::<RequestRecord>(&root, REQUEST)?;
    if observed != expected
        || record.version != 1
        || record
            .profile
            .state_root
            .join(record.profile.chat_id.to_string())
            .join(record.attempt.to_string())
            .canonicalize()?
            != root.path()
    {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let _lock = match OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(root.path().join(LOCK))
    {
        Ok(lock) => lock,
        Err(e) if e.raw_os_error() == Some(32) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let mut claim = match root.create_private_child("launch.claim", false) {
        Ok(file) => file,
        Err(local_ai_host::filesystem::OpenError::Io(e))
            if e.kind() == io::ErrorKind::AlreadyExists =>
        {
            return Ok(false);
        }
        Err(e) => return Err(e.into()),
    };
    claim.write_all(expected.to_string().as_bytes())?;
    claim.sync_all()?;
    private_fs::sync_directory(root.path())?;
    validate_profile(&record.profile)?;
    let _supervisor = verify_executable(&record.profile.supervisor)?;
    if std::env::current_exe()?.canonicalize()? != record.profile.supervisor.path.canonicalize()? {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    record
        .process
        .validate(record.profile.maximum_timeout_ms)
        .map_err(WindowsProcessError::Invalid)?;
    let output = match execute(&root, &record, expected) {
        Ok(value) => value,
        Err(error) => {
            json!({"host":"windows","error":error.to_string(),"error_code":"native_windows_supervisor",
            "operation_may_have_started":true,"recovery":"Command effects were not replayed. Inspect retained progress and project state."})
        }
    };
    let finished_at_ms = publication_time_ms()?;
    let output_sha256 = digest(&output)?;
    write(
        &root,
        RESULT,
        &OutputRecord {
            request_sha256: expected,
            output_sha256,
            output,
            finished_at_ms: Some(finished_at_ms),
            completion_sha256: Some(completion_digest(expected, output_sha256, finished_at_ms)?),
        },
        false,
    )?;
    Ok(true)
}

fn execute(root: &Root, record: &RequestRecord, request_sha256: Sha256Digest) -> Result<Value> {
    if cancellation(root, request_sha256)? {
        return Ok(
            json!({"host":"windows","termination":"cancelled","operation_started":false,"exit_code":null}),
        );
    }
    let _worker = verify_executable(&record.profile.worker)?;
    // Revalidate the retained controller proof immediately before deriving the
    // execution directory. The ordinary base profile is never rewritten.
    let execution_workspace = validate_execution_overlay(record)?;
    let _workspace = record
        .profile
        .workspace_root
        .as_deref()
        .map(Root::open)
        .transpose()?;
    let execution_base = execution_workspace
        .as_ref()
        .map(Root::path)
        .or(record.profile.workspace_root.as_deref());
    let execution_cwd = match execution_base {
        Some(base) => Some(super::project_working_directory(base, &record.process.working_directory)?),
        None if record.process.working_directory == "." => None,
        None => return Err(WindowsProcessError::Invalid("A project-relative working directory requires the selected project root".into())),
    };
    let execution_directory = execution_cwd.as_ref().map(Root::path);
    let shell = super::selected_shell(&record.profile, record.process.shell)?;
    let _shell = verify_executable(shell)?;
    let mut project_grant=super::project_access::ProjectAccessLease::acquire(record,execution_directory,request_sha256)?;
    let mut command = Command::new(&record.profile.worker.path);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let (mut child, job) = if let Some(grant)=&project_grant {WindowsJob::spawn_named(&mut command,grant.job_name())?}else{WindowsJob::spawn(&mut command)?};
    let mut payload = serde_json::to_value(&record.process)?;
    payload["mode"] = serde_json::to_value(record.profile.mode)?;
    payload["chat"] = json!(record.profile.chat_id.to_string().replace('-', ""));
    if let Some(directory) = execution_directory {
        payload["execution_directory"] = json!(local_ai_host::shell_path(directory)?);
    }
    if let Some(grant)=&project_grant {
        if record.process.shell==super::super::WindowsShell::Powershell {
            payload["execution_directory"]=json!(grant.execution_directory()?);
        }
    }
    if let Some(grant)=&project_grant {payload["project_access_verified"]=json!(true);payload["container_id"]=json!(grant.container_id());}
    let payload = ascii_json(&payload)?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| WindowsProcessError::Invalid("Native adapter stdin unavailable".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| WindowsProcessError::Invalid("Native adapter stdout unavailable".into()))?;
    let (input_sender, input_receiver) = mpsc::sync_channel(1);
    let writer = thread::spawn(move || {
        let result = input.write_all(&payload).and_then(|()| input.flush());
        let _ = input_sender.send((input, result));
    });
    let (sender, receiver) = mpsc::sync_channel(4);
    let reader = thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut bytes = Vec::new();
            let read = reader.by_ref().take(131_073).read_until(b'\n', &mut bytes);
            let value = match read {
                Ok(0) => Err("Native adapter exited without another receipt".to_owned()),
                Ok(_) if bytes.len() > 131_072 => {
                    Err("Native adapter receipt exceeds 128KiB".into())
                }
                Ok(_) => serde_json::from_slice::<Value>(&bytes)
                    .map_err(|_| "Native adapter returned invalid JSON".to_owned()),
                Err(e) => Err(e.to_string()),
            };
            let terminal = value.is_err();
            if sender.send(value).is_err() || terminal {
                break;
            }
        }
    });
    let evidence = EvidenceStore::open(&record.profile.evidence_root)?;
    let started = Instant::now();
    let outer = Duration::from_millis(record.process.timeout_ms.saturating_add(15_000));
    let mut input = None;
    let mut cancellation_started = None;
    let mut output = None;
    let mut progress_recording_error = None;
    let mut last_grant_refresh=Instant::now();
    let result = (|| -> Result<()> {
        loop {
            if last_grant_refresh.elapsed()>=Duration::from_secs(5) {
                if let Some(grant)=&mut project_grant {grant.refresh()?;}
                last_grant_refresh=Instant::now();
            }
            if input.is_none() && cancellation_started.is_none() {
                match input_receiver.try_recv() {
                    Ok((handle, Ok(()))) => input = Some(handle),
                    Ok((_, Err(error))) => return Err(error.into()),
                    Err(mpsc::TryRecvError::Empty) => {}
                    Err(mpsc::TryRecvError::Disconnected) => {
                        return Err(WindowsProcessError::Invalid(
                            "Native adapter request was not delivered".into(),
                        ));
                    }
                }
            }
            if cancellation_started.is_none()
                && (cancellation(root, request_sha256)? || started.elapsed() >= outer)
            {
                drop(input.take());
                cancellation_started = Some(Instant::now());
            }
            if cancellation_started.is_some_and(|t| t.elapsed() >= Duration::from_secs(5)) {
                return Err(WindowsProcessError::Invalid("Native adapter did not settle after cancellation; its exact process tree was stopped".into()));
            }
            match receiver.recv_timeout(Duration::from_millis(20)) {
                Ok(Ok(value)) => {
                    if let Some(progress) = value.get("progress") {
                        let value = normalize(progress.clone(), &evidence)?;
                        publish_progress(
                            root,
                            &OutputRecord {
                                request_sha256,
                                output_sha256: digest(&value)?,
                                output: value,
                                finished_at_ms: None,
                                completion_sha256: None,
                            },
                            &mut progress_recording_error,
                        )?;
                    } else {
                        if value.get("error").is_none()
                            && value["program_path"].as_str().is_none_or(|p| {
                                Path::new(p).canonicalize().ok() != shell.path.canonicalize().ok()
                            })
                        {
                            return Err(WindowsProcessError::IdentityMismatch);
                        }
                        let mut value = normalize(value, &evidence)?;
                        if value.get("error").is_none() {
                            value["program_sha256"] = json!(shell.sha256);
                            if let Some(sha) = record.draft_overlay_sha256 {
                                value["draft_overlay_sha256"] = json!(sha);
                                value["execution_workspace_root"] =
                                    json!(record.execution_workspace_root);
                            }
                        }
                        if let Some(error) = &progress_recording_error {
                            value["progress_recording_error"] = json!(error);
                        }
                        output = Some(value);
                        return Ok(());
                    }
                }
                Ok(Err(error)) => return Err(WindowsProcessError::Invalid(error)),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(WindowsProcessError::Invalid(
                        "Native adapter output closed".into(),
                    ));
                }
            }
        }
    })();
    drop(input);
    // Confirm exact job cleanup before reporting a terminal result or error.
    let cleanup = job.terminate(Duration::from_secs(5));
    let _ = child.wait();
    drop(receiver);
    drop(input_receiver);
    writer
        .join()
        .map_err(|_| WindowsProcessError::Invalid("Native input thread failed".into()))?;
    reader
        .join()
        .map_err(|_| WindowsProcessError::Invalid("Native output thread failed".into()))?;
    cleanup?;
    if let Some(grant)=project_grant {grant.finish()?;}
    result?;
    output
        .ok_or_else(|| WindowsProcessError::Invalid("Native command has no output receipt".into()))
}

/// Progress is an observational snapshot, not the command's terminal result.
/// A Windows reader (or indexer) can temporarily deny replacement of this
/// mutable file. Keep executing the exact command and publish its final result
/// rather than terminating it because an optional UI snapshot could not move.
/// Evidence normalization above and the final RESULT publication stay strict.
fn publish_progress(
    root: &Root,
    value: &OutputRecord,
    recording_error: &mut Option<String>,
) -> Result<()> {
    if recording_error.is_some() {
        return Ok(());
    }
    match write(root, PROGRESS, value, true) {
        Ok(()) => Ok(()),
        Err(WindowsProcessError::Io(error)) => {
            *recording_error = Some(format!("live progress journal publication: {error}"));
            Ok(())
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod progress_publication_tests {
    use super::*;

    #[test]
    fn locked_progress_is_reported_without_losing_the_terminal_result() {
        let temp = tempfile::tempdir().unwrap();
        private_fs::restrict(temp.path()).unwrap();
        let root = Root::open(temp.path()).unwrap();
        let request_sha256 = Sha256Digest::hash(b"one exact command");
        let record = OutputRecord {
            request_sha256,
            output_sha256: digest(&json!({"stdout":"ready"})).unwrap(),
            output: json!({"stdout":"ready"}),
            finished_at_ms: None,
            completion_sha256: None,
        };
        write(&root, PROGRESS, &record, false).unwrap();
        let original = std::fs::read(root.path().join(PROGRESS)).unwrap();
        // Real Windows sharing conflict: keep the old snapshot readable but
        // deny deletion/rename while the command produces its next snapshot.
        let lock = OpenOptions::new()
            .read(true)
            .share_mode(1 | 2)
            .open(root.path().join(PROGRESS))
            .unwrap();
        let mut error = None;
        publish_progress(&root, &record, &mut error).unwrap();
        assert!(error.as_deref().unwrap().starts_with("live progress journal publication:"));
        assert_eq!(std::fs::read(root.path().join(PROGRESS)).unwrap(), original);
        drop(lock);
        // No retries or command replay. The separate immutable result can be
        // published even though progress remains at its last valid snapshot.
        write(&root, RESULT, &record, false).unwrap();
        let (terminal, _) = read::<OutputRecord>(&root, RESULT).unwrap();
        assert_eq!(terminal.output["stdout"], "ready");
        publish_progress(&root, &record, &mut error).unwrap();
        assert_eq!(std::fs::read(root.path().join(PROGRESS)).unwrap(), original);
    }
}

fn cancellation(root: &Root, request_sha256: Sha256Digest) -> Result<bool> {
    if let Some((value, _)) = read_optional::<Value>(root, CANCEL)? {
        if value["request_sha256"] != json!(request_sha256) {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        return Ok(true);
    }
    Ok(false)
}

fn ascii_json(value: &Value) -> Result<Vec<u8>> {
    let serialized = serde_json::to_string(value)?;
    let mut output = String::with_capacity(serialized.len() + 1);
    for c in serialized.chars() {
        if c.is_ascii() {
            output.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                use std::fmt::Write;
                write!(output, "\\u{unit:04x}").expect("String formatting");
            }
        }
    }
    output.push('\n');
    Ok(output.into_bytes())
}

fn normalize(mut value: Value, evidence: &EvidenceStore) -> Result<Value> {
    if value.get("error").is_some() {
        return Ok(value);
    }
    let codepage = value["codepage"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| {
            WindowsProcessError::Invalid("Native adapter omitted its output codepage".into())
        })?;
    for stream in ["stdout", "stderr"] {
        let capture: Capture = serde_json::from_value(value[stream].clone())?;
        if capture.bytes.len() > 12_000 {
            return Err(WindowsProcessError::Invalid(
                "Native output capture exceeds its bound".into(),
            ));
        }
        let bytes = STANDARD
            .decode(capture.bytes)
            .map_err(|_| WindowsProcessError::Invalid("Invalid native capture encoding".into()))?;
        if bytes.len() > 8192 || u64::try_from(bytes.len()).unwrap_or(u64::MAX) > capture.total {
            return Err(WindowsProcessError::Invalid(
                "Native capture byte counts do not match".into(),
            ));
        }
        let receipt = evidence.put_bytes(&bytes)?;
        value[stream] = serde_json::to_value(super::super::ProcessStreamOutput {
            head_text: local_ai_host::windows_text::decode(&bytes, codepage)?,
            tail_text: String::new(),
            total_bytes: capture.total,
            retained_bytes: receipt.bytes,
            truncated: receipt.bytes < capture.total,
            retained_sha256: receipt.sha256,
            retained_evidence_sha256: receipt.sha256,
        })?;
    }
    Ok(value)
}

fn publication_time_ms() -> Result<i64> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| {
        WindowsProcessError::Invalid("Native result publication clock predates epoch".into())
    })?;
    i64::try_from(elapsed.as_millis()).map_err(|_| {
        WindowsProcessError::Invalid("Native result publication clock overflow".into())
    })
}
