use local_ai_core::{ActionAttemptId, EventId, Sha256Digest, TerminalSessionId};
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use local_ai_store::EvidenceStore;
use local_ai_tools::{
    DurableTerminalCommandKind, DurableTerminalOutcome, DurableTerminalReceipt,
    DurableTerminalStartRequest, DurableTerminalState, DurableTerminalSupervisorProfile,
    LinuxDurableTerminalManager, PinnedExecutable, ProcessRunRequest, ProcessSandboxProfile,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, File};
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const EXPECTED_CANDIDATE_SOURCE_SHA256: &str =
    "5ea8e9eb95c993edd9815e058e32197fab4f7a2de08b4608d879629d26508286";
const EXPECTED_SUPERVISOR_SHA256: &str =
    "537e0689059f94338fda320df29490cf067c159bf3fc4c0fc906276c41894714";
const EXPECTED_SANDBOX_SHA256: &str =
    "eab92fcbaffdbd2dc1daf624a79fc35af2060efd8c9fa1b09d57788b61245b11";

#[allow(clippy::too_many_lines)] // Keep the independent lifecycle linear and auditable.
pub(super) fn main() -> Result<(), Box<dyn Error>> {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    let [root, candidate_source, supervisor, sandbox] = arguments.as_slice() else {
        return Err("usage: local-ai-terminal-independent-verifier NEW_ROOT CANDIDATE_SOURCE SUPERVISOR SANDBOX".into());
    };
    let root = PathBuf::from(root);
    let candidate_source = PathBuf::from(candidate_source).canonicalize()?;
    let supervisor = PathBuf::from(supervisor).canonicalize()?;
    let sandbox = PathBuf::from(sandbox).canonicalize()?;
    require_digest(&candidate_source, EXPECTED_CANDIDATE_SOURCE_SHA256)?;
    require_digest(&supervisor, EXPECTED_SUPERVISOR_SHA256)?;
    require_digest(&sandbox, EXPECTED_SANDBOX_SHA256)?;
    if !root.is_absolute() || root.exists() {
        return Err("verifier root must be a new absolute path".into());
    }
    private_directory(&root)?;
    let workspace = root.join("workspace");
    let state = root.join("state");
    let evidence_root = root.join("evidence");
    private_directory(&workspace)?;
    private_directory(&state)?;
    private_directory(&evidence_root)?;
    let evidence = EvidenceStore::open(&evidence_root)?;
    let profile = DurableTerminalSupervisorProfile {
        version: 1,
        systemd_run: executable("systemd-run", Path::new("/usr/bin/systemd-run"))?,
        systemctl: executable("systemctl", Path::new("/usr/bin/systemctl"))?,
        supervisor: executable("local-ai-terminal-supervisor", &supervisor)?,
        state_root: state.canonicalize()?,
        evidence_root: evidence_root.canonicalize()?,
        process_profile: process_profile(&workspace, &sandbox)?,
        control_environment: control_environment()?,
        control_timeout_ms: 5_000,
        stop_timeout_ms: 500,
        maximum_outer_runtime_ms: 50_000,
        maximum_input_bytes: 4 * 1024,
    };

    let interactive_id = TerminalSessionId::new();
    let cancel_id = TerminalSessionId::new();
    let _cleanup = UnitCleanup(vec![unit_name(interactive_id), unit_name(cancel_id)]);
    let manager = LinuxDurableTerminalManager::new(profile.clone())?;
    let request = DurableTerminalStartRequest {
        terminal_session_id: interactive_id,
        action_attempt_id: ActionAttemptId::new(),
        process: ProcessRunRequest {
            program: "bash".into(),
            arguments: vec![
                "-c".into(),
                concat!(
                    "printf 'READY\\n'; IFS= read -r first; ",
                    "printf 'FIRST=%s\\n' \"$first\" > independent.txt; ",
                    "IFS= read -r second; printf 'SECOND=%s\\n' \"$second\" >> independent.txt; ",
                    "stty size > independent-size.txt; printf 'VERIFIED\\n'"
                )
                .into(),
            ],
            working_directory: None,
            environment: BTreeMap::new(),
            timeout_ms: 15_000,
        },
        rows: 24,
        columns: 80,
    };
    manager.prepare(&request, now_ms())?;
    manager.launch(interactive_id, now_ms())?;
    let ready = await_output(&manager, interactive_id, "READY")?;
    let ready_projection = ready
        .projection
        .as_ref()
        .ok_or("missing ready projection")?;
    let broker_pid = ready_projection.broker_process_id;
    let target_pid = ready_projection.target_process_id;
    let invocation_id = ready.unit.invocation_id.clone();
    let control_group = ready.unit.control_group.clone();
    if ready.unit.main_pid != broker_pid
        || ready.unit.restart_count != 0
        || cgroup_pids(&control_group)?.len() < 2
    {
        return Err("initial exact-unit identity did not verify".into());
    }
    let command_id = EventId::new();
    let requested_at_ms = now_ms();
    let command = DurableTerminalCommandKind::Write {
        input: "independent-alpha".into(),
        submit: true,
    };
    let published =
        manager.prepare_command(interactive_id, command_id, command.clone(), requested_at_ms)?;
    drop(manager);
    let restarted = LinuxDurableTerminalManager::new(profile.clone())?;
    let replay = restarted.command(interactive_id, command_id, command, requested_at_ms)?;
    let replay_projection = replay
        .projection
        .as_ref()
        .ok_or("missing replay projection")?;
    if replay_projection.applied_sequence < 1
        || replay_projection.broker_process_id != broker_pid
        || replay_projection.target_process_id != target_pid
        || replay.unit.invocation_id != invocation_id
        || replay.unit.control_group != control_group
        || replay.unit.restart_count != 0
    {
        return Err("controller reconstruction changed exact terminal identity".into());
    }
    restarted.command(
        interactive_id,
        EventId::new(),
        DurableTerminalCommandKind::Resize {
            rows: 37,
            columns: 111,
        },
        now_ms(),
    )?;
    restarted.command(
        interactive_id,
        EventId::new(),
        DurableTerminalCommandKind::Write {
            input: "independent-omega".into(),
            submit: true,
        },
        now_ms(),
    )?;
    let completed = await_terminal(&restarted, interactive_id)?;
    let result = completed.result.as_ref().ok_or("missing terminal result")?;
    let DurableTerminalOutcome::Terminal(exit) = &result.outcome else {
        return Err("terminal produced failure outcome".into());
    };
    if completed.state != DurableTerminalState::Completed
        || completed.unit.invocation_id != invocation_id
        || completed.unit.restart_count != 0
        || exit.exit_code != Some(0)
        || exit.applied_sequence != 3
        || (exit.rows, exit.columns) != (37, 111)
    {
        return Err("terminal completion identity did not verify".into());
    }
    let output = evidence.read_verified(
        exit.output.retained_evidence_sha256,
        exit.output.retained_bytes,
        64 * 1024,
    )?;
    if !String::from_utf8_lossy(&output).contains("VERIFIED")
        || fs::read_to_string(workspace.join("independent.txt"))?
            != "FIRST=independent-alpha\nSECOND=independent-omega\n"
        || fs::read_to_string(workspace.join("independent-size.txt"))? != "37 111\n"
    {
        return Err("independent terminal artifacts differ".into());
    }
    let released = restarted.release(interactive_id, now_ms())?;
    require_released(&released, &control_group)?;

    let cancel_request = DurableTerminalStartRequest {
        terminal_session_id: cancel_id,
        action_attempt_id: ActionAttemptId::new(),
        process: ProcessRunRequest {
            program: "bash".into(),
            arguments: vec!["-c".into(), "trap '' TERM; sleep 30 & wait".into()],
            working_directory: None,
            environment: BTreeMap::new(),
            timeout_ms: 35_000,
        },
        rows: 24,
        columns: 80,
    };
    restarted.prepare(&cancel_request, now_ms())?;
    let running = restarted.launch(cancel_id, now_ms())?;
    let cancelled_group = running.unit.control_group.clone();
    let cancelled = restarted.command(
        cancel_id,
        EventId::new(),
        DurableTerminalCommandKind::Cancel,
        now_ms(),
    )?;
    if cancelled.state != DurableTerminalState::Cancelled {
        return Err("cancel command did not settle as cancelled".into());
    }
    let cancelled_release = restarted.release(cancel_id, now_ms())?;
    require_released(&cancelled_release, &cancelled_group)?;

    let receipt = json!({
        "version": 1,
        "classification": "verified",
        "candidate_source_sha256": EXPECTED_CANDIDATE_SOURCE_SHA256,
        "supervisor_sha256": EXPECTED_SUPERVISOR_SHA256,
        "sandbox_sha256": EXPECTED_SANDBOX_SHA256,
        "verifier_sha256": Sha256Digest::hash(&fs::read(std::env::current_exe()?)?),
        "configuration_sha256": restarted.configuration_sha256(),
        "interactive_session_id": interactive_id,
        "cancel_session_id": cancel_id,
        "invocation_id": invocation_id,
        "broker_process_id": broker_pid,
        "target_process_id": target_pid,
        "command_sha256": published.integrity_sha256,
        "output_evidence_sha256": exit.output.retained_evidence_sha256,
        "checks": {
            "manager_reconstructed": true,
            "same_invocation": true,
            "restart_count_zero": true,
            "exact_replay_no_duplicate": true,
            "resize_after_restart": true,
            "output_evidence_verified": true,
            "workspace_artifacts_verified": true,
            "cancel_result_verified": true,
            "both_cgroups_empty": true
        }
    });
    let receipt_path = root.join("independent-verification.json");
    let mut file = File::create(&receipt_path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(&serde_json::to_vec_pretty(&receipt)?)?;
    file.sync_all()?;
    println!("{}", serde_json::to_string(&receipt)?);
    Ok(())
}

fn unit_name(id: TerminalSessionId) -> String {
    format!("local-ai-terminal-{id}.service")
}

fn require_digest(path: &Path, expected: &str) -> Result<(), Box<dyn Error>> {
    let observed = Sha256Digest::hash(&fs::read(path)?).to_string();
    if observed != expected {
        return Err(format!("identity changed for {}: {observed}", path.display()).into());
    }
    Ok(())
}

fn executable(name: &str, path: &Path) -> Result<PinnedExecutable, Box<dyn Error>> {
    let path = path.canonicalize()?;
    Ok(PinnedExecutable {
        name: name.into(),
        sha256: Sha256Digest::hash(&fs::read(&path)?),
        path,
    })
}

fn private_directory(path: &Path) -> Result<(), Box<dyn Error>> {
    fs::create_dir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn process_profile(
    workspace: &Path,
    sandbox: &Path,
) -> Result<ProcessSandboxProfile, Box<dyn Error>> {
    let mut root_symlinks = BTreeMap::new();
    for path in ["/bin", "/sbin", "/lib", "/lib64"] {
        let destination = PathBuf::from(path);
        if let Ok(target) = fs::read_link(&destination) {
            root_symlinks.insert(destination, target);
        }
    }
    Ok(ProcessSandboxProfile {
        version: 1,
        bubblewrap: executable("bubblewrap", Path::new("/usr/bin/bwrap"))?,
        sandbox_helper: executable("local-ai-sandbox", sandbox)?,
        programs: BTreeMap::from([(
            "bash".into(),
            executable("bash", Path::new("/usr/bin/bash"))?,
        )]),
        pinned_runtime_trees: Vec::new(),
        workspace_root: workspace.canonicalize()?,
        read_only_roots: vec![
            "/usr".into(),
            "/etc/ld.so.cache".into(),
            "/proc".into(),
            "/dev/null".into(),
            "/dev/urandom".into(),
        ],
        additional_writable_roots: Vec::new(),
        root_symlinks,
        fixed_environment: BTreeMap::from([
            ("HOME".into(), "/tmp/home".into()),
            ("LC_ALL".into(), "C".into()),
            ("PATH".into(), "/usr/bin".into()),
            ("TMPDIR".into(), "/tmp".into()),
        ]),
        landlock_abi: LandlockAbi::V4,
        seccomp_profile: SeccompProfile::InferenceOfflineV1,
        maximum_timeout_ms: 40_000,
        terminate_grace_ms: 200,
        maximum_stdout_bytes: 64 * 1024,
        maximum_stderr_bytes: 64 * 1024,
    })
}

fn control_environment() -> Result<BTreeMap<String, String>, Box<dyn Error>> {
    let mut values =
        BTreeMap::from([("XDG_RUNTIME_DIR".into(), std::env::var("XDG_RUNTIME_DIR")?)]);
    if let Ok(value) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
        values.insert("DBUS_SESSION_BUS_ADDRESS".into(), value);
    }
    Ok(values)
}

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("time fits")
}

fn await_output(
    manager: &LinuxDurableTerminalManager,
    id: TerminalSessionId,
    needle: &str,
) -> Result<DurableTerminalReceipt, Box<dyn Error>> {
    for _ in 0..400 {
        let receipt = manager.reconcile(id, now_ms())?;
        if receipt.projection.as_ref().is_some_and(|projection| {
            projection.output.head_text.contains(needle)
                || projection.output.tail_text.contains(needle)
        }) {
            return Ok(receipt);
        }
        thread::sleep(Duration::from_millis(25));
    }
    Err("expected terminal output was not observed".into())
}

fn await_terminal(
    manager: &LinuxDurableTerminalManager,
    id: TerminalSessionId,
) -> Result<DurableTerminalReceipt, Box<dyn Error>> {
    for _ in 0..400 {
        let receipt = manager.reconcile(id, now_ms())?;
        if receipt.result.is_some() {
            return Ok(receipt);
        }
        thread::sleep(Duration::from_millis(25));
    }
    Err("terminal result was not observed".into())
}

fn cgroup_pids(control_group: &str) -> Result<Vec<u32>, Box<dyn Error>> {
    if control_group.is_empty() {
        return Ok(Vec::new());
    }
    let path = Path::new("/sys/fs/cgroup")
        .join(control_group.trim_start_matches('/'))
        .join("cgroup.procs");
    match fs::read_to_string(path) {
        Ok(value) => Ok(value
            .lines()
            .map(str::parse)
            .collect::<Result<Vec<_>, _>>()?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

fn require_released(
    receipt: &DurableTerminalReceipt,
    control_group: &str,
) -> Result<(), Box<dyn Error>> {
    if matches!(
        receipt.unit.active_state.as_str(),
        "active" | "activating" | "reloading"
    ) || !cgroup_pids(control_group)?.is_empty()
    {
        return Err("released terminal retained an active unit or cgroup process".into());
    }
    Ok(())
}

struct UnitCleanup(Vec<String>);

impl Drop for UnitCleanup {
    fn drop(&mut self) {
        for unit in &self.0 {
            let _ = Command::new("/usr/bin/systemctl")
                .args(["--user", "stop", unit])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = Command::new("/usr/bin/systemctl")
                .args(["--user", "reset-failed", unit])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}
