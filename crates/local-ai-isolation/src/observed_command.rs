use crate::{
    BoundedChild, BoundedCommandReceipt, BoundedCommandSpec, CGROUP_SCOPE_POLICY_VERSION,
    CgroupScopePolicy, EffectiveCgroupReceipt, ProcessExecutionReceipt, SandboxPolicy,
    SeccompProfile, systemd_scope_command_with_runtime_max, verify_process_cgroup,
    verify_process_execution,
};
use local_ai_core::Sha256Digest;
use serde::Serialize;
use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::time::Duration;

/// Trusted observation of an isolated candidate command. Candidate stdout is
/// data inside this receipt and never shares the judge's result channel.
#[derive(Debug, Serialize)]
pub struct ObservedCommandReceipt {
    pub schema: &'static str,
    pub policy: SandboxPolicy,
    pub policy_sha256: Sha256Digest,
    pub sandbox_sha256: Sha256Digest,
    pub program_sha256: Sha256Digest,
    pub cgroup: EffectiveCgroupReceipt,
    pub execution: ProcessExecutionReceipt,
    pub command: BoundedCommandReceipt,
}

/// Execute a single-process offline candidate using the existing attested
/// sandbox, cgroup and bounded-capture boundaries. This is called by a trusted
/// evaluator, not by candidate code. The policy directory is never writable
/// from the candidate.
///
/// # Errors
/// Returns an error on invalid policy, unavailable enforcement, launch,
/// attestation or cleanup failure. There is no unsandboxed fallback.
pub fn observe_isolated_command(
    policy: &SandboxPolicy,
    sandbox: &Path,
    timeout: Duration,
) -> Result<ObservedCommandReceipt, Box<dyn Error>> {
    if policy.seccomp_profile != SeccompProfile::CandidateVerifierOfflineV1
        || timeout.is_zero()
        || timeout > Duration::from_mins(3)
    {
        return Err("observation requires offline single-process policy and bounded time".into());
    }
    let sandbox = sandbox.canonicalize()?;
    let program_sha256 = Sha256Digest::hash(&fs::read(&policy.program)?);
    let sandbox_sha256 = Sha256Digest::hash(&fs::read(&sandbox)?);
    let temporary = tempfile::Builder::new()
        .prefix("local-ai-observe-")
        .tempdir()?;
    let root = temporary.path().canonicalize()?;
    if policy.read_write.iter().any(|path| root.starts_with(path)) {
        return Err("candidate cannot write the observer's policy directory".into());
    }
    let mut gated = policy.clone();
    gated.program.clone_from(&sandbox);
    gated.arguments = [
        vec![
            "readiness-gate".into(),
            policy.program.to_string_lossy().into_owned(),
        ],
        policy.arguments.clone(),
    ]
    .concat();
    if !gated.read_only.contains(&sandbox) {
        gated.read_only.push(sandbox.clone());
    }
    let policy_bytes = serde_json::to_vec(&gated)?;
    crate::parse_policy(&policy_bytes)?;
    let policy_path = root.join("policy.json");
    fs::write(&policy_path, &policy_bytes)?;
    let cgroup_policy = CgroupScopePolicy {
        version: CGROUP_SCOPE_POLICY_VERSION,
        unit_name: format!(
            "local-ai-observe-{}-{}.scope",
            std::process::id(),
            local_ai_core::ActionId::new()
        ),
        memory_high_bytes: 512 * 1024 * 1024,
        memory_max_bytes: 1024 * 1024 * 1024,
        memory_swap_max_bytes: 0,
        tasks_max: 16,
        cpu_weight: None,
    };
    let scoped = systemd_scope_command_with_runtime_max(
        Path::new("/usr/bin/systemd-run"),
        &cgroup_policy,
        timeout.as_secs().max(1) + 15,
        &sandbox,
        &[OsString::from("exec"), policy_path.into_os_string()],
    )?;
    let mut environment = BTreeMap::new();
    for name in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
        environment.insert(
            OsString::from(name),
            std::env::var_os(name).ok_or("missing user systemd environment")?,
        );
    }
    let mut child = BoundedChild::spawn(&BoundedCommandSpec {
        program: scoped.program,
        arguments: scoped.arguments,
        environment,
        current_directory: root,
        timeout,
        terminate_grace: Duration::from_secs(1),
        readiness_timeout: Duration::from_secs(10),
        readiness_prefix: Some(b"LOCAL_AI_SANDBOX_READY\n".to_vec()),
        max_stdout_bytes: 1024 * 1024,
        max_stderr_bytes: 1024 * 1024,
    })?;
    child.wait_for_readiness()?;
    let cgroup = verify_process_cgroup(&cgroup_policy, child.process_id())?;
    let execution =
        verify_process_execution(&gated, child.process_id(), cgroup.process_start_time_ticks)?;
    child.release(b"GO\n")?;
    let command = child.wait(&mut || false)?;
    temporary.close()?;
    Ok(ObservedCommandReceipt {
        schema: "local-ai.observed-isolated-command.v1",
        policy: gated,
        policy_sha256: Sha256Digest::hash(&policy_bytes),
        sandbox_sha256,
        program_sha256,
        cgroup,
        execution,
        command,
    })
}
