use super::{
    LinuxProcessRunner, PinnedExecutable, ProcessRunOutput, ProcessRunRequest,
    ProcessSandboxProfile, verify_pinned_executable,
};
use local_ai_core::{ActionAttemptId, JobId, Sha256Digest};
use local_ai_isolation::{BoundedChild, BoundedCommandSpec, BoundedCommandTermination};
use local_ai_store::EvidenceStore;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;
use thiserror::Error;

const PROFILE_VERSION: u32 = 1;
const RECORD_VERSION: u32 = 1;
const MAXIMUM_CONTROL_TIMEOUT_MS: u64 = 60_000;
const MAXIMUM_OUTER_RUNTIME_MS: u64 = local_ai_core::process_timeout::MAX_PROCESS_SUPERVISOR_MS;
const MAXIMUM_RECORD_BYTES: u64 = 8 * 1024 * 1024;
const MAXIMUM_CONTROL_OUTPUT_BYTES: usize = 64 * 1024;
const REQUEST_FILE: &str = "request.json";
const RESULT_FILE: &str = "result.json";
const CANCEL_FILE: &str = "cancel.json";
const LIVE_STDOUT_FILE: &str = "stdout.live.log";
const LIVE_STDERR_FILE: &str = "stderr.live.log";
const BOOT_ID_FILE: &str = "/proc/sys/kernel/random/boot_id";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableProcessSupervisorProfile {
    pub version: u32,
    pub systemd_run: PinnedExecutable,
    pub systemctl: PinnedExecutable,
    pub supervisor: PinnedExecutable,
    pub state_root: PathBuf,
    pub evidence_root: PathBuf,
    pub process_profile: ProcessSandboxProfile,
    pub control_environment: BTreeMap<String, String>,
    pub control_timeout_ms: u64,
    pub stop_timeout_ms: u64,
    pub supervisor_startup_timeout_ms: u64,
    pub maximum_outer_runtime_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableProcessStartRequest {
    pub job_id: JobId,
    pub action_attempt_id: ActionAttemptId,
    pub process: ProcessRunRequest,
    /// Optional controller-owned materialized workspace. It must be an exact
    /// canonical child of a pre-authorized additional writable root and is
    /// never accepted from model-facing process arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_workspace_root: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DurableProcessState {
    Prepared,
    Running,
    CancellationRequested,
    Finished,
    Failed,
    Cancelled,
    TimedOut,
    Quarantined,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableUnitObservation {
    pub unit_name: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub service_result: String,
    pub main_pid: u32,
    pub control_group: String,
    pub exec_main_code: String,
    pub exec_main_status: i32,
    pub invocation_id: String,
    pub restart_count: u64,
    pub observed_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableProcessReceipt {
    pub version: u32,
    pub job_id: JobId,
    pub action_attempt_id: ActionAttemptId,
    pub request_sha256: Sha256Digest,
    pub configuration_sha256: Sha256Digest,
    pub unit_name: String,
    pub state: DurableProcessState,
    pub prepared_at_ms: i64,
    pub observed_at_ms: i64,
    pub unit: DurableUnitObservation,
    pub result: Option<DurableSupervisorResult>,
    pub cancel_requested: bool,
}

/// Observes a missing local job after reboot; its command outcome is unknown.
/// This is not a completion receipt and grants no authority to replay a launch.
#[derive(Clone, Debug, Serialize)]
pub struct DurableProcessRebootAbsence {
    pub job_id: JobId,
    pub action_attempt_id: ActionAttemptId,
    pub request_sha256: Sha256Digest,
    pub configuration_sha256: Sha256Digest,
    pub prepared_boot_id: String,
    pub observed_boot_id: String,
    pub observed_at_ms: i64,
    pub unit: DurableUnitObservation,
}

/// Read-only proof that an exact retained job no longer has a live local unit.
/// A missing supervisor result remains unknown; this never authorizes replay.
#[derive(Clone, Debug, Serialize)]
pub struct DurableProcessInactiveObservation {
    pub job_id: JobId,
    pub action_attempt_id: ActionAttemptId,
    pub request_sha256: Sha256Digest,
    pub retained_configuration_sha256: Sha256Digest,
    pub current_configuration_sha256: Sha256Digest,
    pub observed_at_ms: i64,
    pub unit: DurableUnitObservation,
    pub result: Option<DurableSupervisorResult>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum DurableSupervisorOutcome {
    Process(Box<ProcessRunOutput>),
    Failure(DurableSupervisorFailure),
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableSupervisorFailure {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableSupervisorResult {
    pub version: u32,
    pub job_id: JobId,
    pub action_attempt_id: ActionAttemptId,
    pub request_sha256: Sha256Digest,
    pub started_at_ms: i64,
    pub finished_at_ms: i64,
    pub outcome: DurableSupervisorOutcome,
    pub integrity_sha256: Sha256Digest,
}

/// A finished supervisor result, loaded without starting or rerunning a process.
#[derive(Clone, Debug)]
pub struct RetainedProcessCompletion {
    pub request: ProcessRunRequest,
    pub workspace_root: PathBuf,
    pub evidence_root: PathBuf,
    pub result: DurableSupervisorResult,
}

/// Read a hash-bound terminal receipt for one exact interrupted action.
pub fn retained_process_completion(
    state_root: &Path,
    attempt_id: ActionAttemptId,
) -> Result<Option<RetainedProcessCompletion>, DurableProcessError> {
    let directory = state_root.join(attempt_id.to_string());
    let request_path = directory.join(REQUEST_FILE);
    if !request_path.exists() {
        return Ok(None);
    }
    let envelope = load_envelope(&request_path)?;
    let Some(result) = load_result_optional(&directory.join(RESULT_FILE))? else {
        return Ok(None);
    };
    if envelope.action_attempt_id != attempt_id
        || envelope.job_id.as_uuid() != attempt_id.as_uuid()
        || result.action_attempt_id != attempt_id
        || result.job_id != envelope.job_id
        || result.request_sha256 != envelope.integrity_sha256
        || result.finished_at_ms < result.started_at_ms
    {
        return Err(DurableProcessError::IntegrityMismatch);
    }
    Ok(Some(RetainedProcessCompletion {
        request: envelope.process,
        workspace_root: envelope.process_profile.workspace_root,
        evidence_root: envelope.evidence_root,
        result,
    }))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DurableProcessEnvelope {
    version: u32,
    job_id: JobId,
    action_attempt_id: ActionAttemptId,
    unit_name: String,
    prepared_at_ms: i64,
    prepared_boot_id: String,
    configuration_sha256: Sha256Digest,
    supervisor_path: PathBuf,
    supervisor_sha256: Sha256Digest,
    evidence_root: PathBuf,
    process_profile: ProcessSandboxProfile,
    process: ProcessRunRequest,
    integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CancellationIntent {
    version: u32,
    job_id: JobId,
    request_sha256: Sha256Digest,
    requested_at_ms: i64,
    integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug)]
struct ControlOutput {
    passed: bool,
    stdout: Vec<u8>,
}

#[derive(Clone)]
pub struct LinuxDurableProcessManager {
    profile: DurableProcessSupervisorProfile,
    configuration_sha256: Sha256Digest,
    process_configuration_sha256: Sha256Digest,
    process_isolation_profile_sha256: Sha256Digest,
    boot_id: String,
}

impl LinuxDurableProcessManager {
    /// Create a restart-adoptable process manager backed by exact transient
    /// user-systemd service identities.
    ///
    /// # Errors
    ///
    /// Rejects changed executable identities, unsafe state roots, profiles
    /// that expose supervisor state to a sandbox write grant, unbounded
    /// settings, and malformed control environments.
    pub fn new(mut profile: DurableProcessSupervisorProfile) -> Result<Self, DurableProcessError> {
        let (process_configuration_sha256, process_isolation_profile_sha256) =
            normalize_and_validate_profile(&mut profile)?;
        let configuration_sha256 = Sha256Digest::hash(&serde_json::to_vec(&profile)?);
        let boot_id = read_boot_id()?;
        let manager=Self {
            profile,
            configuration_sha256,
            process_configuration_sha256,
            process_isolation_profile_sha256,
            boot_id,
        };
        manager.restore_progress_observers();
        Ok(manager)
    }

    #[must_use]
    pub const fn configuration_sha256(&self) -> Sha256Digest {
        self.configuration_sha256
    }

    /// Return the exact normalized inner process-runner configuration. This is
    /// distinct from the outer systemd/supervisor configuration and lets a
    /// synchronous tool pin the command sandbox it actually executes.
    #[must_use]
    pub const fn process_configuration_sha256(&self) -> Sha256Digest {
        self.process_configuration_sha256
    }

    #[must_use]
    pub const fn isolation_profile_sha256(&self) -> Sha256Digest {
        self.process_isolation_profile_sha256
    }

    #[must_use]
    pub fn profile(&self) -> &DurableProcessSupervisorProfile {
        &self.profile
    }

    /// Persist exact launch intent without starting an external process.
    ///
    /// # Errors
    ///
    /// Rejects invalid identity/time, a changed replay, unsafe state paths,
    /// and durable I/O failures. The exact bounded per-request environment is
    /// retained as part of the immutable launch intent and is validated again
    /// by the inner process runner before execution.
    pub fn prepare(
        &self,
        request: &DurableProcessStartRequest,
        prepared_at_ms: i64,
    ) -> Result<DurableProcessReceipt, DurableProcessError> {
        validate_start_request(request, prepared_at_ms, &self.profile)?;
        let envelope = build_envelope(
            request,
            prepared_at_ms,
            &self.boot_id,
            self.configuration_sha256,
            &self.profile,
        )?;
        let directory = self.job_directory(request.job_id);
        match fs::create_dir(&directory) {
            Ok(()) => {
                fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
                sync_directory(&self.profile.state_root)?;
                atomic_write_once(
                    &directory.join(REQUEST_FILE),
                    &serde_json::to_vec(&envelope)?,
                )?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                validate_job_directory(&directory)?;
                match load_envelope(&directory.join(REQUEST_FILE)) {
                    Ok(stored) if stored == envelope => {}
                    Ok(_) => return Err(DurableProcessError::ChangedReplay),
                    Err(DurableProcessError::UnknownJob) => atomic_write_once(
                        &directory.join(REQUEST_FILE),
                        &serde_json::to_vec(&envelope)?,
                    )?,
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error.into()),
        }
        self.reconcile(request.job_id, prepared_at_ms)
    }

    /// Launch the exact prepared service, or adopt the already-running or
    /// terminal service after a controller restart.
    ///
    /// # Errors
    ///
    /// Rejects unknown/corrupt intent, changed executable identities, a
    /// cross-boot ambiguous launch, or an external launch that remains
    /// unidentifiable after exact-unit reconciliation.
    pub fn launch(
        &self,
        job_id: JobId,
        observed_at_ms: i64,
    ) -> Result<DurableProcessReceipt, DurableProcessError> {
        let prior = self.reconcile(job_id, observed_at_ms)?;
        if prior.state != DurableProcessState::Prepared {
            self.watch_progress(job_id);
            return Ok(prior);
        }
        let envelope = self.envelope(job_id)?;
        if envelope.prepared_boot_id != self.boot_id {
            return Err(DurableProcessError::CrossBootAmbiguity);
        }
        verify_pinned_executable(&self.profile.supervisor)?;
        let request_path = self.job_directory(job_id).join(REQUEST_FILE);
        let outer_runtime = envelope
            .process
            .timeout_ms
            .saturating_add(self.profile.process_profile.terminate_grace_ms)
            .saturating_add(self.profile.supervisor_startup_timeout_ms)
            .min(self.profile.maximum_outer_runtime_ms);
        let arguments = vec![
            OsString::from("--user"),
            OsString::from("--no-ask-password"),
            OsString::from("--quiet"),
            OsString::from("--no-block"),
            OsString::from("--service-type=exec"),
            OsString::from("--remain-after-exit"),
            OsString::from(format!("--unit={}", envelope.unit_name)),
            OsString::from("--property=KillMode=control-group"),
            OsString::from("--property=SendSIGKILL=yes"),
            OsString::from("--property=Restart=no"),
            OsString::from("--property=UMask=0077"),
            OsString::from("--property=StandardOutput=null"),
            OsString::from("--property=StandardError=null"),
            OsString::from(format!(
                "--property=TimeoutStopSec={}ms",
                self.profile.stop_timeout_ms
            )),
            OsString::from(format!("--property=RuntimeMaxSec={outer_runtime}ms")),
            envelope.supervisor_path.as_os_str().to_owned(),
            OsString::from("--request"),
            request_path.as_os_str().to_owned(),
            OsString::from("--sha256"),
            OsString::from(envelope.integrity_sha256.to_string()),
        ];
        let launch = self.run_control(&self.profile.systemd_run, arguments)?;
        let reconciled = self.reconcile(job_id, observed_at_ms)?;
        if reconciled.state == DurableProcessState::Prepared {
            return Err(if launch.passed {
                DurableProcessError::UnidentifiableLaunch
            } else {
                DurableProcessError::ControlCommandFailed("systemd-run")
            });
        }
        self.watch_progress(job_id);
        Ok(reconciled)
    }

    /// Observe one exact service and its immutable supervisor result.
    ///
    /// # Errors
    ///
    /// Rejects unknown/corrupt state, malformed systemd output, changed
    /// evidence, and cross-boot ambiguity without a terminal result.
    pub fn reconcile(
        &self,
        job_id: JobId,
        observed_at_ms: i64,
    ) -> Result<DurableProcessReceipt, DurableProcessError> {
        validate_identity_and_time(job_id, observed_at_ms)?;
        let envelope = self.envelope(job_id)?;
        if envelope.configuration_sha256 != self.configuration_sha256 {
            return Err(DurableProcessError::ConfigurationChanged);
        }
        let directory = self.job_directory(job_id);
        // Observe the unit before loading its result. The supervisor durably
        // publishes `result.json` before it exits, so an exited unit must be
        // paired with the result read that follows that observation. Reading
        // the result first can race a finishing supervisor and falsely combine
        // a pre-publication `None` with a post-exit unit state.
        let unit = self.observe_unit(&envelope.unit_name, observed_at_ms)?;
        let result = load_result_optional(&directory.join(RESULT_FILE))?;
        if let Some(value) = &result
            && (value.job_id != job_id
                || value.action_attempt_id != envelope.action_attempt_id
                || value.request_sha256 != envelope.integrity_sha256)
        {
            return Err(DurableProcessError::IntegrityMismatch);
        }
        let cancel_requested = match load_cancellation_optional(&directory.join(CANCEL_FILE))? {
            Some(intent)
                if intent.job_id == job_id
                    && intent.request_sha256 == envelope.integrity_sha256 =>
            {
                true
            }
            Some(_) => return Err(DurableProcessError::IntegrityMismatch),
            None => false,
        };
        let state = classify_state(
            &unit,
            result.as_ref(),
            cancel_requested,
            envelope.prepared_boot_id == self.boot_id,
        );
        if state == DurableProcessState::Quarantined && unit.load_state == "not-found" {
            return Err(DurableProcessError::CrossBootAmbiguity);
        }
        Ok(DurableProcessReceipt {
            version: RECORD_VERSION,
            job_id,
            action_attempt_id: envelope.action_attempt_id,
            request_sha256: envelope.integrity_sha256,
            configuration_sha256: self.configuration_sha256,
            unit_name: envelope.unit_name,
            state,
            prepared_at_ms: envelope.prepared_at_ms,
            observed_at_ms,
            unit,
            result,
            cancel_requested,
        })
    }

    /// Observe a stopped retained unit after a profile upgrade. Launch, cancel,
    /// adoption and ordinary reconciliation keep their strict configuration
    /// checks. This only reads the original hash-bound request/result and the
    /// exact systemd unit, and cannot turn a missing result into success.
    pub fn observe_inactive_retained_job(
        &self, job_id: JobId, observed_at_ms: i64,
    ) -> Result<Option<DurableProcessInactiveObservation>, DurableProcessError> {
        validate_identity_and_time(job_id, observed_at_ms)?;
        let envelope = self.envelope(job_id)?;
        if envelope.job_id != job_id || envelope.unit_name != unit_name(job_id)
            || envelope.evidence_root != self.profile.evidence_root
            || envelope.process_profile.workspace_root != self.profile.process_profile.workspace_root
            || observed_at_ms < envelope.prepared_at_ms
        {
            return Err(DurableProcessError::IntegrityMismatch);
        }
        let unit = self.observe_unit(&envelope.unit_name, observed_at_ms)?;
        let result = load_result_optional(&self.job_directory(job_id).join(RESULT_FILE))?;
        if let Some(value) = &result
            && (value.job_id != job_id || value.action_attempt_id != envelope.action_attempt_id
                || value.request_sha256 != envelope.integrity_sha256)
        {
            return Err(DurableProcessError::IntegrityMismatch);
        }
        if !inactive_retained_unit_observed(&unit, result.is_some()) {
            return Ok(None);
        }
        Ok(Some(DurableProcessInactiveObservation {
            job_id, action_attempt_id: envelope.action_attempt_id,
            request_sha256: envelope.integrity_sha256,
            retained_configuration_sha256: envelope.configuration_sha256,
            current_configuration_sha256: self.configuration_sha256,
            observed_at_ms, unit, result,
        }))
    }

    /// Observe an exact job unit missing on a different boot, without claiming
    /// that the command succeeded, failed, or never ran. Retained results take
    /// precedence. The original request and strict launch/reconcile guards stay
    /// intact; a successor may continue other work without adopting this job.
    pub fn observe_reboot_absence(
        &self, job_id: JobId, observed_at_ms: i64,
    ) -> Result<Option<DurableProcessRebootAbsence>, DurableProcessError> {
        validate_identity_and_time(job_id, observed_at_ms)?;
        let envelope = self.envelope(job_id)?;
        if envelope.configuration_sha256 != self.configuration_sha256 {
            return Err(DurableProcessError::ConfigurationChanged);
        }
        if envelope.prepared_boot_id == self.boot_id || observed_at_ms < envelope.prepared_at_ms {
            return Ok(None);
        }
        let unit = self.observe_unit(&envelope.unit_name, observed_at_ms)?;
        let result = load_result_optional(&self.job_directory(job_id).join(RESULT_FILE))?;
        if !reboot_absence_observed(&envelope.prepared_boot_id, &self.boot_id, &unit, result.as_ref()) {
            return Ok(None);
        }
        Ok(Some(DurableProcessRebootAbsence {
            job_id, action_attempt_id: envelope.action_attempt_id,
            request_sha256: envelope.integrity_sha256,
            configuration_sha256: self.configuration_sha256,
            prepared_boot_id: envelope.prepared_boot_id,
            observed_boot_id: self.boot_id.clone(), observed_at_ms, unit,
        }))
    }

    /// Prove that an interrupted controller never durably prepared or launched
    /// the stable job. The request record is checked both before and after the
    /// exact systemd-unit observation to close a concurrent-publication race.
    ///
    /// # Errors
    ///
    /// Rejects an existing request/result/cancel record, any identifiable unit,
    /// unsafe state, invalid identity/time, or changed control output.
    pub fn prove_unlaunched(
        &self,
        job_id: JobId,
        observed_at_ms: i64,
    ) -> Result<DurableUnitObservation, DurableProcessError> {
        validate_identity_and_time(job_id, observed_at_ms)?;
        let directory = self.job_directory(job_id);
        match fs::symlink_metadata(&directory) {
            Ok(_) => validate_job_directory(&directory)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let records_absent = || -> Result<bool, DurableProcessError> {
            for name in [REQUEST_FILE, RESULT_FILE, CANCEL_FILE] {
                match fs::symlink_metadata(directory.join(name)) {
                    Ok(_) => return Ok(false),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(true)
        };
        if !records_absent()? {
            return Err(DurableProcessError::UnidentifiableLaunch);
        }
        let unit = self.observe_unit(&unit_name(job_id), observed_at_ms)?;
        if unit.load_state != "not-found" || !records_absent()? {
            return Err(DurableProcessError::UnidentifiableLaunch);
        }
        Ok(unit)
    }

    /// Request exact-unit cancellation and verify the resulting unit state.
    ///
    /// # Errors
    ///
    /// Rejects missing/corrupt state, a changed control identity, failed
    /// cancellation, or an external unit that remains active after the bounded
    /// stop operation.
    pub fn cancel(
        &self,
        job_id: JobId,
        requested_at_ms: i64,
    ) -> Result<DurableProcessReceipt, DurableProcessError> {
        let prior = self.reconcile(job_id, requested_at_ms)?;
        if matches!(
            prior.state,
            DurableProcessState::Finished
                | DurableProcessState::Failed
                | DurableProcessState::Cancelled
                | DurableProcessState::TimedOut
                | DurableProcessState::Quarantined
        ) {
            return Ok(prior);
        }
        let envelope = self.envelope(job_id)?;
        write_cancellation_once(
            &self.job_directory(job_id).join(CANCEL_FILE),
            CancellationIntent {
                version: RECORD_VERSION,
                job_id,
                request_sha256: envelope.integrity_sha256,
                requested_at_ms,
                integrity_sha256: Sha256Digest::from_bytes([0; 32]),
            },
        )?;
        if prior.state == DurableProcessState::Prepared {
            return self.reconcile(job_id, requested_at_ms);
        }
        // A cancellation can arrive after systemd has exec'd the supervisor
        // but before pinned-runtime verification reaches the inner runner.
        // Allow that explicitly bounded startup interval as well as the normal
        // stop grace so the supervisor can retain the established structured
        // `cancelled` process result. A wedged supervisor is still hard-stopped
        // when this combined bound expires.
        let cooperative_timeout_ms = self
            .profile
            .supervisor_startup_timeout_ms
            .saturating_add(self.profile.stop_timeout_ms);
        let cooperative_deadline = Instant::now() + Duration::from_millis(cooperative_timeout_ms);
        loop {
            let reconciled = self.reconcile(job_id, requested_at_ms)?;
            if matches!(
                reconciled.state,
                DurableProcessState::Cancelled
                    | DurableProcessState::Finished
                    | DurableProcessState::Failed
                    | DurableProcessState::TimedOut
            ) {
                return Ok(reconciled);
            }
            if Instant::now() >= cooperative_deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let stopped = self.run_control(
            &self.profile.systemctl,
            vec![
                OsString::from("--user"),
                OsString::from("--no-ask-password"),
                OsString::from("--no-pager"),
                OsString::from("stop"),
                OsString::from(&envelope.unit_name),
            ],
        )?;
        let reconciled = self.reconcile(job_id, requested_at_ms)?;
        if matches!(
            reconciled.state,
            DurableProcessState::Cancelled
                | DurableProcessState::Finished
                | DurableProcessState::Failed
                | DurableProcessState::TimedOut
        ) {
            return Ok(reconciled);
        }
        Err(if stopped.passed {
            DurableProcessError::CancellationIncomplete
        } else {
            DurableProcessError::ControlCommandFailed("systemctl stop")
        })
    }

    /// Release a terminal transient unit after its result and unit observation
    /// have been retained. Durable request/result records are not deleted.
    ///
    /// # Errors
    ///
    /// Rejects nonterminal work, changed control identities, bounded control
    /// failures, or a unit that remains active after release.
    pub fn release(
        &self,
        job_id: JobId,
        observed_at_ms: i64,
    ) -> Result<DurableProcessReceipt, DurableProcessError> {
        let prior = self.reconcile(job_id, observed_at_ms)?;
        if !matches!(
            prior.state,
            DurableProcessState::Finished
                | DurableProcessState::Failed
                | DurableProcessState::Cancelled
                | DurableProcessState::TimedOut
                | DurableProcessState::Quarantined
        ) {
            return Err(DurableProcessError::ReleaseBeforeTerminal);
        }
        if prior.unit.load_state != "not-found" {
            let stopped = self.run_control(
                &self.profile.systemctl,
                vec![
                    OsString::from("--user"),
                    OsString::from("--no-ask-password"),
                    OsString::from("--no-pager"),
                    OsString::from("stop"),
                    OsString::from(&prior.unit_name),
                ],
            )?;
            if !stopped.passed {
                return Err(DurableProcessError::ControlCommandFailed(
                    "systemctl stop terminal unit",
                ));
            }
            let _ = self.run_control(
                &self.profile.systemctl,
                vec![
                    OsString::from("--user"),
                    OsString::from("--no-ask-password"),
                    OsString::from("--no-pager"),
                    OsString::from("reset-failed"),
                    OsString::from(&prior.unit_name),
                ],
            )?;
        }
        let released = self.reconcile(job_id, observed_at_ms)?;
        if matches!(
            released.unit.active_state.as_str(),
            "active" | "activating" | "reloading"
        ) {
            return Err(DurableProcessError::ReleaseIncomplete);
        }
        Ok(released)
    }

    fn envelope(&self, job_id: JobId) -> Result<DurableProcessEnvelope, DurableProcessError> {
        if !job_id.is_v7() {
            return Err(DurableProcessError::InvalidRequest);
        }
        load_envelope(&self.job_directory(job_id).join(REQUEST_FILE))
    }

    fn job_directory(&self, job_id: JobId) -> PathBuf {
        self.profile.state_root.join(job_id.to_string())
    }

    fn observe_unit(
        &self,
        unit_name: &str,
        observed_at_ms: i64,
    ) -> Result<DurableUnitObservation, DurableProcessError> {
        let output = self.run_control(
            &self.profile.systemctl,
            vec![
                OsString::from("--user"),
                OsString::from("--no-ask-password"),
                OsString::from("--no-pager"),
                OsString::from("show"),
                OsString::from("--property=Id"),
                OsString::from("--property=LoadState"),
                OsString::from("--property=ActiveState"),
                OsString::from("--property=SubState"),
                OsString::from("--property=Result"),
                OsString::from("--property=MainPID"),
                OsString::from("--property=ControlGroup"),
                OsString::from("--property=ExecMainCode"),
                OsString::from("--property=ExecMainStatus"),
                OsString::from("--property=InvocationID"),
                OsString::from("--property=NRestarts"),
                OsString::from(unit_name),
            ],
        )?;
        parse_unit_observation(unit_name, observed_at_ms, &output.stdout)
    }

    fn run_control(
        &self,
        executable: &PinnedExecutable,
        arguments: Vec<OsString>,
    ) -> Result<ControlOutput, DurableProcessError> {
        verify_pinned_executable(executable)?;
        let spec = BoundedCommandSpec {
            program: executable.path.clone(),
            arguments,
            environment: self
                .profile
                .control_environment
                .iter()
                .map(|(key, value)| (OsString::from(key), OsString::from(value)))
                .collect(),
            current_directory: self.profile.state_root.clone(),
            timeout: Duration::from_millis(self.profile.control_timeout_ms),
            terminate_grace: Duration::from_millis(500),
            readiness_timeout: Duration::from_millis(500),
            readiness_prefix: None,
            max_stdout_bytes: MAXIMUM_CONTROL_OUTPUT_BYTES,
            max_stderr_bytes: MAXIMUM_CONTROL_OUTPUT_BYTES,
        };
        let receipt = BoundedChild::spawn(&spec)?.wait(&mut || false)?;
        if receipt.stdout.truncated || receipt.stderr.truncated {
            return Err(DurableProcessError::ControlOutputInvalid);
        }
        Ok(ControlOutput {
            passed: receipt.termination == BoundedCommandTermination::Completed
                && receipt.exit_code == Some(0)
                && receipt.exit_signal.is_none(),
            stdout: receipt.stdout.retained_bytes(),
        })
    }
}

/// Execute one immutable durable-process request inside its transient service.
///
/// The caller should exit successfully when this returns `Ok(true)` and with a
/// nonzero status when it returns `Ok(false)`. Any `Err` occurred before a
/// trustworthy terminal result could be retained.
///
/// # Errors
///
/// Rejects a changed request digest or supervisor binary, unsafe/corrupt state,
/// invalid process configuration, and result persistence failures.
pub fn run_durable_process_supervisor(
    request_path: &Path,
    expected_request_sha256: Sha256Digest,
) -> Result<bool, DurableProcessError> {
    let envelope = load_envelope(request_path)?;
    if envelope.integrity_sha256 != expected_request_sha256 {
        return Err(DurableProcessError::IntegrityMismatch);
    }
    let current_executable = fs::canonicalize(std::env::current_exe()?)?;
    if current_executable != envelope.supervisor_path {
        return Err(DurableProcessError::SupervisorIdentityChanged);
    }
    verify_pinned_executable(&PinnedExecutable {
        name: "durable-process-supervisor".into(),
        path: current_executable,
        sha256: envelope.supervisor_sha256,
    })?;
    let started_at_ms = now_ms()?;
    let directory = request_path
        .parent()
        .ok_or(DurableProcessError::InvalidStatePath)?;
    let live_output = open_live_output_files(directory).ok();
    let outcome = match (|| {
        let evidence = EvidenceStore::open(&envelope.evidence_root)?;
        let runner = LinuxProcessRunner::new(envelope.process_profile.clone(), &evidence)?;
        let cancel_path = directory.join(CANCEL_FILE);
        let mut cancellation_error = None;
        let mut cancelled = || match load_cancellation_optional(&cancel_path) {
            Ok(Some(intent))
                if intent.job_id == envelope.job_id
                    && intent.request_sha256 == envelope.integrity_sha256 =>
            {
                true
            }
            Ok(Some(_)) => {
                cancellation_error = Some(DurableProcessError::IntegrityMismatch);
                true
            }
            Ok(None) => false,
            Err(error) => {
                cancellation_error = Some(error);
                true
            }
        };
        let output = match live_output {
            Some((stdout_file, stderr_file)) => runner.run_with_live_output(
                &envelope.process,
                &mut cancelled,
                stdout_file,
                stderr_file,
            ),
            None => runner.run(&envelope.process, &mut cancelled),
        }
        .map_err(DurableProcessError::from)?;
        if let Some(error) = cancellation_error {
            return Err(error);
        }
        Ok(output)
    })() {
        Ok(output) => DurableSupervisorOutcome::Process(Box::new(output)),
        Err(error) => DurableSupervisorOutcome::Failure(DurableSupervisorFailure {
            code: error.code().into(),
            message: bounded_error_message(&error),
        }),
    };
    let succeeded = matches!(outcome, DurableSupervisorOutcome::Process(_));
    let mut result = DurableSupervisorResult {
        version: RECORD_VERSION,
        job_id: envelope.job_id,
        action_attempt_id: envelope.action_attempt_id,
        request_sha256: envelope.integrity_sha256,
        started_at_ms,
        finished_at_ms: now_ms()?,
        outcome,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    result.integrity_sha256 = digest_supervisor_result(&result)?;
    atomic_write_once(&directory.join(RESULT_FILE), &serde_json::to_vec(&result)?)?;
    if succeeded {
        let _ = fs::remove_file(directory.join(LIVE_STDOUT_FILE));
        let _ = fs::remove_file(directory.join(LIVE_STDERR_FILE));
    }
    Ok(succeeded)
}

fn open_live_output_files(directory: &Path) -> std::io::Result<(File, File)> {
    let stdout_path = directory.join(LIVE_STDOUT_FILE);
    let stderr_path = directory.join(LIVE_STDERR_FILE);
    let stdout = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stdout_path)?;
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stderr_path)
    {
        Ok(stderr) => Ok((stdout, stderr)),
        Err(error) => {
            drop(stdout);
            let _ = fs::remove_file(stdout_path);
            Err(error)
        }
    }
}

pub(super) fn validate_start_request(
    request: &DurableProcessStartRequest,
    prepared_at_ms: i64,
    profile: &DurableProcessSupervisorProfile,
) -> Result<(), DurableProcessError> {
    validate_start_request_limits(
        request,
        prepared_at_ms,
        profile.process_profile.maximum_timeout_ms,
    )
}

fn validate_start_request_limits(
    request: &DurableProcessStartRequest,
    prepared_at_ms: i64,
    maximum_timeout_ms: u64,
) -> Result<(), DurableProcessError> {
    if !request.job_id.is_v7()
        || !request.action_attempt_id.is_v7()
        || prepared_at_ms <= 0
        || request.process.timeout_ms == 0
        || request.process.timeout_ms > maximum_timeout_ms
    {
        return Err(DurableProcessError::InvalidRequest);
    }
    Ok(())
}

fn validate_identity_and_time(
    job_id: JobId,
    observed_at_ms: i64,
) -> Result<(), DurableProcessError> {
    if !job_id.is_v7() || observed_at_ms <= 0 {
        return Err(DurableProcessError::InvalidRequest);
    }
    Ok(())
}

fn normalize_and_validate_profile(
    profile: &mut DurableProcessSupervisorProfile,
) -> Result<(Sha256Digest, Sha256Digest), DurableProcessError> {
    if profile.version != PROFILE_VERSION
        || profile.control_timeout_ms == 0
        || profile.control_timeout_ms > MAXIMUM_CONTROL_TIMEOUT_MS
        || profile.stop_timeout_ms == 0
        || profile.stop_timeout_ms > MAXIMUM_CONTROL_TIMEOUT_MS
        || profile.supervisor_startup_timeout_ms == 0
        || profile.supervisor_startup_timeout_ms > MAXIMUM_CONTROL_TIMEOUT_MS
        || profile.maximum_outer_runtime_ms == 0
        || profile.maximum_outer_runtime_ms > MAXIMUM_OUTER_RUNTIME_MS
    {
        return Err(DurableProcessError::InvalidProfile);
    }
    profile.state_root = canonical_private_directory(&profile.state_root)?;
    profile.evidence_root = canonical_private_directory(&profile.evidence_root)?;
    for executable in [
        &profile.systemd_run,
        &profile.systemctl,
        &profile.supervisor,
    ] {
        let canonical = fs::canonicalize(&executable.path)?;
        if canonical != executable.path {
            return Err(DurableProcessError::InvalidProfile);
        }
        verify_pinned_executable(executable)?;
    }
    validate_control_environment(&profile.control_environment)?;
    let evidence = EvidenceStore::open(&profile.evidence_root)?;
    let process = LinuxProcessRunner::new(profile.process_profile.clone(), &evidence)?;
    let process_configuration_sha256 = process.configuration_sha256();
    let process_isolation_profile_sha256 = process.isolation_profile_sha256();
    profile.process_profile = process.profile().clone();
    let required_outer_runtime_ms = profile
        .process_profile
        .maximum_timeout_ms
        .saturating_add(profile.process_profile.terminate_grace_ms)
        .saturating_add(profile.supervisor_startup_timeout_ms);
    if profile.maximum_outer_runtime_ms < required_outer_runtime_ms {
        return Err(DurableProcessError::InvalidProfile);
    }
    for protected in [&profile.state_root, &profile.evidence_root] {
        if writable_roots(&profile.process_profile)
            .iter()
            .any(|root| paths_overlap(root, protected))
        {
            return Err(DurableProcessError::StateExposedToSandbox);
        }
    }
    Ok((
        process_configuration_sha256,
        process_isolation_profile_sha256,
    ))
}

fn validate_control_environment(
    values: &BTreeMap<String, String>,
) -> Result<(), DurableProcessError> {
    let allowed = BTreeSet::from(["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"]);
    if values.is_empty()
        || values.len() > allowed.len()
        || values.iter().any(|(key, value)| {
            !allowed.contains(key.as_str())
                || value.is_empty()
                || value.len() > 4_096
                || value.contains('\0')
        })
        || !values.contains_key("XDG_RUNTIME_DIR")
    {
        return Err(DurableProcessError::InvalidControlEnvironment);
    }
    Ok(())
}

fn build_envelope(
    request: &DurableProcessStartRequest,
    prepared_at_ms: i64,
    boot_id: &str,
    configuration_sha256: Sha256Digest,
    profile: &DurableProcessSupervisorProfile,
) -> Result<DurableProcessEnvelope, DurableProcessError> {
    let mut process_profile = profile.process_profile.clone();
    if let Some(override_root) = &request.execution_workspace_root {
        let canonical = canonical_execution_workspace_override(
            override_root,
            &profile.process_profile.additional_writable_roots,
        )?;
        process_profile.workspace_root.clone_from(&canonical);
        process_profile
            .additional_writable_roots
            .retain(|root| !canonical.starts_with(root));
        LinuxProcessRunner::new(
            process_profile.clone(),
            &EvidenceStore::open(&profile.evidence_root)?,
        )
        .map_err(DurableProcessError::from)?;
    }
    let mut envelope = DurableProcessEnvelope {
        version: RECORD_VERSION,
        job_id: request.job_id,
        action_attempt_id: request.action_attempt_id,
        unit_name: unit_name(request.job_id),
        prepared_at_ms,
        prepared_boot_id: boot_id.into(),
        configuration_sha256,
        supervisor_path: profile.supervisor.path.clone(),
        supervisor_sha256: profile.supervisor.sha256,
        evidence_root: profile.evidence_root.clone(),
        process_profile,
        process: request.process.clone(),
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    envelope.integrity_sha256 = digest_envelope(&envelope)?;
    Ok(envelope)
}

fn canonical_execution_workspace_override(
    override_root: &Path,
    authorized_parents: &[PathBuf],
) -> Result<PathBuf, DurableProcessError> {
    if !override_root.is_absolute() {
        return Err(DurableProcessError::InvalidProfile);
    }
    let canonical = override_root
        .canonicalize()
        .map_err(|_| DurableProcessError::InvalidProfile)?;
    if canonical != override_root
        || !canonical.is_dir()
        || !authorized_parents
            .iter()
            .any(|root| canonical.starts_with(root) && canonical != *root)
    {
        return Err(DurableProcessError::InvalidProfile);
    }
    Ok(canonical)
}

fn unit_name(job_id: JobId) -> String {
    format!("local-ai-job-{job_id}.service")
}

fn reboot_absence_observed(
    prepared_boot: &str, observed_boot: &str, unit: &DurableUnitObservation,
    result: Option<&DurableSupervisorResult>,
) -> bool {
    prepared_boot != observed_boot && unit.load_state == "not-found"
        && unit.main_pid == 0 && result.is_none()
}

fn inactive_retained_unit_observed(unit: &DurableUnitObservation, has_bound_result: bool) -> bool {
    // systemd can retain a completed oneshot as active/exited or collect it.
    // Those states require a verified request-bound result and no live group.
    (unit.load_state == "loaded" || (unit.load_state == "not-found" && has_bound_result))
        && unit.main_pid == 0 && unit.control_group.is_empty()
        && (matches!((unit.active_state.as_str(), unit.sub_state.as_str()),
            ("inactive", "dead") | ("failed", "failed"))
            || (has_bound_result && unit.load_state == "loaded"
                && unit.active_state == "active" && unit.sub_state == "exited"))
}

fn classify_state(
    unit: &DurableUnitObservation,
    result: Option<&DurableSupervisorResult>,
    cancel_requested: bool,
    same_boot: bool,
) -> DurableProcessState {
    if let Some(result) = result {
        return match &result.outcome {
            DurableSupervisorOutcome::Process(output) if output.termination == "timed_out" => {
                DurableProcessState::TimedOut
            }
            DurableSupervisorOutcome::Process(output) if output.termination == "cancelled" => {
                DurableProcessState::Cancelled
            }
            DurableSupervisorOutcome::Process(output)
                if output.termination == "completed"
                    && output.exit_code == Some(0)
                    && output.exit_signal.is_none() =>
            {
                DurableProcessState::Finished
            }
            DurableSupervisorOutcome::Process(_) | DurableSupervisorOutcome::Failure(_) => {
                DurableProcessState::Failed
            }
        };
    }
    if cancel_requested
        && (unit.load_state == "not-found"
            || matches!(unit.active_state.as_str(), "inactive" | "failed"))
    {
        return DurableProcessState::Cancelled;
    }
    if matches!(
        unit.active_state.as_str(),
        "active" | "activating" | "reloading"
    ) && unit.sub_state != "exited"
    {
        return if cancel_requested {
            DurableProcessState::CancellationRequested
        } else {
            DurableProcessState::Running
        };
    }
    if unit.service_result == "timeout" || unit.service_result == "watchdog" {
        return DurableProcessState::TimedOut;
    }
    if unit.load_state == "not-found" {
        return if same_boot {
            DurableProcessState::Prepared
        } else {
            DurableProcessState::Quarantined
        };
    }
    if unit.active_state == "failed" {
        DurableProcessState::Failed
    } else {
        DurableProcessState::Quarantined
    }
}

fn parse_unit_observation(
    expected_unit: &str,
    observed_at_ms: i64,
    bytes: &[u8],
) -> Result<DurableUnitObservation, DurableProcessError> {
    let text = std::str::from_utf8(bytes).map_err(|_| DurableProcessError::ControlOutputInvalid)?;
    let mut properties = BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line
            .split_once('=')
            .ok_or(DurableProcessError::ControlOutputInvalid)?;
        if properties.insert(key, value).is_some() {
            return Err(DurableProcessError::ControlOutputInvalid);
        }
    }
    let id = property(&properties, "Id")?;
    let load_state = property(&properties, "LoadState")?;
    if load_state != "not-found" && id != expected_unit {
        return Err(DurableProcessError::UnitIdentityMismatch);
    }
    let mut observation = DurableUnitObservation {
        unit_name: expected_unit.into(),
        load_state: load_state.into(),
        active_state: property(&properties, "ActiveState")?.into(),
        sub_state: property(&properties, "SubState")?.into(),
        service_result: property(&properties, "Result")?.into(),
        main_pid: property(&properties, "MainPID")?
            .parse()
            .map_err(|_| DurableProcessError::ControlOutputInvalid)?,
        control_group: property(&properties, "ControlGroup")?.into(),
        exec_main_code: property(&properties, "ExecMainCode")?.into(),
        exec_main_status: property(&properties, "ExecMainStatus")?
            .parse()
            .map_err(|_| DurableProcessError::ControlOutputInvalid)?,
        invocation_id: property(&properties, "InvocationID")?.into(),
        restart_count: property(&properties, "NRestarts")?
            .parse()
            .map_err(|_| DurableProcessError::ControlOutputInvalid)?,
        observed_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    observation.integrity_sha256 = digest_unit_observation(&observation)?;
    Ok(observation)
}

fn property<'a>(
    values: &'a BTreeMap<&str, &str>,
    key: &str,
) -> Result<&'a str, DurableProcessError> {
    values
        .get(key)
        .copied()
        .ok_or(DurableProcessError::ControlOutputInvalid)
}

fn load_envelope(path: &Path) -> Result<DurableProcessEnvelope, DurableProcessError> {
    let mut envelope: DurableProcessEnvelope = read_json(path)?;
    let stored = envelope.integrity_sha256;
    envelope.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    let computed = Sha256Digest::hash(&serde_json::to_vec(&envelope)?);
    envelope.integrity_sha256 = stored;
    if stored != computed
        || envelope.version != RECORD_VERSION
        || envelope.unit_name != unit_name(envelope.job_id)
        || !envelope.job_id.is_v7()
        || !envelope.action_attempt_id.is_v7()
    {
        return Err(DurableProcessError::IntegrityMismatch);
    }
    Ok(envelope)
}

fn load_result_optional(
    path: &Path,
) -> Result<Option<DurableSupervisorResult>, DurableProcessError> {
    let Some(mut result): Option<DurableSupervisorResult> = read_json_optional(path)? else {
        return Ok(None);
    };
    let stored = result.integrity_sha256;
    result.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    let computed = Sha256Digest::hash(&serde_json::to_vec(&result)?);
    result.integrity_sha256 = stored;
    if stored != computed || result.version != RECORD_VERSION {
        return Err(DurableProcessError::IntegrityMismatch);
    }
    Ok(Some(result))
}

fn load_cancellation_optional(
    path: &Path,
) -> Result<Option<CancellationIntent>, DurableProcessError> {
    let Some(mut intent): Option<CancellationIntent> = read_json_optional(path)? else {
        return Ok(None);
    };
    let stored = intent.integrity_sha256;
    intent.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    let computed = Sha256Digest::hash(&serde_json::to_vec(&intent)?);
    intent.integrity_sha256 = stored;
    if stored != computed || intent.version != RECORD_VERSION {
        return Err(DurableProcessError::IntegrityMismatch);
    }
    Ok(Some(intent))
}

fn write_cancellation_once(
    path: &Path,
    mut intent: CancellationIntent,
) -> Result<(), DurableProcessError> {
    intent.integrity_sha256 = digest_cancellation(&intent)?;
    if path.exists() {
        let stored =
            load_cancellation_optional(path)?.ok_or(DurableProcessError::IntegrityMismatch)?;
        if stored.job_id == intent.job_id && stored.request_sha256 == intent.request_sha256 {
            return Ok(());
        }
        return Err(DurableProcessError::ChangedReplay);
    }
    atomic_write_once(path, &serde_json::to_vec(&intent)?)
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, DurableProcessError> {
    read_json_optional(path)?.ok_or(DurableProcessError::UnknownJob)
}

fn read_json_optional<T: for<'de> Deserialize<'de>>(
    path: &Path,
) -> Result<Option<T>, DurableProcessError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAXIMUM_RECORD_BYTES
        || metadata.mode() & 0o077 != 0
    {
        return Err(DurableProcessError::InvalidStatePath);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    File::open(path)?
        .take(MAXIMUM_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAXIMUM_RECORD_BYTES {
        return Err(DurableProcessError::RecordTooLarge);
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn atomic_write_once(path: &Path, bytes: &[u8]) -> Result<(), DurableProcessError> {
    if path.exists() {
        return Err(DurableProcessError::ChangedReplay);
    }
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAXIMUM_RECORD_BYTES {
        return Err(DurableProcessError::RecordTooLarge);
    }
    let directory = path.parent().ok_or(DurableProcessError::InvalidStatePath)?;
    let mut staged = NamedTempFile::new_in(directory)?;
    staged
        .as_file_mut()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    staged.write_all(bytes)?;
    staged.as_file_mut().sync_all()?;
    staged
        .persist_noclobber(path)
        .map_err(|error| DurableProcessError::Io(error.error))?;
    sync_directory(directory)
}

fn validate_job_directory(path: &Path) -> Result<(), DurableProcessError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
        return Err(DurableProcessError::InvalidStatePath);
    }
    Ok(())
}

fn canonical_private_directory(path: &Path) -> Result<PathBuf, DurableProcessError> {
    let metadata = fs::symlink_metadata(path)?;
    let canonical = fs::canonicalize(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || canonical != path
        || metadata.mode() & 0o077 != 0
    {
        return Err(DurableProcessError::InvalidStatePath);
    }
    Ok(canonical)
}

fn sync_directory(path: &Path) -> Result<(), DurableProcessError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

fn writable_roots(profile: &ProcessSandboxProfile) -> Vec<&PathBuf> {
    std::iter::once(&profile.workspace_root)
        .chain(profile.additional_writable_roots.iter())
        .collect()
}

fn paths_overlap(first: &Path, second: &Path) -> bool {
    first.starts_with(second) || second.starts_with(first)
}

fn read_boot_id() -> Result<String, DurableProcessError> {
    let value = fs::read_to_string(BOOT_ID_FILE)?;
    let value = value.trim();
    if value.len() != 36
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        return Err(DurableProcessError::InvalidBootIdentity);
    }
    Ok(value.into())
}

fn now_ms() -> Result<i64, DurableProcessError> {
    let milliseconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DurableProcessError::InvalidClock)?
        .as_millis();
    i64::try_from(milliseconds).map_err(|_| DurableProcessError::InvalidClock)
}

fn digest_envelope(value: &DurableProcessEnvelope) -> Result<Sha256Digest, DurableProcessError> {
    let mut copy = value.clone();
    copy.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    Ok(Sha256Digest::hash(&serde_json::to_vec(&copy)?))
}

fn digest_supervisor_result(
    value: &DurableSupervisorResult,
) -> Result<Sha256Digest, DurableProcessError> {
    let mut copy = value.clone();
    copy.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    Ok(Sha256Digest::hash(&serde_json::to_vec(&copy)?))
}

fn digest_unit_observation(
    value: &DurableUnitObservation,
) -> Result<Sha256Digest, DurableProcessError> {
    let mut copy = value.clone();
    copy.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    Ok(Sha256Digest::hash(&serde_json::to_vec(&copy)?))
}

fn digest_cancellation(value: &CancellationIntent) -> Result<Sha256Digest, DurableProcessError> {
    let mut copy = value.clone();
    copy.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    Ok(Sha256Digest::hash(&serde_json::to_vec(&copy)?))
}

fn bounded_error_message(error: &DurableProcessError) -> String {
    let message = error.to_string();
    message.chars().take(2_048).collect()
}

#[derive(Debug, Error)]
pub enum DurableProcessError {
    #[error("invalid durable process supervisor profile")]
    InvalidProfile,
    #[error("invalid durable process request")]
    InvalidRequest,
    #[error("durable process state path is unsafe")]
    InvalidStatePath,
    #[error("durable supervisor state overlaps a sandbox write grant")]
    StateExposedToSandbox,
    #[error("invalid user-systemd control environment")]
    InvalidControlEnvironment,
    #[error("durable process record exceeds its bound")]
    RecordTooLarge,
    #[error("durable process identity or record digest changed")]
    IntegrityMismatch,
    #[error("durable process replay changed")]
    ChangedReplay,
    #[error("durable process job is unknown")]
    UnknownJob,
    #[error("durable process manager configuration changed")]
    ConfigurationChanged,
    #[error("durable process unit identity changed")]
    UnitIdentityMismatch,
    #[error("durable process control output is invalid")]
    ControlOutputInvalid,
    #[error("durable process control command failed: {0}")]
    ControlCommandFailed(&'static str),
    #[error("durable process launch occurred but the exact unit is unidentifiable")]
    UnidentifiableLaunch,
    #[error("durable process launch is ambiguous across a host reboot")]
    CrossBootAmbiguity,
    #[error("durable process cancellation did not stop the exact unit")]
    CancellationIncomplete,
    #[error("durable process unit cannot be released before terminal state")]
    ReleaseBeforeTerminal,
    #[error("durable process terminal unit remained active after release")]
    ReleaseIncomplete,
    #[error("durable process supervisor binary identity changed")]
    SupervisorIdentityChanged,
    #[error("host boot identity is invalid")]
    InvalidBootIdentity,
    #[error("host clock is invalid")]
    InvalidClock,
    #[error("durable process JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("durable process evidence failed: {0}")]
    Evidence(#[from] local_ai_store::EvidenceError),
    #[error("durable process runner failed: {0}")]
    Process(#[from] super::ProcessRunnerError),
    #[error("durable process control failed: {0}")]
    Control(#[from] local_ai_isolation::BoundedCommandError),
    #[error("durable process I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

impl DurableProcessError {
    pub(crate) const fn code(&self) -> &'static str {
        match self {
            Self::InvalidProfile => "invalid_profile",
            Self::InvalidRequest => "invalid_request",
            Self::InvalidStatePath => "invalid_state_path",
            Self::StateExposedToSandbox => "state_exposed_to_sandbox",
            Self::InvalidControlEnvironment => "invalid_control_environment",
            Self::RecordTooLarge => "record_too_large",
            Self::IntegrityMismatch => "integrity_mismatch",
            Self::ChangedReplay => "changed_replay",
            Self::UnknownJob => "unknown_job",
            Self::ConfigurationChanged => "configuration_changed",
            Self::UnitIdentityMismatch => "unit_identity_mismatch",
            Self::ControlOutputInvalid => "control_output_invalid",
            Self::ControlCommandFailed(_) => "control_command_failed",
            Self::UnidentifiableLaunch => "unidentifiable_launch",
            Self::CrossBootAmbiguity => "cross_boot_ambiguity",
            Self::CancellationIncomplete => "cancellation_incomplete",
            Self::ReleaseBeforeTerminal => "release_before_terminal",
            Self::ReleaseIncomplete => "release_incomplete",
            Self::SupervisorIdentityChanged => "supervisor_identity_changed",
            Self::InvalidBootIdentity => "invalid_boot_identity",
            Self::InvalidClock => "invalid_clock",
            Self::Json(_) => "json_failed",
            Self::Evidence(_) => "evidence_failed",
            Self::Process(_) => "process_failed",
            Self::Control(_) => "control_failed",
            Self::Io(_) => "io_failed",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DurableProcessError, DurableProcessStartRequest, DurableProcessState,
        DurableSupervisorFailure, DurableSupervisorOutcome, DurableSupervisorResult,
        canonical_execution_workspace_override, classify_state, parse_unit_observation,
        validate_start_request_limits,
    };
    use crate::{ProcessRunRequest, ProcessStreamOutput};
    use local_ai_core::{ActionAttemptId, JobId, Sha256Digest};
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    fn process_output(
        termination: &str,
        exit_code: Option<i32>,
        exit_signal: Option<i32>,
    ) -> super::ProcessRunOutput {
        let stream = ProcessStreamOutput {
            head_text: String::new(),
            tail_text: String::new(),
            total_bytes: 0,
            retained_bytes: 0,
            truncated: false,
            retained_sha256: Sha256Digest::hash(b"empty-stream"),
            retained_evidence_sha256: Sha256Digest::hash(b"empty-stream-evidence"),
        };
        super::ProcessRunOutput {
            program: "fixture".into(),
            program_path: PathBuf::from("/usr/bin/fixture"),
            program_sha256: Sha256Digest::hash(b"fixture-program"),
            bubblewrap_sha256: Sha256Digest::hash(b"fixture-bubblewrap"),
            sandbox_helper_sha256: Sha256Digest::hash(b"fixture-sandbox"),
            isolation_profile_sha256: Sha256Digest::hash(b"fixture-isolation"),
            draft_overlay_sha256: None,
            working_directory: PathBuf::from("/workspace"),
            elapsed_ms: 1,
            termination: termination.into(),
            exit_code,
            exit_signal,
            forced_kill: false,
            process_group_kill_delivered: false,
            process_group_kill_error: None,
            stdout: stream.clone(),
            stderr: stream,
        }
    }

    fn supervisor_process_result(
        termination: &str,
        exit_code: Option<i32>,
        exit_signal: Option<i32>,
    ) -> DurableSupervisorResult {
        DurableSupervisorResult {
            version: 1,
            job_id: JobId::new(),
            action_attempt_id: ActionAttemptId::new(),
            request_sha256: Sha256Digest::hash(b"request"),
            started_at_ms: 1,
            finished_at_ms: 2,
            outcome: DurableSupervisorOutcome::Process(Box::new(process_output(
                termination,
                exit_code,
                exit_signal,
            ))),
            integrity_sha256: Sha256Digest::hash(b"result"),
        }
    }

    fn unit(load: &str, active: &str, sub: &str, result: &str) -> super::DurableUnitObservation {
        let name = "local-ai-job-018f4e5c-1234-7abc-8def-0123456789ab.service";
        let text = format!(
            "Id={name}\nLoadState={load}\nActiveState={active}\nSubState={sub}\nResult={result}\nMainPID=0\nControlGroup=/user.slice/test\nExecMainCode=exited\nExecMainStatus=0\nInvocationID=abc\nNRestarts=0\n"
        );
        parse_unit_observation(name, 10, text.as_bytes()).expect("unit")
    }

    #[test]
    fn exact_unit_output_is_required_and_hash_bound() {
        let observation = unit("loaded", "active", "running", "success");
        assert_ne!(
            observation.integrity_sha256,
            Sha256Digest::from_bytes([0; 32])
        );
        assert_eq!(
            classify_state(&observation, None, false, true),
            DurableProcessState::Running
        );
        let malformed = b"Id=wrong.service\nLoadState=loaded\n";
        assert!(parse_unit_observation("expected.service", 10, malformed).is_err());
    }

    #[test]
    fn reboot_absence_proves_only_a_missing_handle_not_command_completion() {
        let absent = unit("not-found", "inactive", "dead", "success");
        assert!(super::reboot_absence_observed("old-boot", "new-boot", &absent, None));
        assert_eq!(classify_state(&absent, None, false, false), DurableProcessState::Quarantined);
        assert!(!super::reboot_absence_observed("same", "same", &absent, None));
        let completed = supervisor_process_result("completed", Some(0), None);
        assert!(!super::reboot_absence_observed("old", "new", &absent, Some(&completed)));
        let active = unit("loaded", "active", "running", "success");
        assert!(!super::reboot_absence_observed("old", "new", &active, None));
        let mut contradictory = absent;
        contradictory.main_pid = 123;
        assert!(!super::reboot_absence_observed("old", "new", &contradictory, None));
    }

    #[test]
    fn collected_retained_unit_requires_bound_result_and_no_live_process() {
        let mut absent = unit("not-found", "inactive", "dead", "success");
        absent.control_group.clear();
        assert!(super::inactive_retained_unit_observed(&absent, true));
        assert!(!super::inactive_retained_unit_observed(&absent, false));
        let mut contradictory = absent.clone();
        contradictory.main_pid = 123;
        assert!(!super::inactive_retained_unit_observed(&contradictory, true));
        contradictory = absent.clone();
        contradictory.control_group = "/user.slice/live".into();
        assert!(!super::inactive_retained_unit_observed(&contradictory, true));
        contradictory = absent.clone();
        contradictory.active_state = "active".into();
        contradictory.sub_state = "running".into();
        assert!(!super::inactive_retained_unit_observed(&contradictory, true));
        contradictory = absent.clone();
        contradictory.load_state = "error".into();
        assert!(!super::inactive_retained_unit_observed(&contradictory, true));
        absent.load_state = "loaded".into();
        assert!(super::inactive_retained_unit_observed(&absent, false));
        absent.active_state = "active".into();
        absent.sub_state = "exited".into();
        assert!(super::inactive_retained_unit_observed(&absent, true));
        assert!(!super::inactive_retained_unit_observed(&absent, false));
    }

    #[test]
    fn state_classification_never_turns_missing_results_into_success() {
        assert_eq!(
            classify_state(
                &unit("not-found", "inactive", "dead", "success"),
                None,
                false,
                true
            ),
            DurableProcessState::Prepared
        );
        assert_eq!(
            classify_state(
                &unit("not-found", "inactive", "dead", "success"),
                None,
                false,
                false
            ),
            DurableProcessState::Quarantined
        );
        assert_eq!(
            classify_state(
                &unit("loaded", "failed", "failed", "exit-code"),
                None,
                false,
                true
            ),
            DurableProcessState::Failed
        );
        let result = DurableSupervisorResult {
            version: 1,
            job_id: JobId::new(),
            action_attempt_id: ActionAttemptId::new(),
            request_sha256: Sha256Digest::hash(b"request"),
            started_at_ms: 1,
            finished_at_ms: 2,
            outcome: DurableSupervisorOutcome::Failure(DurableSupervisorFailure {
                code: "fixture".into(),
                message: "failed".into(),
            }),
            integrity_sha256: Sha256Digest::hash(b"result"),
        };
        assert_eq!(
            classify_state(
                &unit("loaded", "active", "exited", "success"),
                Some(&result),
                false,
                true
            ),
            DurableProcessState::Failed
        );
    }

    #[test]
    fn terminal_process_result_requires_clean_zero_exit_for_success() {
        let unit = unit("loaded", "inactive", "dead", "success");
        assert_eq!(
            classify_state(
                &unit,
                Some(&supervisor_process_result("completed", Some(0), None)),
                false,
                true,
            ),
            DurableProcessState::Finished
        );
        assert_eq!(
            classify_state(
                &unit,
                Some(&supervisor_process_result("completed", Some(23), None)),
                false,
                true,
            ),
            DurableProcessState::Failed
        );
        assert_eq!(
            classify_state(
                &unit,
                Some(&supervisor_process_result("completed", None, Some(11))),
                false,
                true,
            ),
            DurableProcessState::Failed
        );
        assert_eq!(
            classify_state(
                &unit,
                Some(&supervisor_process_result("timed_out", None, Some(15))),
                false,
                true,
            ),
            DurableProcessState::TimedOut
        );
        assert_eq!(
            classify_state(
                &unit,
                Some(&supervisor_process_result("cancelled", None, Some(15))),
                true,
                true,
            ),
            DurableProcessState::Cancelled
        );
    }

    #[test]
    fn durable_start_accepts_bounded_environment_as_exact_launch_intent() {
        let request = DurableProcessStartRequest {
            job_id: JobId::new(),
            action_attempt_id: ActionAttemptId::new(),
            process: ProcessRunRequest {
                program: "python".into(),
                arguments: vec!["-m".into(), "lease_ledger".into()],
                working_directory: Some(".".into()),
                environment: BTreeMap::from([("PYTHONPATH".into(), ".".into())]),
                timeout_ms: 30_000,
            },
            execution_workspace_root: None,
        };
        assert!(validate_start_request_limits(&request, 1, 60_000).is_ok());

        let mut over_timeout = request;
        over_timeout.process.timeout_ms = 60_001;
        assert!(matches!(
            validate_start_request_limits(&over_timeout, 1, 60_000),
            Err(DurableProcessError::InvalidRequest)
        ));
    }

    #[test]
    fn execution_workspace_override_requires_an_exact_canonical_child() {
        let root = tempfile::tempdir().unwrap();
        let authorized = root.path().join("authorized");
        let workspace = authorized.join("attempt/workspace");
        let sibling = root.path().join("sibling");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir(&sibling).unwrap();
        let authorized = authorized.canonicalize().unwrap();
        let workspace = workspace.canonicalize().unwrap();
        let sibling = sibling.canonicalize().unwrap();
        assert_eq!(
            canonical_execution_workspace_override(&workspace, std::slice::from_ref(&authorized),)
                .unwrap(),
            workspace
        );
        assert!(
            canonical_execution_workspace_override(&authorized, std::slice::from_ref(&authorized),)
                .is_err()
        );
        assert!(
            canonical_execution_workspace_override(&sibling, std::slice::from_ref(&authorized),)
                .is_err()
        );
        assert!(
            canonical_execution_workspace_override(
                Path::new("relative/workspace"),
                std::slice::from_ref(&authorized),
            )
            .is_err()
        );
    }
}

#[path = "durable_progress.rs"]
mod progress;
