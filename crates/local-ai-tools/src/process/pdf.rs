use super::linux::retain_stream;
use super::{
    LinuxProcessRunner, PinnedExecutable, PinnedRuntimeTree, ProcessRunOutput, ProcessRunRequest,
    ProcessRunnerError, ProcessSandboxProfile, verify_pinned_executable,
};
use local_ai_core::Sha256Digest;
use local_ai_isolation::{
    BoundedChild, BoundedCommandError, BoundedCommandSpec, BoundedCommandTermination,
    CGROUP_SCOPE_POLICY_VERSION, CgroupScopeError, CgroupScopePolicy, EffectiveCgroupReceipt,
    NetworkNamespaceError, NetworkNamespaceReceipt, ProcessExecutionError, ProcessExecutionReceipt,
    enable_memory_oom_group, systemd_scope_command_with_runtime_max, verify_network_namespace,
    verify_process_cgroup, verify_process_execution,
};
use local_ai_research::{PdfExtractionFailure, PdfTextExtraction, PdfTextExtractor};
use local_ai_store::{EvidenceError, EvidenceStore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tempfile::Builder as TempBuilder;
use thiserror::Error;

pub const LINUX_PDF_TEXT_EXTRACTOR_PROFILE_VERSION: u16 = 1;
pub const LINUX_PDF_TEXT_EXTRACTOR_RUNTIME_RECEIPT_VERSION: u16 = 1;
pub const LINUX_PDF_TEXT_EXECUTION_RECEIPT_VERSION: u16 = 1;
const READY_PREFIX: &[u8] = b"LOCAL_AI_SANDBOX_READY\n";
const RELEASE: &[u8] = b"GO\n";
const MAXIMUM_PDF_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_TEXT_BYTES: usize = 32 * 1024 * 1024;
const MAXIMUM_FAILURE_BYTES: usize = 4 * 1024;
const MAXIMUM_CGROUP_PROCS_BYTES: u64 = 64 * 1024;
const MAXIMUM_REVISION_BYTES: usize = 256;
const EPHEMERAL_WORKSPACE_DERIVATION: &str = "private-tempdir-under-profile-scratch-root-v1";
static RUN_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Resource limits copied into a unique transient user scope for every PDF.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PdfCgroupLimits {
    pub memory_high_bytes: u64,
    pub memory_max_bytes: u64,
    pub memory_swap_max_bytes: u64,
    pub tasks_max: u32,
    pub cpu_weight: Option<u16>,
}

impl PdfCgroupLimits {
    fn policy(self, unit_name: String) -> CgroupScopePolicy {
        CgroupScopePolicy {
            version: CGROUP_SCOPE_POLICY_VERSION,
            unit_name,
            memory_high_bytes: self.memory_high_bytes,
            memory_max_bytes: self.memory_max_bytes,
            memory_swap_max_bytes: self.memory_swap_max_bytes,
            tasks_max: self.tasks_max,
            cpu_weight: self.cpu_weight,
        }
    }
}

/// Exact source, executable, sandbox, and resource identity of the Poppler
/// adapter. `process.workspace_root` is a private scratch parent; every call
/// derives a new child directory and binds only that directory read-write.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxPdfTextExtractorProfile {
    pub version: u16,
    pub extractor_revision: String,
    pub poppler_source_sha256: Sha256Digest,
    pub poppler_signing_fingerprint: String,
    pub freetype_source_sha256: Sha256Digest,
    pub freetype_signing_fingerprint: String,
    pub poppler_data_source_sha256: Sha256Digest,
    pub runtime_root: PathBuf,
    pub runtime_tree: PinnedRuntimeTree,
    pub systemd_run: PinnedExecutable,
    pub process: ProcessSandboxProfile,
    pub gate_program: String,
    pub loader_program: String,
    pub parser_program: String,
    pub cgroup: PdfCgroupLimits,
    pub timeout_ms: u64,
    pub readiness_timeout_ms: u64,
    pub maximum_pdf_bytes: u64,
    pub maximum_text_bytes: usize,
}

/// Self-verifying component identity admitted into the cumulative research
/// service. Artifact identities are rechecked whenever the adapter is opened.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxPdfTextExtractorRuntimeReceipt {
    pub version: u16,
    pub profile: LinuxPdfTextExtractorProfile,
    pub template_process_configuration_sha256: Sha256Digest,
    pub template_process_isolation_profile_sha256: Sha256Digest,
    pub configuration_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

impl LinuxPdfTextExtractorRuntimeReceipt {
    /// Recompute the component's derived identities without invoking Poppler.
    pub fn verify(&self) -> Result<(), LinuxPdfTextExtractorError> {
        if self.version != LINUX_PDF_TEXT_EXTRACTOR_RUNTIME_RECEIPT_VERSION {
            return Err(LinuxPdfTextExtractorError::InvalidProfile(
                "runtime receipt version",
            ));
        }
        validate_profile_shape(&self.profile)?;
        if self.template_process_configuration_sha256 == zero_digest()
            || self.template_process_isolation_profile_sha256 == zero_digest()
            || self.configuration_sha256
                != configuration_digest(&self.profile, self.template_process_configuration_sha256)?
            || self.isolation_profile_sha256
                != isolation_digest(
                    &self.profile,
                    self.template_process_isolation_profile_sha256,
                )?
        {
            return Err(LinuxPdfTextExtractorError::InvalidProfile(
                "runtime receipt derived identity",
            ));
        }
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = zero_digest();
        if self.integrity_sha256 == zero_digest()
            || self.integrity_sha256 != digest_json(&unsigned)?
        {
            return Err(LinuxPdfTextExtractorError::InvalidProfile(
                "runtime receipt integrity",
            ));
        }
        Ok(())
    }
}

/// Retained proof for one parser execution. It records kernel-effective
/// cgroup and network state plus the exact gated process identity before the
/// untrusted parser is released.
#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxPdfTextExecutionReceipt {
    pub version: u16,
    pub runtime_receipt_sha256: Sha256Digest,
    pub input_sha256: Sha256Digest,
    pub input_bytes: u64,
    pub process_configuration_sha256: Sha256Digest,
    pub process_isolation_profile_sha256: Sha256Digest,
    pub cgroup: EffectiveCgroupReceipt,
    pub sandbox_process: ProcessExecutionReceipt,
    pub network: NetworkNamespaceReceipt,
    pub process: ProcessRunOutput,
    pub extracted_text_sha256: Option<Sha256Digest>,
    pub extracted_text_bytes: Option<u64>,
    pub passed: bool,
    pub integrity_sha256: Sha256Digest,
}

struct IsolatedPdfRun {
    process_configuration_sha256: Sha256Digest,
    process_isolation_profile_sha256: Sha256Digest,
    cgroup: EffectiveCgroupReceipt,
    sandbox_process: ProcessExecutionReceipt,
    network: NetworkNamespaceReceipt,
    process: ProcessRunOutput,
}

/// Linux implementation of the research crate's replaceable PDF boundary.
pub struct LinuxPdfTextExtractor<'a> {
    profile: LinuxPdfTextExtractorProfile,
    runtime_receipt: LinuxPdfTextExtractorRuntimeReceipt,
    evidence: &'a EvidenceStore,
    last_execution_receipt_sha256: Mutex<Option<Sha256Digest>>,
}

impl<'a> LinuxPdfTextExtractor<'a> {
    /// Open and attest every executable and runtime-tree identity without
    /// starting a process.
    pub fn new(
        mut profile: LinuxPdfTextExtractorProfile,
        evidence: &'a EvidenceStore,
    ) -> Result<Self, LinuxPdfTextExtractorError> {
        profile.runtime_root = canonical_directory(&profile.runtime_root)?;
        profile.runtime_tree.root = canonical_directory(&profile.runtime_tree.root)?;
        let template_runner = LinuxProcessRunner::new(profile.process.clone(), evidence)?;
        profile.process = template_runner.profile().clone();
        verify_pinned_executable(&profile.systemd_run)?;
        validate_profile_shape(&profile)?;
        let template_process_configuration_sha256 = template_runner.configuration_sha256();
        let template_process_isolation_profile_sha256 = template_runner.isolation_profile_sha256();
        let mut runtime_receipt = LinuxPdfTextExtractorRuntimeReceipt {
            version: LINUX_PDF_TEXT_EXTRACTOR_RUNTIME_RECEIPT_VERSION,
            configuration_sha256: configuration_digest(
                &profile,
                template_process_configuration_sha256,
            )?,
            isolation_profile_sha256: isolation_digest(
                &profile,
                template_process_isolation_profile_sha256,
            )?,
            profile: profile.clone(),
            template_process_configuration_sha256,
            template_process_isolation_profile_sha256,
            integrity_sha256: zero_digest(),
        };
        runtime_receipt.integrity_sha256 = digest_json(&runtime_receipt)?;
        runtime_receipt.verify()?;
        Ok(Self {
            profile,
            runtime_receipt,
            evidence,
            last_execution_receipt_sha256: Mutex::new(None),
        })
    }

    #[must_use]
    pub const fn profile(&self) -> &LinuxPdfTextExtractorProfile {
        &self.profile
    }

    #[must_use]
    pub const fn runtime_receipt(&self) -> &LinuxPdfTextExtractorRuntimeReceipt {
        &self.runtime_receipt
    }

    /// Return the last successfully retained execution receipt identity. This
    /// is diagnostic state only; cumulative admission uses `runtime_receipt`.
    pub fn last_execution_receipt_sha256(
        &self,
    ) -> Result<Option<Sha256Digest>, LinuxPdfTextExtractorError> {
        Ok(*self
            .last_execution_receipt_sha256
            .lock()
            .map_err(|_| LinuxPdfTextExtractorError::StatePoisoned)?)
    }

    fn run_isolated_pdf(
        &self,
        workspace: &Path,
        input_path: &Path,
    ) -> Result<IsolatedPdfRun, LinuxPdfTextExtractorError> {
        let mut process_profile = self.profile.process.clone();
        workspace.clone_into(&mut process_profile.workspace_root);
        let runner = LinuxProcessRunner::new(process_profile, self.evidence)?;
        let request = pdf_process_request(&self.profile, runner.profile(), input_path)?;
        let prepared = runner.prepare_persistent_stdio(&request)?;
        let run_number = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let unit_name = format!("local-ai-pdf-{}-{run_number}.scope", std::process::id());
        let cgroup_policy = self.profile.cgroup.policy(unit_name);
        let outer_runtime_seconds = self
            .profile
            .timeout_ms
            .saturating_add(runner.profile().terminate_grace_ms)
            .saturating_add(999)
            .div_ceil(1_000)
            .max(1);
        let scoped = systemd_scope_command_with_runtime_max(
            &self.profile.systemd_run.path,
            &cgroup_policy,
            outer_runtime_seconds,
            &runner.profile().bubblewrap.path,
            &prepared
                .arguments
                .iter()
                .map(OsString::from)
                .collect::<Vec<_>>(),
        )?;
        let spec = BoundedCommandSpec {
            program: scoped.program,
            arguments: scoped.arguments,
            environment: systemd_environment()?,
            current_directory: prepared.working_directory.clone(),
            timeout: Duration::from_millis(self.profile.timeout_ms),
            terminate_grace: Duration::from_millis(runner.profile().terminate_grace_ms),
            readiness_timeout: Duration::from_millis(self.profile.readiness_timeout_ms),
            readiness_prefix: Some(READY_PREFIX.to_vec()),
            max_stdout_bytes: runner.profile().maximum_stdout_bytes,
            max_stderr_bytes: runner.profile().maximum_stderr_bytes,
        };
        let mut child = BoundedChild::spawn(&spec)?;
        child.wait_for_readiness()?;
        let initial_cgroup = verify_process_cgroup(&cgroup_policy, child.process_id())?;
        let cgroup = enable_memory_oom_group(&cgroup_policy, child.process_id())?;
        if initial_cgroup.process_start_time_ticks != cgroup.process_start_time_ticks
            || initial_cgroup.cgroup_path != cgroup.cgroup_path
        {
            return Err(LinuxPdfTextExtractorError::CgroupIdentityChanged);
        }
        let sandbox_process = find_sandboxed_gate(&cgroup_policy, &cgroup, &prepared.policy)?;
        let network = verify_network_namespace(
            sandbox_process.process_id,
            sandbox_process.process_start_time_ticks,
        )?;
        child.release(RELEASE)?;
        let command = child.wait(&mut || false)?;
        let stdout = retain_stream(self.evidence, &command.stdout)?;
        let stderr = retain_stream(self.evidence, &command.stderr)?;
        let process = ProcessRunOutput {
            program: request.program,
            program_path: prepared.program.path,
            program_sha256: prepared.program.sha256,
            bubblewrap_sha256: runner.profile().bubblewrap.sha256,
            sandbox_helper_sha256: runner.profile().sandbox_helper.sha256,
            isolation_profile_sha256: runner.isolation_profile_sha256(),
            draft_overlay_sha256: None,
            working_directory: prepared.working_directory,
            elapsed_ms: command.elapsed_ms,
            termination: match command.termination {
                BoundedCommandTermination::Completed => "completed",
                BoundedCommandTermination::Cancelled => "cancelled",
                BoundedCommandTermination::TimedOut => "timed_out",
            }
            .into(),
            exit_code: command.exit_code,
            exit_signal: command.exit_signal,
            forced_kill: command.forced_kill,
            process_group_kill_delivered: command.process_group_kill_delivered,
            process_group_kill_error: command.process_group_kill_error,
            stdout,
            stderr,
        };
        Ok(IsolatedPdfRun {
            process_configuration_sha256: runner.configuration_sha256(),
            process_isolation_profile_sha256: runner.isolation_profile_sha256(),
            cgroup,
            sandbox_process,
            network,
            process,
        })
    }

    fn extract_inner(&self, pdf: &[u8]) -> Result<PdfTextExtraction, LinuxPdfTextExtractorError> {
        let input_bytes = u64::try_from(pdf.len()).unwrap_or(u64::MAX);
        if pdf.is_empty() || input_bytes > self.profile.maximum_pdf_bytes {
            return Err(LinuxPdfTextExtractorError::InputLimit);
        }
        self.runtime_receipt.verify()?;
        verify_pinned_executable(&self.profile.systemd_run)?;

        let temporary = TempBuilder::new()
            .prefix("local-ai-pdf-")
            .tempdir_in(&self.profile.process.workspace_root)?;
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))?;
        let input_path = temporary.path().join("input.pdf");
        let mut input = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&input_path)?;
        input.write_all(pdf)?;
        input.sync_all()?;
        drop(input);

        let isolated = self.run_isolated_pdf(temporary.path(), &input_path)?;
        let process = isolated.process;
        let retained_stdout = self.evidence.read_verified(
            process.stdout.retained_evidence_sha256,
            process.stdout.retained_bytes,
            u64::try_from(self.profile.process.maximum_stdout_bytes).unwrap_or(u64::MAX),
        )?;
        let text_bytes = retained_stdout
            .strip_prefix(READY_PREFIX)
            .ok_or(LinuxPdfTextExtractorError::ReadinessOutputMissing)?;
        let process_passed = process.termination == "completed"
            && process.exit_code == Some(0)
            && process.exit_signal.is_none()
            && !process.stdout.truncated
            && !process.stderr.truncated
            && text_bytes.len() <= self.profile.maximum_text_bytes;
        let text_result = String::from_utf8(text_bytes.to_vec());
        let parser_passed = process_passed && text_result.is_ok();
        let (extracted_text_sha256, extracted_text_bytes) = if parser_passed {
            let retained = self.evidence.put_bytes(text_bytes)?;
            (Some(retained.sha256), Some(retained.bytes))
        } else {
            (None, None)
        };
        let runtime_receipt_sha256 = digest_json(&self.runtime_receipt)?;
        let mut execution = LinuxPdfTextExecutionReceipt {
            version: LINUX_PDF_TEXT_EXECUTION_RECEIPT_VERSION,
            runtime_receipt_sha256,
            input_sha256: Sha256Digest::hash(pdf),
            input_bytes,
            process_configuration_sha256: isolated.process_configuration_sha256,
            process_isolation_profile_sha256: isolated.process_isolation_profile_sha256,
            cgroup: isolated.cgroup,
            sandbox_process: isolated.sandbox_process,
            network: isolated.network,
            process,
            extracted_text_sha256,
            extracted_text_bytes,
            passed: parser_passed,
            integrity_sha256: zero_digest(),
        };
        execution.integrity_sha256 = digest_json(&execution)?;
        let retained_execution = self.evidence.put_bytes(&serde_json::to_vec(&execution)?)?;
        *self
            .last_execution_receipt_sha256
            .lock()
            .map_err(|_| LinuxPdfTextExtractorError::StatePoisoned)? =
            Some(retained_execution.sha256);

        if !process_passed {
            return Err(process_failure(&execution.process));
        }
        let text = text_result?;
        Ok(PdfTextExtraction {
            text,
            extractor_revision: self.profile.extractor_revision.clone(),
        })
    }
}

impl PdfTextExtractor for LinuxPdfTextExtractor<'_> {
    fn extract_text(&self, pdf: &[u8]) -> Result<PdfTextExtraction, PdfExtractionFailure> {
        self.extract_inner(pdf).map_err(|error| {
            let mut message = error.to_string();
            if message.len() > MAXIMUM_FAILURE_BYTES {
                message.truncate(MAXIMUM_FAILURE_BYTES);
            }
            PdfExtractionFailure {
                code: error.code().into(),
                message,
            }
        })
    }
}

fn pdf_process_request(
    profile: &LinuxPdfTextExtractorProfile,
    process: &ProcessSandboxProfile,
    input_path: &Path,
) -> Result<ProcessRunRequest, LinuxPdfTextExtractorError> {
    let loader = required_program(process, &profile.loader_program)?;
    let parser = required_program(process, &profile.parser_program)?;
    Ok(ProcessRunRequest {
        program: profile.gate_program.clone(),
        arguments: vec![
            "readiness-gate".into(),
            path_text(&loader.path)?.into(),
            "--library-path".into(),
            path_text(&profile.runtime_root.join("lib"))?.into(),
            path_text(&parser.path)?.into(),
            "-enc".into(),
            "UTF-8".into(),
            "-nopgbrk".into(),
            "-eol".into(),
            "unix".into(),
            path_text(input_path)?.into(),
            "-".into(),
        ],
        working_directory: None,
        environment: BTreeMap::new(),
        timeout_ms: profile.timeout_ms,
    })
}

fn validate_profile_shape(
    profile: &LinuxPdfTextExtractorProfile,
) -> Result<(), LinuxPdfTextExtractorError> {
    if profile.version != LINUX_PDF_TEXT_EXTRACTOR_PROFILE_VERSION
        || profile.extractor_revision.trim().is_empty()
        || profile.extractor_revision.len() > MAXIMUM_REVISION_BYTES
        || profile.poppler_source_sha256 == zero_digest()
        || profile.freetype_source_sha256 == zero_digest()
        || profile.poppler_data_source_sha256 == zero_digest()
        || !valid_fingerprint(&profile.poppler_signing_fingerprint)
        || !valid_fingerprint(&profile.freetype_signing_fingerprint)
        || profile.timeout_ms == 0
        || profile.timeout_ms > profile.process.maximum_timeout_ms
        || profile.readiness_timeout_ms == 0
        || profile.readiness_timeout_ms > profile.timeout_ms
        || profile.maximum_pdf_bytes == 0
        || profile.maximum_pdf_bytes > MAXIMUM_PDF_BYTES
        || profile.maximum_text_bytes == 0
        || profile.maximum_text_bytes > MAXIMUM_TEXT_BYTES
        || profile
            .maximum_text_bytes
            .saturating_add(READY_PREFIX.len())
            > profile.process.maximum_stdout_bytes
        || profile.process.maximum_stderr_bytes > 1024 * 1024
        || !profile.process.additional_writable_roots.is_empty()
        || profile.process.seccomp_profile != local_ai_isolation::SeccompProfile::InferenceOfflineV1
        || profile.runtime_root != profile.runtime_tree.root
        || !profile
            .process
            .pinned_runtime_trees
            .iter()
            .any(|tree| tree == &profile.runtime_tree)
        || !profile
            .process
            .read_only_roots
            .iter()
            .any(|root| profile.runtime_root.starts_with(root))
    {
        return Err(LinuxPdfTextExtractorError::InvalidProfile(
            "shape, limits, or isolation",
        ));
    }
    let gate = required_program(&profile.process, &profile.gate_program)?;
    let loader = required_program(&profile.process, &profile.loader_program)?;
    let parser = required_program(&profile.process, &profile.parser_program)?;
    if profile.process.programs.len() != 3
        || gate.path != profile.process.sandbox_helper.path
        || gate.sha256 != profile.process.sandbox_helper.sha256
        || loader.path != profile.runtime_root.join("lib/ld-linux-x86-64.so.2")
        || parser.path != profile.runtime_root.join("bin/pdftotext")
        || !loader.path.starts_with(&profile.runtime_root)
        || !parser.path.starts_with(&profile.runtime_root)
    {
        return Err(LinuxPdfTextExtractorError::InvalidProfile(
            "program inventory",
        ));
    }
    profile
        .cgroup
        .policy("local-ai-pdf-template.scope".into())
        .validate()?;
    if profile.cgroup.memory_swap_max_bytes != 0 {
        return Err(LinuxPdfTextExtractorError::InvalidProfile(
            "PDF swap must be disabled",
        ));
    }
    Ok(())
}

fn configuration_digest(
    profile: &LinuxPdfTextExtractorProfile,
    process_configuration_sha256: Sha256Digest,
) -> Result<Sha256Digest, LinuxPdfTextExtractorError> {
    digest_json(&(
        "linux-pdf-text-extractor-configuration-v1",
        &profile.extractor_revision,
        profile.poppler_source_sha256,
        &profile.poppler_signing_fingerprint,
        profile.freetype_source_sha256,
        &profile.freetype_signing_fingerprint,
        profile.poppler_data_source_sha256,
        &profile.runtime_tree,
        &profile.loader_program,
        &profile.parser_program,
        profile.timeout_ms,
        profile.maximum_pdf_bytes,
        profile.maximum_text_bytes,
        process_configuration_sha256,
    ))
}

fn isolation_digest(
    profile: &LinuxPdfTextExtractorProfile,
    process_isolation_profile_sha256: Sha256Digest,
) -> Result<Sha256Digest, LinuxPdfTextExtractorError> {
    digest_json(&(
        "linux-pdf-text-extractor-isolation-v1",
        &profile.systemd_run,
        &profile.gate_program,
        profile.cgroup,
        profile.readiness_timeout_ms,
        &profile.process.workspace_root,
        EPHEMERAL_WORKSPACE_DERIVATION,
        process_isolation_profile_sha256,
    ))
}

fn find_sandboxed_gate(
    policy: &CgroupScopePolicy,
    cgroup: &EffectiveCgroupReceipt,
    sandbox: &local_ai_isolation::SandboxPolicy,
) -> Result<ProcessExecutionReceipt, LinuxPdfTextExtractorError> {
    let bytes = read_bounded_regular_file(
        &cgroup.cgroup_path.join("cgroup.procs"),
        MAXIMUM_CGROUP_PROCS_BYTES,
    )?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| LinuxPdfTextExtractorError::InvalidCgroupProcesses)?;
    let mut matches = Vec::new();
    for line in text.lines() {
        let process_id = line
            .parse::<u32>()
            .map_err(|_| LinuxPdfTextExtractorError::InvalidCgroupProcesses)?;
        let Ok(effective) = verify_process_cgroup(policy, process_id) else {
            continue;
        };
        if let Ok(receipt) =
            verify_process_execution(sandbox, process_id, effective.process_start_time_ticks)
        {
            matches.push(receipt);
        }
    }
    if matches.len() != 1 {
        return Err(LinuxPdfTextExtractorError::SandboxedGateCount(
            matches.len(),
        ));
    }
    Ok(matches.remove(0))
}

fn process_failure(process: &ProcessRunOutput) -> LinuxPdfTextExtractorError {
    match process.termination.as_str() {
        "timed_out" => LinuxPdfTextExtractorError::TimedOut,
        "cancelled" => LinuxPdfTextExtractorError::Cancelled,
        _ if process.stdout.truncated => LinuxPdfTextExtractorError::OutputLimit,
        _ if process.stderr.truncated => LinuxPdfTextExtractorError::DiagnosticLimit,
        _ => LinuxPdfTextExtractorError::ParserExit(process.exit_code),
    }
}

fn required_program<'a>(
    profile: &'a ProcessSandboxProfile,
    name: &str,
) -> Result<&'a PinnedExecutable, LinuxPdfTextExtractorError> {
    profile
        .programs
        .get(name)
        .ok_or(LinuxPdfTextExtractorError::InvalidProfile(
            "required program",
        ))
}

fn systemd_environment() -> Result<BTreeMap<OsString, OsString>, LinuxPdfTextExtractorError> {
    let runtime = env::var_os("XDG_RUNTIME_DIR").ok_or(
        LinuxPdfTextExtractorError::MissingSessionEnvironment("XDG_RUNTIME_DIR"),
    )?;
    let mut values = BTreeMap::from([(OsString::from("XDG_RUNTIME_DIR"), runtime)]);
    if let Some(bus) = env::var_os("DBUS_SESSION_BUS_ADDRESS") {
        values.insert(OsString::from("DBUS_SESSION_BUS_ADDRESS"), bus);
    }
    Ok(values)
}

fn canonical_directory(path: &Path) -> Result<PathBuf, LinuxPdfTextExtractorError> {
    let canonical = fs::canonicalize(path)?;
    let metadata = fs::symlink_metadata(&canonical)?;
    if canonical != path || metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(LinuxPdfTextExtractorError::InvalidProfile(
            "directory identity",
        ));
    }
    Ok(canonical)
}

fn read_bounded_regular_file(
    path: &Path,
    maximum: u64,
) -> Result<Vec<u8>, LinuxPdfTextExtractorError> {
    let before = fs::symlink_metadata(path)?;
    if before.file_type().is_symlink() || !before.is_file() || before.len() > maximum {
        return Err(LinuxPdfTextExtractorError::InvalidCgroupProcesses);
    }
    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    if !same_file(&before, &opened) {
        return Err(LinuxPdfTextExtractorError::InvalidCgroupProcesses);
    }
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() as u64 > maximum || !same_file(&opened, &after) {
        return Err(LinuxPdfTextExtractorError::InvalidCgroupProcesses);
    }
    Ok(bytes)
}

fn same_file(first: &fs::Metadata, second: &fs::Metadata) -> bool {
    first.dev() == second.dev()
        && first.ino() == second.ino()
        && first.len() == second.len()
        && first.mtime() == second.mtime()
        && first.mtime_nsec() == second.mtime_nsec()
}

fn path_text(path: &Path) -> Result<&str, LinuxPdfTextExtractorError> {
    path.to_str()
        .ok_or(LinuxPdfTextExtractorError::InvalidProfile("UTF-8 path"))
}

fn valid_fingerprint(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, LinuxPdfTextExtractorError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[derive(Debug, Error)]
pub enum LinuxPdfTextExtractorError {
    #[error("invalid Linux PDF extractor profile: {0}")]
    InvalidProfile(&'static str),
    #[error("PDF input is empty or exceeds the admitted bound")]
    InputLimit,
    #[error("required user-systemd environment is missing: {0}")]
    MissingSessionEnvironment(&'static str),
    #[error("the effective PDF cgroup identity changed before release")]
    CgroupIdentityChanged,
    #[error("the PDF cgroup process list is malformed")]
    InvalidCgroupProcesses,
    #[error("expected one sandboxed PDF readiness gate, observed {0}")]
    SandboxedGateCount(usize),
    #[error("the parser output did not begin with its exact readiness evidence")]
    ReadinessOutputMissing,
    #[error("the PDF parser timed out")]
    TimedOut,
    #[error("the PDF parser was cancelled")]
    Cancelled,
    #[error("the PDF parser exceeded its text-output bound")]
    OutputLimit,
    #[error("the PDF parser exceeded its diagnostic-output bound")]
    DiagnosticLimit,
    #[error("the PDF parser exited unsuccessfully with code {0:?}")]
    ParserExit(Option<i32>),
    #[error("the PDF extractor diagnostic state is poisoned")]
    StatePoisoned,
    #[error("PDF process runner failed: {0}")]
    Process(#[from] ProcessRunnerError),
    #[error("PDF cgroup failed: {0}")]
    Cgroup(#[from] CgroupScopeError),
    #[error("PDF bounded process failed: {0}")]
    Bounded(#[from] BoundedCommandError),
    #[error("PDF sandbox process verification failed: {0}")]
    ProcessExecution(#[from] ProcessExecutionError),
    #[error("PDF network namespace verification failed: {0}")]
    Network(#[from] NetworkNamespaceError),
    #[error("PDF evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("PDF receipt serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("PDF scratch I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("PDF text is not valid UTF-8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

impl LinuxPdfTextExtractorError {
    const fn code(&self) -> &'static str {
        match self {
            Self::InvalidProfile(_) => "invalid_runtime_profile",
            Self::InputLimit => "pdf_input_limit",
            Self::MissingSessionEnvironment(_) => "systemd_session_unavailable",
            Self::CgroupIdentityChanged | Self::Cgroup(_) => "cgroup_verification_failed",
            Self::InvalidCgroupProcesses | Self::SandboxedGateCount(_) => {
                "sandbox_verification_failed"
            }
            Self::ReadinessOutputMissing => "readiness_evidence_missing",
            Self::TimedOut => "pdf_timeout",
            Self::Cancelled => "pdf_cancelled",
            Self::OutputLimit => "pdf_output_limit",
            Self::DiagnosticLimit => "pdf_diagnostic_limit",
            Self::ParserExit(_) => "pdftotext_failed",
            Self::StatePoisoned => "adapter_state_failed",
            Self::Process(_) | Self::Bounded(_) | Self::ProcessExecution(_) => {
                "isolated_process_failed"
            }
            Self::Network(_) => "network_isolation_failed",
            Self::Evidence(_) => "evidence_failed",
            Self::Json(_) => "receipt_failed",
            Self::Io(_) => "adapter_io_failed",
            Self::Utf8(_) => "invalid_pdf_text_utf8",
        }
    }
}
