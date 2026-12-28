//! Native Windows Poppler text adapter beneath the retained PDF research trait.
//! Full execution is explicit. No Linux cgroup, bubblewrap, network-namespace,
//! signing key, or confinement evidence is invented for a Windows binary bundle.
use super::scoped_windows::{
    ScopedCapability, ScopedDirectory, ScopedDirectoryAccess, ScopedDirectoryBinding,
    ScopedInvocation, ScopedIo, ScopedNetwork, ScopedRequest,
};
use super::scoped_windows_execution::{retain_scoped_result, ScopedWindowsLauncher};
use super::{
    verify_pinned_executable, verify_runtime_tree, PinnedExecutable, PinnedRuntimeTree,
    ProcessStreamOutput, WindowsAccessMode,
};
use local_ai_core::Sha256Digest;
use local_ai_host::private_fs;
use local_ai_isolation::{
    BoundedChild, BoundedCommandError, BoundedCommandSpec, BoundedCommandTermination,
    BoundedStreamReceipt,
};
use local_ai_research::{PdfExtractionFailure, PdfTextExtraction, PdfTextExtractor};
use local_ai_store::{EvidenceError, EvidenceStore};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use thiserror::Error;

pub const WINDOWS_PDF_TEXT_EXTRACTOR_PROFILE_VERSION: u16 = 1;
pub const WINDOWS_PDF_TEXT_EXTRACTOR_RUNTIME_RECEIPT_VERSION: u16 = 1;
pub const WINDOWS_PDF_TEXT_EXECUTION_RECEIPT_VERSION: u16 = 1;
const MAXIMUM_PDF_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_TEXT_BYTES: usize = 32 * 1024 * 1024;
const MAXIMUM_DIAGNOSTIC_BYTES: usize = 1024 * 1024;
const MAXIMUM_FAILURE_BYTES: usize = 4096;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsPdfTextExtractorProfile {
    pub version: u16,
    pub mode: WindowsAccessMode,
    pub extractor_revision: String,
    pub poppler_version: String,
    pub artifact_url: String,
    pub artifact_sha256: Sha256Digest,
    pub build_commit: String,
    pub parser: PinnedExecutable,
    pub runtime_tree: PinnedRuntimeTree,
    pub scratch_root: PathBuf,
    pub fixed_environment: BTreeMap<String, String>,
    pub timeout_ms: u64,
    pub terminate_grace_ms: u64,
    pub maximum_pdf_bytes: u64,
    pub maximum_text_bytes: usize,
    pub maximum_diagnostic_bytes: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsPdfTextExtractorRuntimeReceipt {
    pub version: u16,
    pub profile: WindowsPdfTextExtractorProfile,
    pub configuration_sha256: Sha256Digest,
    pub execution_policy_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}
impl WindowsPdfTextExtractorRuntimeReceipt {
    pub fn verify(&self) -> Result<(), WindowsPdfTextExtractorError> {
        validate_profile(&self.profile)?;
        if self.version != WINDOWS_PDF_TEXT_EXTRACTOR_RUNTIME_RECEIPT_VERSION
            || self.configuration_sha256 != configuration_digest(&self.profile)?
            || self.execution_policy_sha256 != policy_digest(&self.profile)?
            || self.integrity_sha256 == zero_digest()
        {
            return Err(WindowsPdfTextExtractorError::InvalidProfile(
                "runtime receipt derived identity",
            ));
        }
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = zero_digest();
        if digest_json(&unsigned)? != self.integrity_sha256 {
            return Err(WindowsPdfTextExtractorError::InvalidProfile(
                "runtime receipt integrity",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsPdfProcessReceipt {
    pub execution_host: String,
    pub mode: WindowsAccessMode,
    pub parser: PinnedExecutable,
    pub arguments: Vec<String>,
    pub working_directory: PathBuf,
    pub process_id: u32,
    pub elapsed_ms: u64,
    pub termination: String,
    pub exit_code: Option<i32>,
    pub forced_kill: bool,
    pub descendant_cleanup_error: Option<String>,
    pub stdout: ProcessStreamOutput,
    pub stderr: ProcessStreamOutput,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsPdfTextExecutionReceipt {
    pub version: u16,
    pub runtime_receipt_sha256: Sha256Digest,
    pub input_sha256: Sha256Digest,
    pub input_bytes: u64,
    pub process: WindowsPdfProcessReceipt,
    pub extracted_text_sha256: Option<Sha256Digest>,
    pub extracted_text_bytes: Option<u64>,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped_execution_sha256: Option<Sha256Digest>,
    pub integrity_sha256: Sha256Digest,
}

pub struct WindowsPdfTextExtractor<'a> {
    profile: WindowsPdfTextExtractorProfile,
    runtime_receipt: WindowsPdfTextExtractorRuntimeReceipt,
    evidence: &'a EvidenceStore,
    last_execution_receipt_sha256: Mutex<Option<Sha256Digest>>,
    scoped_launcher: Option<Arc<dyn ScopedWindowsLauncher>>,
    owner_ingress: Option<super::scoped_windows::ScopedOwnerIngress>,
}
impl<'a> WindowsPdfTextExtractor<'a> {
    /// Configuration receipt only; executable/tree verification remains at
    /// extract_text immediately before any PDF process can run.
    pub fn configured(profile: WindowsPdfTextExtractorProfile, evidence: &'a EvidenceStore) -> Result<Self, WindowsPdfTextExtractorError> {
        validate_profile(&profile)?;
        let mut receipt = WindowsPdfTextExtractorRuntimeReceipt {
            version: WINDOWS_PDF_TEXT_EXTRACTOR_RUNTIME_RECEIPT_VERSION,
            configuration_sha256: configuration_digest(&profile)?,
            execution_policy_sha256: policy_digest(&profile)?, profile: profile.clone(),
            integrity_sha256: zero_digest(),
        };
        receipt.integrity_sha256 = digest_json(&receipt)?;
        receipt.verify()?;
        Ok(Self { profile, runtime_receipt: receipt, evidence,
            last_execution_receipt_sha256: Mutex::new(None), scoped_launcher: None, owner_ingress: None })
    }
    pub fn new(
        mut profile: WindowsPdfTextExtractorProfile,
        evidence: &'a EvidenceStore,
    ) -> Result<Self, WindowsPdfTextExtractorError> {
        profile.scratch_root = profile.scratch_root.canonicalize()?;
        profile.runtime_tree.root = profile.runtime_tree.root.canonicalize()?;
        profile.parser.path = profile.parser.path.canonicalize()?;
        validate_profile(&profile)?;
        verify_pinned_executable(&profile.parser)?;
        verify_runtime_tree(&profile.runtime_tree)?;
        Self::configured(profile, evidence)
    }
    pub fn with_scoped_launcher(mut self, launcher: Arc<dyn ScopedWindowsLauncher>) -> Self {
        self.scoped_launcher = Some(launcher);
        self
    }
    /// Trusted owner adapter supplies the verified original upload receipt.
    /// Uploading alone does not create a model action or controller task.
    pub fn with_owner_ingress(mut self, origin: super::scoped_windows::ScopedOwnerIngress) -> Self {
        self.owner_ingress = Some(origin);
        self
    }
    pub const fn profile(&self) -> &WindowsPdfTextExtractorProfile {
        &self.profile
    }
    pub const fn runtime_receipt(&self) -> &WindowsPdfTextExtractorRuntimeReceipt {
        &self.runtime_receipt
    }
    pub fn last_execution_receipt_sha256(
        &self,
    ) -> Result<Option<Sha256Digest>, WindowsPdfTextExtractorError> {
        Ok(*self
            .last_execution_receipt_sha256
            .lock()
            .map_err(|_| WindowsPdfTextExtractorError::StatePoisoned)?)
    }
    fn extract_inner(&self, pdf: &[u8]) -> Result<PdfTextExtraction, WindowsPdfTextExtractorError> {
        // Unsupported scoped execution is a tool failure, never a reason to
        // construct a privileged fallback or stop unrelated native tools.
        if self.profile.mode != WindowsAccessMode::Full && self.scoped_launcher.is_none() {
            return Err(WindowsPdfTextExtractorError::UnsupportedAccessMode);
        }
        if self.profile.mode == WindowsAccessMode::Limited
            && crate::scoped_attempt::current().is_none()
            && self.owner_ingress.is_none()
        {
            return Err(super::scoped_windows::ScopedInvocationError::MissingAttempt.into());
        }
        if self.profile.mode == WindowsAccessMode::Limited
            && crate::scoped_attempt::current().is_none()
        {
            let origin = self
                .owner_ingress
                .as_ref()
                .ok_or(super::scoped_windows::ScopedInvocationError::MissingAttempt)?;
            verify_owner_upload(self.evidence, origin, pdf)?;
        }
        let input_bytes = pdf.len() as u64;
        if pdf.is_empty() || input_bytes > self.profile.maximum_pdf_bytes {
            return Err(WindowsPdfTextExtractorError::InputLimit);
        }
        self.runtime_receipt.verify()?;
        verify_pinned_executable(&self.profile.parser)?;
        verify_runtime_tree(&self.profile.runtime_tree)?;
        let temporary = tempfile::Builder::new()
            .prefix("local-ai-pdf-")
            .tempdir_in(&self.profile.scratch_root)?;
        private_fs::restrict(temporary.path())?;
        let input_path = temporary.path().join("input.pdf");
        let mut input = private_fs::create_file(&input_path, false)?;
        input.write_all(pdf)?;
        input.sync_all()?;
        drop(input);
        let arguments = vec![
            "-enc".into(),
            "UTF-8".into(),
            "-nopgbrk".into(),
            "-eol".into(),
            "unix".into(),
            local_ai_host::shell_path(&input_path)?
                .to_string_lossy()
                .into_owned(),
            "-".into(),
        ];
        let environment = self
            .profile
            .fixed_environment
            .iter()
            .map(|(key, value)| (OsString::from(key), OsString::from(value)))
            .collect();
        let (result, scoped_execution_sha256) = if self.profile.mode == WindowsAccessMode::Limited {
            let launcher = self
                .scoped_launcher
                .as_ref()
                .ok_or(WindowsPdfTextExtractorError::UnsupportedAccessMode)?;
            let input = self.evidence.put_bytes(pdf)?;
            let request=self.evidence.put_bytes(&serde_json::to_vec(&serde_json::json!({"schema":"local-ai.scoped-pdf-request.v1","input_sha256":input.sha256,"input_bytes":input.bytes,"runtime_sha256":digest_json(&self.runtime_receipt)?}))?)?;
            let authority = launcher.authority().clone();
            let scoped_request = ScopedRequest {
                capability: ScopedCapability::PdfText,
                request_evidence_sha256: request.sha256,
                program: self.profile.parser.clone(),
                runtime_read_execute: vec![self.profile.runtime_tree.clone()],
                arguments: arguments.clone(),
                environment: self.profile.fixed_environment.clone(),
                working_directory: temporary.path().canonicalize()?,
                directories: vec![ScopedDirectory {
                    root: temporary.path().canonicalize()?,
                    access: ScopedDirectoryAccess::ReadWrite,
                    binding: ScopedDirectoryBinding::ChatScratch {
                        desktop_binding_evidence_sha256: authority.desktop_binding_evidence_sha256,
                        resource_name: "pdf-scratch".into(),
                    },
                }],
                network: ScopedNetwork::Offline,
                egress_policy: local_ai_core::EgressPolicy::Offline,
                timeout_ms: self.profile.timeout_ms,
                terminate_grace_ms: self.profile.terminate_grace_ms,
                io: ScopedIo::Bounded {
                    maximum_stdout_bytes: self.profile.maximum_text_bytes as u64,
                    maximum_stderr_bytes: self.profile.maximum_diagnostic_bytes as u64,
                    readiness_prefix: None,
                    release_stdin: None,
                },
            };
            let invocation = if crate::scoped_attempt::current().is_some() {
                ScopedInvocation::for_current_attempt(authority, scoped_request)
            } else {
                ScopedInvocation::for_owner_ingress(
                    authority,
                    self.owner_ingress
                        .clone()
                        .ok_or(super::scoped_windows::ScopedInvocationError::MissingAttempt)?,
                    scoped_request,
                )
            }?;

            let child = launcher.start_bounded(&invocation)?;
            let completed = child.wait(&mut || false)?;
            let link = retain_scoped_result(self.evidence, &invocation, &completed)?;
            (completed.process, Some(link))
        } else {
            let child = BoundedChild::spawn(&BoundedCommandSpec {
                program: self.profile.parser.path.clone(),
                arguments: arguments.iter().map(OsString::from).collect(),
                environment,
                current_directory: temporary.path().canonicalize()?,
                timeout: Duration::from_millis(self.profile.timeout_ms),
                terminate_grace: Duration::from_millis(self.profile.terminate_grace_ms),
                readiness_timeout: Duration::from_secs(1),
                readiness_prefix: None,
                max_stdout_bytes: self.profile.maximum_text_bytes,
                max_stderr_bytes: self.profile.maximum_diagnostic_bytes,
            })?;
            let result = child.wait(&mut || false)?;
            (result, None)
        };
        let process_id = result.process_id;
        let stdout = retain_stream(self.evidence, &result.stdout)?;
        let stderr = retain_stream(self.evidence, &result.stderr)?;
        let text_bytes = self.evidence.read_verified(
            stdout.retained_evidence_sha256,
            stdout.retained_bytes,
            self.profile.maximum_text_bytes as u64,
        )?;
        let process_passed = result.termination == BoundedCommandTermination::Completed
            && result.exit_code == Some(0)
            && !stdout.truncated
            && !stderr.truncated;
        let text_result = String::from_utf8(text_bytes.clone());
        let parser_passed = process_passed && text_result.is_ok();
        let (text_sha, text_length) = if parser_passed {
            let retained = self.evidence.put_bytes(&text_bytes)?;
            (Some(retained.sha256), Some(retained.bytes))
        } else {
            (None, None)
        };
        let mut execution = WindowsPdfTextExecutionReceipt {
            version: WINDOWS_PDF_TEXT_EXECUTION_RECEIPT_VERSION,
            runtime_receipt_sha256: digest_json(&self.runtime_receipt)?,
            input_sha256: Sha256Digest::hash(pdf),
            input_bytes,
            process: WindowsPdfProcessReceipt {
                execution_host: "windows".into(),
                mode: self.profile.mode,
                parser: self.profile.parser.clone(),
                arguments,
                working_directory: temporary.path().canonicalize()?,
                process_id,
                elapsed_ms: result.elapsed_ms,
                termination: match result.termination {
                    BoundedCommandTermination::Completed => "completed",
                    BoundedCommandTermination::Cancelled => "cancelled",
                    BoundedCommandTermination::TimedOut => "timed_out",
                }
                .into(),
                exit_code: result.exit_code,
                forced_kill: result.forced_kill,
                descendant_cleanup_error: result.process_group_kill_error,
                stdout,
                stderr,
            },
            extracted_text_sha256: text_sha,
            extracted_text_bytes: text_length,
            passed: parser_passed,
            scoped_execution_sha256,
            integrity_sha256: zero_digest(),
        };
        execution.integrity_sha256 = digest_json(&execution)?;
        let retained = self.evidence.put_bytes(&serde_json::to_vec(&execution)?)?;
        *self
            .last_execution_receipt_sha256
            .lock()
            .map_err(|_| WindowsPdfTextExtractorError::StatePoisoned)? = Some(retained.sha256);
        if !process_passed {
            return Err(process_failure(&execution.process));
        }
        Ok(PdfTextExtraction {
            text: text_result?,
            extractor_revision: self.profile.extractor_revision.clone(),
        })
    }
}
impl PdfTextExtractor for WindowsPdfTextExtractor<'_> {
    fn extract_text(&self, pdf: &[u8]) -> Result<PdfTextExtraction, PdfExtractionFailure> {
        self.extract_inner(pdf).map_err(|error| {
            let mut message = error.to_string();
            if message.len() > MAXIMUM_FAILURE_BYTES {
                let end = message.floor_char_boundary(MAXIMUM_FAILURE_BYTES);
                message.truncate(end);
            }
            PdfExtractionFailure {
                code: error.code().into(),
                message,
            }
        })
    }
}
fn retain_stream(
    evidence: &EvidenceStore,
    stream: &BoundedStreamReceipt,
) -> Result<ProcessStreamOutput, WindowsPdfTextExtractorError> {
    let retained = stream.retained_bytes();
    let receipt = evidence.put_bytes(&retained)?;
    Ok(ProcessStreamOutput {
        head_text: String::from_utf8_lossy(&stream.head).into_owned(),
        tail_text: String::from_utf8_lossy(&stream.tail).into_owned(),
        total_bytes: stream.total_bytes,
        retained_bytes: retained.len() as u64,
        truncated: stream.truncated,
        retained_sha256: Sha256Digest::hash(&retained),
        retained_evidence_sha256: receipt.sha256,
    })
}
fn validate_profile(
    profile: &WindowsPdfTextExtractorProfile,
) -> Result<(), WindowsPdfTextExtractorError> {
    if profile.version != WINDOWS_PDF_TEXT_EXTRACTOR_PROFILE_VERSION
        || profile.extractor_revision.trim().is_empty()
        || profile.extractor_revision.len() > 256
        || profile.poppler_version.trim().is_empty()
        || profile.artifact_url.trim().is_empty()
        || profile.artifact_sha256 == zero_digest()
        || !matches!(profile.build_commit.len(), 40 | 64)
        || !profile.build_commit.bytes().all(|c| c.is_ascii_hexdigit())
        || profile.parser.name != "pdftotext"
        || !profile.parser.path.is_absolute() || !profile.runtime_tree.root.is_absolute() || !profile.scratch_root.is_absolute()
        || !profile.parser.path.starts_with(&profile.runtime_tree.root)
        || profile.scratch_root.starts_with(&profile.runtime_tree.root)
        || profile.runtime_tree.root.starts_with(&profile.scratch_root)
        || !profile.scratch_root.is_dir()
        || profile.timeout_ms == 0
        || profile.timeout_ms > local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS
        || profile.terminate_grace_ms == 0
        || profile.terminate_grace_ms > 30_000
        || profile.maximum_pdf_bytes == 0
        || profile.maximum_pdf_bytes > MAXIMUM_PDF_BYTES
        || profile.maximum_text_bytes == 0
        || profile.maximum_text_bytes > MAXIMUM_TEXT_BYTES
        || profile.maximum_diagnostic_bytes == 0
        || profile.maximum_diagnostic_bytes > MAXIMUM_DIAGNOSTIC_BYTES
    {
        return Err(WindowsPdfTextExtractorError::InvalidProfile(
            "shape, artifact identity, mode or limits",
        ));
    }
    Ok(())
}
fn configuration_digest(
    profile: &WindowsPdfTextExtractorProfile,
) -> Result<Sha256Digest, WindowsPdfTextExtractorError> {
    digest_json(&("windows-pdf-text-extractor-configuration-v1", profile))
}
fn policy_digest(
    profile: &WindowsPdfTextExtractorProfile,
) -> Result<Sha256Digest, WindowsPdfTextExtractorError> {
    digest_json(&(
        if profile.mode == WindowsAccessMode::Full {
            "windows-pdf-native-full-v1"
        } else {
            "windows-pdf-native-limited-scoped-v1"
        },
        profile.mode,
        &profile.scratch_root,
        &profile.parser,
        &profile.runtime_tree,
        &profile.fixed_environment,
    ))
}
fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, WindowsPdfTextExtractorError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}
const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}
fn process_failure(process: &WindowsPdfProcessReceipt) -> WindowsPdfTextExtractorError {
    match process.termination.as_str() {
        "timed_out" => WindowsPdfTextExtractorError::TimedOut,
        "cancelled" => WindowsPdfTextExtractorError::Cancelled,
        _ if process.stdout.truncated => WindowsPdfTextExtractorError::OutputLimit,
        _ if process.stderr.truncated => WindowsPdfTextExtractorError::DiagnosticLimit,
        _ => WindowsPdfTextExtractorError::ParserExit(process.exit_code),
    }
}
pub(crate) fn verify_owner_upload(
    evidence: &EvidenceStore,
    origin: &super::scoped_windows::ScopedOwnerIngress,
    pdf: &[u8],
) -> Result<(), WindowsPdfTextExtractorError> {
    if origin.payload_sha256 != Sha256Digest::hash(pdf) {
        return Err(super::scoped_windows::ScopedInvocationError::Invalid(
            "owner upload payload changed",
        )
        .into());
    }
    let receipt = evidence.verify(origin.upload_receipt_sha256)?;
    let bytes = evidence.read_verified(origin.upload_receipt_sha256, receipt.bytes, 64 * 1024)?;
    let upload: serde_json::Value = serde_json::from_slice(&bytes)?;
    let expected_path = upload
        .get("name")
        .and_then(serde_json::Value::as_str)
        .map(|name| format!("attachments/{}/{}", origin.upload_id, name));
    if expected_path.is_none()
        || upload.get("id").and_then(serde_json::Value::as_str) != Some(origin.upload_id.as_str())
        || upload.get("sha256").and_then(serde_json::Value::as_str)
            != Some(origin.payload_sha256.to_string().as_str())
        || upload.get("size").and_then(serde_json::Value::as_u64) != Some(pdf.len() as u64)
        || expected_path.as_deref() != upload.get("path").and_then(serde_json::Value::as_str)
    {
        return Err(super::scoped_windows::ScopedInvocationError::Invalid(
            "owner upload receipt/payload mismatch",
        )
        .into());
    }
    evidence.verify(origin.payload_sha256)?;
    Ok(())
}

#[derive(Debug, Error)]
pub enum WindowsPdfTextExtractorError {
    #[error(
        "Limited PDF extraction is not wired to its isolated Windows helper yet; no parser was run with Full access"
    )]
    UnsupportedAccessMode,
    #[error(transparent)]
    ScopedInvocation(#[from] super::scoped_windows::ScopedInvocationError),
    #[error("invalid native Windows PDF extractor profile: {0}")]
    InvalidProfile(&'static str),
    #[error("PDF input is empty or exceeds the admitted bound")]
    InputLimit,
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
    #[error("native PDF parser identity failed: {0}")]
    Process(#[from] super::native_windows::WindowsProcessError),
    #[error("native PDF runtime tree changed: {0}")]
    RuntimeTree(#[from] super::RuntimeTreeError),
    #[error("native PDF process failed: {0}")]
    Bounded(#[from] BoundedCommandError),
    #[error("PDF evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("PDF receipt serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("PDF scratch I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("PDF text is not valid UTF-8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}
impl WindowsPdfTextExtractorError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedAccessMode => "unsupported_access_mode",
            Self::ScopedInvocation(_) => "scoped_invocation_invalid",
            Self::InvalidProfile(_) => "invalid_runtime_profile",
            Self::InputLimit => "pdf_input_limit",
            Self::TimedOut => "pdf_timeout",
            Self::Cancelled => "pdf_cancelled",
            Self::OutputLimit => "pdf_output_limit",
            Self::DiagnosticLimit => "pdf_diagnostic_limit",
            Self::ParserExit(_) => "pdftotext_failed",
            Self::StatePoisoned => "adapter_state_failed",
            Self::Process(_) | Self::Bounded(_) => "native_process_failed",
            Self::RuntimeTree(_) => "runtime_identity_failed",
            Self::Evidence(_) => "evidence_failed",
            Self::Json(_) => "receipt_failed",
            Self::Io(_) => "adapter_io_failed",
            Self::Utf8(_) => "invalid_pdf_text_utf8",
        }
    }
}

#[cfg(test)]
mod limited_admission_tests {
    use super::*;
    #[test]
    fn limited_pdf_constructor_keeps_identity_checks_but_refuses_operation_before_effects() {
        let t = tempfile::tempdir().unwrap();
        let runtime = t.path().join("runtime");
        let scratch = t.path().join("scratch");
        std::fs::create_dir(&runtime).unwrap();
        std::fs::create_dir(&scratch).unwrap();
        let parser = runtime.join("pdftotext.exe");
        std::fs::copy(
            local_ai_host::windows_text::system_directory()
                .unwrap()
                .join("cmd.exe"),
            &parser,
        )
        .unwrap();
        let parser = parser.canonicalize().unwrap();
        let profile = WindowsPdfTextExtractorProfile {
            version: 1,
            mode: WindowsAccessMode::Full,
            extractor_revision: "receipt-only-no-PDF-executed".into(),
            poppler_version: "fixture".into(),
            artifact_url: "fixture://receipt-only".into(),
            artifact_sha256: Sha256Digest::hash(b"artifact-fixture"),
            build_commit: "1".repeat(40),
            parser: PinnedExecutable {
                name: "pdftotext".into(),
                sha256: Sha256Digest::hash(&std::fs::read(&parser).unwrap()),
                path: parser.clone(),
            },
            runtime_tree: super::super::measure_runtime_tree(
                &runtime.canonicalize().unwrap(),
                super::super::RuntimeTreeLimits::default(),
            )
            .unwrap(),
            scratch_root: scratch.canonicalize().unwrap(),
            fixed_environment: BTreeMap::new(),
            timeout_ms: 1000,
            terminate_grace_ms: 100,
            maximum_pdf_bytes: 1024,
            maximum_text_bytes: 1024,
            maximum_diagnostic_bytes: 1024,
        };
        let evidence = EvidenceStore::open(t.path().join("evidence")).unwrap();
        let full = WindowsPdfTextExtractor::new(profile.clone(), &evidence).unwrap();
        full.runtime_receipt().verify().unwrap();
        let mut unavailable = profile.clone();
        unavailable.parser.sha256 = Sha256Digest::hash(b"wrong executable pin");
        let configured = WindowsPdfTextExtractor::configured(unavailable, &evidence).unwrap();
        configured.runtime_receipt().verify().unwrap();
        assert!(configured.extract_text(b"%PDF fixture; must never run a parser").is_err());
        assert_eq!(configured.last_execution_receipt_sha256().unwrap(), None);
        assert_eq!(std::fs::read_dir(&scratch).unwrap().count(), 0);
        let mut limited = profile;
        limited.mode = WindowsAccessMode::Limited;
        let adapter = WindowsPdfTextExtractor::new(limited.clone(), &evidence).unwrap();
        adapter.runtime_receipt().verify().unwrap();
        let failure = adapter
            .extract_text(b"%PDF-fixture never executed")
            .unwrap_err();
        assert_eq!(failure.code, "unsupported_access_mode");
        assert!(failure
            .message
            .contains("no parser was run with Full access"));
        assert_eq!(std::fs::read_dir(&scratch).unwrap().count(), 0);
        assert_eq!(adapter.last_execution_receipt_sha256().unwrap(), None);
        limited.parser.sha256 = Sha256Digest::hash(b"wrong executable pin");
        assert!(WindowsPdfTextExtractor::new(limited, &evidence).is_err());
    }
    #[test]
    fn owner_upload_origin_requires_exact_retained_payload_and_original_receipt() {
        let t = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(t.path().join("evidence")).unwrap();
        let payload = b"%PDF synthetic owner custody only; no parser executed";
        let retained = evidence.put_bytes(payload).unwrap();
        let id = uuid::Uuid::now_v7().to_string();
        let receipt = serde_json::json!({"id":id,"name":"owner.pdf","size":payload.len(),"sha256":retained.sha256,"path":format!("attachments/{id}/owner.pdf")});
        let receipt = evidence
            .put_bytes(&serde_json::to_vec(&receipt).unwrap())
            .unwrap();
        let origin = super::super::scoped_windows::ScopedOwnerIngress {
            version: 1,
            execution_host_id: "owner-custody-component".into(),
            chat_id: uuid::Uuid::now_v7().to_string(),
            conversation_id: local_ai_core::ConversationId::new(),
            request_id: uuid::Uuid::now_v7().to_string(),
            upload_id: id,
            upload_receipt_sha256: receipt.sha256,
            payload_sha256: retained.sha256,
        };
        verify_owner_upload(&evidence, &origin, payload).unwrap();
        assert!(verify_owner_upload(&evidence, &origin, b"changed upload").is_err());
        let mut wrong = origin.clone();
        wrong.upload_id = uuid::Uuid::now_v7().to_string();
        assert!(verify_owner_upload(&evidence, &wrong, payload).is_err());
        wrong = origin;
        wrong.upload_receipt_sha256 = retained.sha256;
        assert!(verify_owner_upload(&evidence, &wrong, payload).is_err());
    }
}
