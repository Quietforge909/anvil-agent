use crate::BrowserEngineIdentity;
use local_ai_core::Sha256Digest;
use local_ai_host::filesystem::{Root, file_state};
use local_ai_store::{EvidenceError, EvidenceStore};
#[cfg(unix)]
use rustix::process::{Pid, Signal, kill_process_group};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};
use thiserror::Error;
use url::Url;
#[cfg(unix)]
type ProcessScope = Pid;
#[cfg(windows)]
type ProcessScope = local_ai_host::windows_job::WindowsJob;

const QA_PROTOCOL_VERSION: u32 = 1;
const MAXIMUM_WIRE_BYTES: usize = 4 * 1024 * 1024;
const MAXIMUM_STDERR_BYTES: usize = 64 * 1024;
const MAXIMUM_SCREENSHOT_BYTES: u64 = 16 * 1024 * 1024;
const MAXIMUM_PYTHON_ENVIRONMENT_FILES: usize = 20_000;
static RUN_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserQaNetworkPolicy {
    /// This deterministic generated-site QA profile is distinct from the
    /// platform's separately authorized public research/action browser.
    LoopbackSameOriginOnly,
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BrowserQaViewport {
    Desktop,
    Mobile,
    MobileReducedMotion,
}

impl BrowserQaViewport {
    const fn dimensions(self) -> (u32, u32, bool) {
        match self {
            Self::Desktop => (1_440, 900, false),
            Self::Mobile => (390, 844, false),
            Self::MobileReducedMotion => (390, 844, true),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Mobile => "mobile",
            Self::MobileReducedMotion => "mobile_reduced_motion",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserQaRole {
    Button,
    Checkbox,
    Combobox,
    Link,
    Radio,
    Tab,
    Textbox,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserQaAction {
    Click {
        role: BrowserQaRole,
        name: String,
    },
    Fill {
        role: BrowserQaRole,
        name: String,
        value: String,
    },
    Press {
        role: Option<BrowserQaRole>,
        name: Option<String>,
        key: String,
    },
    Scroll {
        amount: i32,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserQaRequest {
    pub version: u32,
    pub candidate_revision_sha256: Sha256Digest,
    pub requirements_sha256: Sha256Digest,
    pub target_url: String,
    pub viewports: Vec<BrowserQaViewport>,
    pub actions: Vec<BrowserQaAction>,
    pub required_text: Vec<String>,
    pub required_animations: Vec<String>,
    pub timeout_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BrowserQaProcessConfig {
    pub python_executable: PathBuf,
    pub expected_python_sha256: Sha256Digest,
    pub python_environment_root: PathBuf,
    pub expected_python_environment_sha256: Sha256Digest,
    pub adapter_script: PathBuf,
    pub expected_adapter_script_sha256: Sha256Digest,
    pub browser_executable: PathBuf,
    pub runtime_state_root: PathBuf,
    pub screenshot_staging_root: PathBuf,
    pub maximum_response_bytes: usize,
    pub maximum_screenshot_bytes: u64,
    pub maximum_process_timeout_ms: u64,
    pub terminate_grace_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserQaUrlEvidence {
    pub display_url: String,
    pub full_url_sha256: Sha256Digest,
    pub query_redacted: bool,
    pub fragment_redacted: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserQaActionResult {
    pub sequence: u32,
    pub kind: String,
    pub target: String,
    pub success: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserQaScreenshotReceipt {
    pub bytes: u64,
    pub sha256: Sha256Digest,
    pub evidence_sha256: Sha256Digest,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserQaViewportResult {
    pub viewport: BrowserQaViewport,
    pub width: u32,
    pub height: u32,
    pub reduced_motion: bool,
    pub title: String,
    pub final_url: BrowserQaUrlEvidence,
    pub http_status: Option<u16>,
    pub horizontal_overflow: bool,
    pub scroll_y: u64,
    pub body_text_excerpt: String,
    pub interactive_names: Vec<String>,
    pub active_animations: Vec<String>,
    pub missing_text: Vec<String>,
    pub missing_animations: Vec<String>,
    pub console_errors: Vec<String>,
    pub page_errors: Vec<String>,
    pub failed_requests: Vec<String>,
    pub blocked_external_requests: Vec<String>,
    pub actions: Vec<BrowserQaActionResult>,
    pub screenshot: BrowserQaScreenshotReceipt,
    pub elapsed_ms: u64,
    pub passed: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserQaReport {
    pub version: u32,
    pub network_policy: BrowserQaNetworkPolicy,
    pub engine: BrowserEngineIdentity,
    pub request_sha256: Sha256Digest,
    pub candidate_revision_sha256: Sha256Digest,
    pub requirements_sha256: Sha256Digest,
    pub target: BrowserQaUrlEvidence,
    pub target_origin: String,
    pub duration_ms: u64,
    pub process_stdout_sha256: Sha256Digest,
    pub process_stderr_sha256: Sha256Digest,
    pub viewports: Vec<BrowserQaViewportResult>,
    pub passed: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserQaReceipt {
    pub report: BrowserQaReport,
    pub report_sha256: Sha256Digest,
    pub report_evidence_sha256: Sha256Digest,
}

#[must_use]
pub fn playwright_qa_adapter_bundle_sha256(
    python_sha256: Sha256Digest,
    python_environment_sha256: Sha256Digest,
    adapter_script_sha256: Sha256Digest,
) -> Sha256Digest {
    Sha256Digest::hash(
        &serde_json::to_vec(&serde_json::json!({
            "protocol_version": QA_PROTOCOL_VERSION,
            "network_policy": BrowserQaNetworkPolicy::LoopbackSameOriginOnly,
            "python_sha256": python_sha256,
            "python_environment_sha256": python_environment_sha256,
            "adapter_script_sha256": adapter_script_sha256,
        }))
        .expect("fixed QA adapter identity serializes"),
    )
}

pub struct BrowserQaRunner<'a> {
    identity: BrowserEngineIdentity,
    config: BrowserQaProcessConfig,
    evidence: &'a EvidenceStore,
}

impl<'a> BrowserQaRunner<'a> {
    pub fn new(
        identity: BrowserEngineIdentity,
        config: BrowserQaProcessConfig,
        evidence: &'a EvidenceStore,
    ) -> Result<Self, BrowserQaError> {
        validate_config(&identity, &config)?;
        Ok(Self {
            identity,
            config,
            evidence,
        })
    }

    pub fn run(&self, request: &BrowserQaRequest) -> Result<BrowserQaReceipt, BrowserQaError> {
        // Recheck every executable and package byte immediately before use so
        // construction-time identity cannot become stale before a later run.
        validate_config(&self.identity, &self.config)?;
        let target = validate_request(request)?;
        let request_bytes = serde_json::to_vec(request)?;
        let request_sha256 = Sha256Digest::hash(&request_bytes);
        let sequence = RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let suffix = format!("{}-{sequence}", std::process::id());
        let screenshot_root = self
            .config
            .screenshot_staging_root
            .join(format!("browser-qa-{suffix}"));
        let runtime_root = self
            .config
            .runtime_state_root
            .join(format!("browser-qa-{suffix}"));
        fs::create_dir(&screenshot_root)?;
        if let Err(error) = fs::create_dir(&runtime_root) {
            fs::remove_dir(&screenshot_root)?;
            return Err(error.into());
        }

        let result = self.run_isolated(
            request,
            &request_bytes,
            request_sha256,
            &target,
            &screenshot_root,
            &runtime_root,
        );
        let screenshot_cleanup = fs::remove_dir_all(&screenshot_root);
        let runtime_cleanup = fs::remove_dir_all(&runtime_root);
        if let Err(error) = screenshot_cleanup.and(runtime_cleanup) {
            return Err(BrowserQaError::Cleanup(error));
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn run_isolated(
        &self,
        request: &BrowserQaRequest,
        request_bytes: &[u8],
        request_sha256: Sha256Digest,
        target: &ValidatedTarget,
        screenshot_root: &Path,
        runtime_root: &Path,
    ) -> Result<BrowserQaReceipt, BrowserQaError> {
        let output = run_adapter(
            &self.config,
            request_bytes,
            screenshot_root,
            runtime_root,
            request.timeout_ms,
        )?;
        let stdout_evidence = self.evidence.put_bytes(&output.stdout)?;
        let stderr_evidence = self.evidence.put_bytes(&output.stderr)?;
        let envelope: WireEnvelope = serde_json::from_slice(&output.stdout)?;
        if !output.success || !envelope.ok {
            let error = envelope.error.unwrap_or(WireError {
                code: "adapter_failed".into(),
                message: "adapter exited unsuccessfully".into(),
            });
            return Err(BrowserQaError::Adapter {
                code: error.code,
                message: error.message,
                stdout_sha256: stdout_evidence.sha256,
                stderr_sha256: stderr_evidence.sha256,
            });
        }
        let wire = envelope.result.ok_or(BrowserQaError::InvalidWire)?;
        validate_wire_identity(&self.identity, target, &wire)?;
        if wire.viewports.len() != request.viewports.len() {
            return Err(BrowserQaError::InvalidWire);
        }
        let mut viewports = Vec::with_capacity(wire.viewports.len());
        for (expected, observed) in request.viewports.iter().zip(wire.viewports) {
            viewports.push(self.admit_viewport(
                request,
                *expected,
                observed,
                target,
                screenshot_root,
            )?);
        }
        let passed = viewports.iter().all(|viewport| viewport.passed);
        if passed != wire.passed {
            return Err(BrowserQaError::InvalidWire);
        }
        let report = BrowserQaReport {
            version: QA_PROTOCOL_VERSION,
            network_policy: BrowserQaNetworkPolicy::LoopbackSameOriginOnly,
            engine: self.identity.clone(),
            request_sha256,
            candidate_revision_sha256: request.candidate_revision_sha256,
            requirements_sha256: request.requirements_sha256,
            target: url_evidence(&request.target_url)?,
            target_origin: target.origin.clone(),
            duration_ms: wire.duration_ms,
            process_stdout_sha256: stdout_evidence.sha256,
            process_stderr_sha256: stderr_evidence.sha256,
            viewports,
            passed,
        };
        let report_bytes = serde_json::to_vec(&report)?;
        let report_sha256 = Sha256Digest::hash(&report_bytes);
        let report_evidence = self.evidence.put_bytes(&report_bytes)?;
        if report_evidence.sha256 != report_sha256 {
            return Err(BrowserQaError::EvidenceDigestMismatch);
        }
        Ok(BrowserQaReceipt {
            report,
            report_sha256,
            report_evidence_sha256: report_evidence.sha256,
        })
    }

    fn admit_viewport(
        &self,
        request: &BrowserQaRequest,
        expected: BrowserQaViewport,
        wire: WireViewport,
        target: &ValidatedTarget,
        screenshot_root: &Path,
    ) -> Result<BrowserQaViewportResult, BrowserQaError> {
        let (width, height, reduced_motion) = expected.dimensions();
        if wire.viewport != expected
            || wire.width != width
            || wire.height != height
            || wire.reduced_motion != reduced_motion
            || wire.actions.len() != request.actions.len()
            || wire.elapsed_ms > self.config.maximum_process_timeout_ms
        {
            return Err(BrowserQaError::InvalidWire);
        }
        validate_wire_text(&wire)?;
        if wire
            .actions
            .iter()
            .zip(&request.actions)
            .any(|(observed, expected)| observed.kind != action_kind(expected))
            || wire
                .missing_text
                .iter()
                .any(|value| !request.required_text.contains(value))
            || wire
                .missing_animations
                .iter()
                .any(|value| !request.required_animations.contains(value))
        {
            return Err(BrowserQaError::InvalidWire);
        }
        let final_url = validate_final_url(&wire.final_url, target)?;
        let screenshot = retain_screenshot(
            self.evidence,
            &self.config,
            screenshot_root,
            expected,
            &wire.screenshot_path,
        )?;
        let derived_pass = wire.http_status.is_some_and(|status| status < 400)
            && !wire.horizontal_overflow
            && wire.missing_text.is_empty()
            && wire.missing_animations.is_empty()
            && wire.console_errors.is_empty()
            && wire.page_errors.is_empty()
            && wire.failed_requests.is_empty()
            && wire.actions.iter().all(|action| action.success);
        if derived_pass != wire.passed {
            return Err(BrowserQaError::InvalidWire);
        }
        Ok(BrowserQaViewportResult {
            viewport: expected,
            width,
            height,
            reduced_motion,
            title: wire.title,
            final_url,
            http_status: wire.http_status,
            horizontal_overflow: wire.horizontal_overflow,
            scroll_y: wire.scroll_y,
            body_text_excerpt: wire.body_text_excerpt,
            interactive_names: wire.interactive_names,
            active_animations: wire.active_animations,
            missing_text: wire.missing_text,
            missing_animations: wire.missing_animations,
            console_errors: wire.console_errors,
            page_errors: wire.page_errors,
            failed_requests: wire.failed_requests,
            blocked_external_requests: wire.blocked_external_requests,
            actions: wire.actions,
            screenshot,
            elapsed_ms: wire.elapsed_ms,
            passed: derived_pass,
        })
    }
}

struct ValidatedTarget {
    origin: String,
}

fn validate_request(request: &BrowserQaRequest) -> Result<ValidatedTarget, BrowserQaError> {
    if request.version != QA_PROTOCOL_VERSION
        || request.viewports.is_empty()
        || request.viewports.len() > 3
        || request.actions.len() > 12
        || request.required_text.len() > 20
        || request.required_animations.len() > 20
        || !(5_000..=60_000).contains(&request.timeout_ms)
        || request.viewports.iter().collect::<BTreeSet<_>>().len() != request.viewports.len()
    {
        return Err(BrowserQaError::InvalidRequest);
    }
    let target = validate_loopback_target(&request.target_url)?;
    if request
        .required_text
        .iter()
        .any(|value| !valid_text(value, 300))
        || request
            .required_animations
            .iter()
            .any(|value| !valid_css_identifier(value))
        || request.actions.iter().any(|action| !valid_action(action))
    {
        return Err(BrowserQaError::InvalidRequest);
    }
    Ok(target)
}

fn validate_loopback_target(value: &str) -> Result<ValidatedTarget, BrowserQaError> {
    if value.is_empty() || value.len() > 4_096 || value.contains('\0') {
        return Err(BrowserQaError::InvalidTarget);
    }
    let url = Url::parse(value).map_err(|_| BrowserQaError::InvalidTarget)?;
    let ip = url
        .host_str()
        .and_then(|host| host.parse::<IpAddr>().ok())
        .ok_or(BrowserQaError::InvalidTarget)?;
    if url.scheme() != "http"
        || !ip.is_loopback()
        || url.port().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(BrowserQaError::InvalidTarget);
    }
    Ok(ValidatedTarget {
        origin: url.origin().ascii_serialization(),
    })
}

fn valid_action(action: &BrowserQaAction) -> bool {
    match action {
        BrowserQaAction::Click { name, .. } => valid_text(name, 200),
        BrowserQaAction::Fill { role, name, value } => {
            matches!(role, BrowserQaRole::Textbox | BrowserQaRole::Combobox)
                && valid_text(name, 200)
                && value.len() <= 500
                && !value.contains('\0')
        }
        BrowserQaAction::Press { role, name, key } => {
            let target_valid = match (role, name) {
                (None, None) => true,
                (Some(_), Some(name)) => valid_text(name, 200),
                _ => false,
            };
            target_valid && allowed_key(key)
        }
        BrowserQaAction::Scroll { amount } => *amount != 0 && (-4_000..=4_000).contains(amount),
    }
}

const fn action_kind(action: &BrowserQaAction) -> &'static str {
    match action {
        BrowserQaAction::Click { .. } => "click",
        BrowserQaAction::Fill { .. } => "fill",
        BrowserQaAction::Press { .. } => "press",
        BrowserQaAction::Scroll { .. } => "scroll",
    }
}

fn allowed_key(value: &str) -> bool {
    matches!(
        value,
        "ArrowDown"
            | "ArrowLeft"
            | "ArrowRight"
            | "ArrowUp"
            | "Backspace"
            | "Delete"
            | "End"
            | "Enter"
            | "Escape"
            | "Home"
            | "PageDown"
            | "PageUp"
            | "Space"
            | "Tab"
    )
}

fn valid_text(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && !value.contains('\0')
        && !value.chars().any(char::is_control)
}

fn valid_css_identifier(value: &str) -> bool {
    let mut characters = value.chars();
    let Some(first) = characters.next() else {
        return false;
    };
    value.len() <= 100
        && !first.is_ascii_digit()
        && (first.is_ascii_alphabetic() || matches!(first, '_' | '-'))
        && characters
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
}

fn validate_config(
    identity: &BrowserEngineIdentity,
    config: &BrowserQaProcessConfig,
) -> Result<(), BrowserQaError> {
    if config.maximum_response_bytes == 0
        || config.maximum_response_bytes > MAXIMUM_WIRE_BYTES
        || config.maximum_screenshot_bytes == 0
        || config.maximum_screenshot_bytes > MAXIMUM_SCREENSHOT_BYTES
        || !(5_000..=120_000).contains(&config.maximum_process_timeout_ms)
        || !(100..=10_000).contains(&config.terminate_grace_ms)
    {
        return Err(BrowserQaError::InvalidConfig);
    }
    validate_regular_file(&config.python_executable, config.expected_python_sha256)?;
    let python_environment_sha256 =
        browser_qa_python_environment_sha256(&config.python_environment_root)?;
    if python_environment_sha256 != config.expected_python_environment_sha256 {
        return Err(BrowserQaError::PythonEnvironmentHashMismatch {
            expected: config.expected_python_environment_sha256,
            actual: python_environment_sha256,
        });
    }
    validate_regular_file(
        &config.adapter_script,
        config.expected_adapter_script_sha256,
    )?;
    validate_regular_file(&config.browser_executable, identity.runtime_sha256)?;
    validate_directory(&config.runtime_state_root)?;
    validate_directory(&config.screenshot_staging_root)?;
    if paths_overlap(&config.runtime_state_root, &config.screenshot_staging_root)
        || paths_overlap(&config.runtime_state_root, &config.python_environment_root)
        || paths_overlap(
            &config.screenshot_staging_root,
            &config.python_environment_root,
        )
    {
        return Err(BrowserQaError::InvalidConfig);
    }
    if identity.adapter_sha256
        != playwright_qa_adapter_bundle_sha256(
            config.expected_python_sha256,
            config.expected_python_environment_sha256,
            config.expected_adapter_script_sha256,
        )
    {
        return Err(BrowserQaError::AdapterBundleMismatch);
    }
    Ok(())
}

fn paths_overlap(left: &Path, right: &Path) -> bool {
    left == right || left.starts_with(right) || right.starts_with(left)
}

fn validate_regular_file(path: &Path, expected: Sha256Digest) -> Result<(), BrowserQaError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || !local_ai_host::is_canonical_path(path)?
    {
        return Err(BrowserQaError::InvalidPath);
    }
    let actual = sha256_file(path)?;
    if actual != expected {
        return Err(BrowserQaError::FileHashMismatch {
            path: path.to_owned(),
            expected,
            actual,
        });
    }
    Ok(())
}

fn validate_directory(path: &Path) -> Result<(), BrowserQaError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || !local_ai_host::is_canonical_path(path)?
    {
        return Err(BrowserQaError::InvalidPath);
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<Sha256Digest, BrowserQaError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(Sha256Digest::from_bytes(hasher.finalize().into()))
}

#[derive(Serialize)]
struct PythonEnvironmentEntry {
    path: String,
    bytes: u64,
    sha256: Sha256Digest,
}

/// Hash every path and byte in an exact, immutable Python package root.
///
/// The QA runner does not trust a Python executable hash alone: imported
/// Playwright, greenlet, pyee, and typing-extension files are part of the
/// adapter identity. Symlinks, special files, cross-filesystem traversal, and
/// unstable reads fail closed.
pub fn browser_qa_python_environment_sha256(root: &Path) -> Result<Sha256Digest, BrowserQaError> {
    validate_directory(root)?;
    let source = Root::open(root)?;
    let root_device = source.identity()?.device;
    let mut pending = vec![root.to_owned()];
    let mut entries = Vec::new();
    while let Some(directory) = pending.pop() {
        for item in fs::read_dir(&directory)? {
            let path = item?.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() || !local_ai_host::is_canonical_path(&path)? {
                return Err(BrowserQaError::InvalidPythonEnvironment);
            }
            if metadata.is_dir() {
                if Root::open(&path)?.identity()?.device != root_device {
                    return Err(BrowserQaError::InvalidPythonEnvironment);
                }
                pending.push(path);
                continue;
            }
            if !metadata.is_file() {
                return Err(BrowserQaError::InvalidPythonEnvironment);
            }
            let relative = path
                .strip_prefix(root)
                .map_err(|_| BrowserQaError::InvalidPythonEnvironment)?
                .to_str()
                .ok_or(BrowserQaError::InvalidPythonEnvironment)?
                .replace(std::path::MAIN_SEPARATOR, "/");
            if relative.is_empty() || relative.contains('\0') {
                return Err(BrowserQaError::InvalidPythonEnvironment);
            }
            let (mut file, before) = source
                .open_read(&relative)
                .map_err(|_| BrowserQaError::InvalidPythonEnvironment)?;
            if before.links != 1 || before.device != root_device {
                return Err(BrowserQaError::InvalidPythonEnvironment);
            }
            let mut hasher = Sha256::new();
            let mut buffer = [0; 64 * 1024];
            loop {
                let count = file.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                hasher.update(&buffer[..count]);
            }
            let sha256 = Sha256Digest::from_bytes(hasher.finalize().into());
            let (_, after) = source
                .open_read(&relative)
                .map_err(|_| BrowserQaError::PythonEnvironmentChanged)?;
            if before != after || file_state(&file)? != before {
                return Err(BrowserQaError::PythonEnvironmentChanged);
            }
            entries.push(PythonEnvironmentEntry {
                path: relative,
                bytes: u64::try_from(before.size)
                    .map_err(|_| BrowserQaError::InvalidPythonEnvironment)?,
                sha256,
            });
            if entries.len() > MAXIMUM_PYTHON_ENVIRONMENT_FILES {
                return Err(BrowserQaError::InvalidPythonEnvironment);
            }
        }
    }
    if entries.is_empty() {
        return Err(BrowserQaError::InvalidPythonEnvironment);
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    let manifest = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "files": entries,
    }))?;
    Ok(Sha256Digest::hash(&manifest))
}

struct AdapterOutput {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run_adapter(
    config: &BrowserQaProcessConfig,
    request_bytes: &[u8],
    screenshot_root: &Path,
    runtime_root: &Path,
    timeout_ms: u64,
) -> Result<AdapterOutput, BrowserQaError> {
    let mut command = Command::new(&config.python_executable);
    command
        .args(crate::ISOLATED_JSON_PYTHON_FLAGS)
        .arg("-B")
        .arg(&config.adapter_script)
        .arg("--browser-executable")
        .arg(&config.browser_executable)
        .arg("--screenshot-root")
        .arg(screenshot_root)
        .current_dir(runtime_root)
        .env_clear()
        .env("HOME", runtime_root)
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .env("PATH", "/usr/bin:/bin")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("TZ", "UTC")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    let (mut child, process_group) = {
        let child = command.process_group(0).spawn()?;
        let group = Pid::from_child(&child);
        (child, group)
    };
    #[cfg(windows)]
    let (mut child, process_group) = {
        let system_root = std::env::var_os("SystemRoot").ok_or(BrowserQaError::InvalidConfig)?;
        command
            .env("SystemRoot", &system_root)
            .env("WINDIR", system_root)
            .env("USERPROFILE", runtime_root)
            .env("TEMP", runtime_root)
            .env("TMP", runtime_root)
            .env("PYTHONIOENCODING", "utf-8");
        ProcessScope::spawn(&mut command)?
    };
    let Some(mut stdin) = child.stdin.take() else {
        kill_and_reap(&mut child, &process_group);
        return Err(BrowserQaError::MissingPipe);
    };
    let Some(stdout) = child.stdout.take() else {
        kill_and_reap(&mut child, &process_group);
        return Err(BrowserQaError::MissingPipe);
    };
    let Some(stderr) = child.stderr.take() else {
        kill_and_reap(&mut child, &process_group);
        return Err(BrowserQaError::MissingPipe);
    };
    if let Err(error) = stdin
        .write_all(request_bytes)
        .and_then(|()| stdin.write_all(b"\n"))
    {
        drop(stdin);
        kill_and_reap(&mut child, &process_group);
        return Err(error.into());
    }
    drop(stdin);
    let stdout_limit = config.maximum_response_bytes;
    let stdout_reader = thread::spawn(move || read_bounded(stdout, stdout_limit));
    let stderr_reader = thread::spawn(move || read_bounded(stderr, MAXIMUM_STDERR_BYTES));
    let effective_timeout = timeout_ms
        .checked_add(30_000)
        .ok_or(BrowserQaError::InvalidConfig)?
        .min(config.maximum_process_timeout_ms);
    let wait_result = wait_bounded(
        &mut child,
        &process_group,
        effective_timeout,
        config.terminate_grace_ms,
    );
    #[cfg(windows)]
    process_group.terminate(Duration::from_millis(config.terminate_grace_ms.max(1)))?;
    let stdout = stdout_reader
        .join()
        .map_err(|_| BrowserQaError::ReaderPanicked)??;
    let stderr = stderr_reader
        .join()
        .map_err(|_| BrowserQaError::ReaderPanicked)??;
    let status = wait_result?;
    Ok(AdapterOutput {
        success: status.success(),
        stdout,
        stderr,
    })
}

fn kill_and_reap(child: &mut Child, process_group: &ProcessScope) {
    #[cfg(unix)]
    let _ = kill_process_group(*process_group, Signal::KILL);
    #[cfg(windows)]
    let _ = process_group.terminate(Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
}

fn read_bounded(mut reader: impl Read, maximum: usize) -> Result<Vec<u8>, BrowserQaError> {
    let mut output = Vec::new();
    reader
        .by_ref()
        .take(u64::try_from(maximum).map_err(|_| BrowserQaError::OutputTooLarge)? + 1)
        .read_to_end(&mut output)?;
    if output.len() > maximum {
        return Err(BrowserQaError::OutputTooLarge);
    }
    Ok(output)
}

fn wait_bounded(
    child: &mut Child,
    process_group: &ProcessScope,
    timeout_ms: u64,
    grace_ms: u64,
) -> Result<std::process::ExitStatus, BrowserQaError> {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if started.elapsed() >= Duration::from_millis(timeout_ms) {
            #[cfg(unix)]
            let _ = kill_process_group(*process_group, Signal::TERM);
            #[cfg(windows)]
            let _ = process_group.terminate(Duration::from_millis(grace_ms.max(1)));
            let grace_started = Instant::now();
            while grace_started.elapsed() < Duration::from_millis(grace_ms) {
                if let Some(status) = child.try_wait()? {
                    return Err(BrowserQaError::TimedOut {
                        exit_status: status.code(),
                    });
                }
                thread::sleep(Duration::from_millis(10));
            }
            #[cfg(unix)]
            let _ = kill_process_group(*process_group, Signal::KILL);
            #[cfg(windows)]
            let _ = process_group.terminate(Duration::from_secs(5));
            let _ = child.kill();
            let status = child.wait()?;
            return Err(BrowserQaError::TimedOut {
                exit_status: status.code(),
            });
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn validate_wire_identity(
    identity: &BrowserEngineIdentity,
    target: &ValidatedTarget,
    wire: &WireReport,
) -> Result<(), BrowserQaError> {
    if wire.adapter_protocol_version != QA_PROTOCOL_VERSION
        || wire.network_policy != BrowserQaNetworkPolicy::LoopbackSameOriginOnly
        || wire.playwright_version != identity.adapter_version
        || wire.browser_version != identity.runtime_version
        || wire.target_origin != target.origin
        || wire.duration_ms > 120_000
    {
        return Err(BrowserQaError::RuntimeIdentityMismatch);
    }
    Ok(())
}

fn validate_wire_text(wire: &WireViewport) -> Result<(), BrowserQaError> {
    if wire.title.len() > 300
        || wire.body_text_excerpt.len() > 4_000
        || wire.title.contains('\0')
        || wire.body_text_excerpt.contains('\0')
        || wire.interactive_names.len() > 128
        || wire.active_animations.len() > 128
        || wire.missing_text.len() > 20
        || wire.missing_animations.len() > 20
        || wire.console_errors.len() > 20
        || wire.page_errors.len() > 20
        || wire.failed_requests.len() > 20
        || wire.blocked_external_requests.len() > 20
        || wire.actions.len() > 12
        || wire.actions.iter().enumerate().any(|(index, action)| {
            usize::try_from(action.sequence).ok() != Some(index + 1)
                || !valid_text(&action.kind, 32)
                || !valid_text(&action.target, 500)
                || !valid_text(&action.detail, 1_000)
        })
        || wire
            .interactive_names
            .iter()
            .any(|value| !valid_text(value, 300))
        || wire
            .active_animations
            .iter()
            .any(|value| !valid_text(value, 100))
        || [
            &wire.missing_text,
            &wire.missing_animations,
            &wire.console_errors,
            &wire.page_errors,
            &wire.failed_requests,
            &wire.blocked_external_requests,
        ]
        .into_iter()
        .flatten()
        .any(|value| !valid_text(value, 1_000))
    {
        return Err(BrowserQaError::InvalidWire);
    }
    Ok(())
}

fn validate_final_url(
    value: &str,
    target: &ValidatedTarget,
) -> Result<BrowserQaUrlEvidence, BrowserQaError> {
    let parsed = Url::parse(value).map_err(|_| BrowserQaError::InvalidWire)?;
    if parsed.origin().ascii_serialization() != target.origin {
        return Err(BrowserQaError::NetworkScopeViolation);
    }
    url_evidence(value)
}

fn url_evidence(value: &str) -> Result<BrowserQaUrlEvidence, BrowserQaError> {
    if value.len() > 16 * 1024 || value.contains('\0') {
        return Err(BrowserQaError::InvalidWire);
    }
    let mut parsed = Url::parse(value).map_err(|_| BrowserQaError::InvalidWire)?;
    let query_redacted = parsed.query().is_some();
    let fragment_redacted = parsed.fragment().is_some();
    parsed.set_query(None);
    parsed.set_fragment(None);
    Ok(BrowserQaUrlEvidence {
        display_url: parsed.to_string(),
        full_url_sha256: Sha256Digest::hash(value.as_bytes()),
        query_redacted,
        fragment_redacted,
    })
}

fn retain_screenshot(
    evidence: &EvidenceStore,
    config: &BrowserQaProcessConfig,
    screenshot_root: &Path,
    viewport: BrowserQaViewport,
    reported_path: &Path,
) -> Result<BrowserQaScreenshotReceipt, BrowserQaError> {
    let expected_path = screenshot_root.join(format!("{}.png", viewport.label()));
    if reported_path != expected_path {
        return Err(BrowserQaError::InvalidScreenshot);
    }
    let root = Root::open(screenshot_root)?;
    let name = format!("{}.png", viewport.label());
    let (mut file, before) = root
        .open_read(&name)
        .map_err(|_| BrowserQaError::InvalidScreenshot)?;
    if before.links != 1
        || before.size <= 0
        || u64::try_from(before.size).unwrap_or(u64::MAX) > config.maximum_screenshot_bytes
    {
        return Err(BrowserQaError::InvalidScreenshot);
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(config.maximum_screenshot_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    let (_, after) = root
        .open_read(&name)
        .map_err(|_| BrowserQaError::ScreenshotChanged)?;
    if before != after
        || file_state(&file)? != before
        || i64::try_from(bytes.len()).ok() != Some(before.size)
    {
        return Err(BrowserQaError::ScreenshotChanged);
    }
    let (width, height) = png_dimensions(&bytes)?;
    let expected = viewport.dimensions();
    if (width, height) != (expected.0, expected.1) {
        return Err(BrowserQaError::InvalidScreenshot);
    }
    let retained = evidence.put_bytes(&bytes)?;
    let sha256 = Sha256Digest::hash(&bytes);
    if retained.sha256 != sha256 {
        return Err(BrowserQaError::EvidenceDigestMismatch);
    }
    fs::remove_file(reported_path)?;
    Ok(BrowserQaScreenshotReceipt {
        bytes: u64::try_from(before.size).map_err(|_| BrowserQaError::InvalidScreenshot)?,
        sha256,
        evidence_sha256: retained.sha256,
        width,
        height,
    })
}

fn png_dimensions(bytes: &[u8]) -> Result<(u32, u32), BrowserQaError> {
    if bytes.len() < 24 || &bytes[..8] != b"\x89PNG\r\n\x1a\n" || &bytes[12..16] != b"IHDR" {
        return Err(BrowserQaError::InvalidScreenshot);
    }
    let width = u32::from_be_bytes(bytes[16..20].try_into().expect("PNG width is four bytes"));
    let height = u32::from_be_bytes(bytes[20..24].try_into().expect("PNG height is four bytes"));
    if width == 0 || height == 0 {
        return Err(BrowserQaError::InvalidScreenshot);
    }
    Ok((width, height))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEnvelope {
    ok: bool,
    result: Option<WireReport>,
    error: Option<WireError>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireError {
    code: String,
    message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireReport {
    adapter_protocol_version: u32,
    network_policy: BrowserQaNetworkPolicy,
    playwright_version: String,
    browser_version: String,
    target_origin: String,
    duration_ms: u64,
    passed: bool,
    viewports: Vec<WireViewport>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireViewport {
    viewport: BrowserQaViewport,
    width: u32,
    height: u32,
    reduced_motion: bool,
    title: String,
    final_url: String,
    http_status: Option<u16>,
    horizontal_overflow: bool,
    scroll_y: u64,
    body_text_excerpt: String,
    interactive_names: Vec<String>,
    active_animations: Vec<String>,
    missing_text: Vec<String>,
    missing_animations: Vec<String>,
    console_errors: Vec<String>,
    page_errors: Vec<String>,
    failed_requests: Vec<String>,
    blocked_external_requests: Vec<String>,
    actions: Vec<BrowserQaActionResult>,
    screenshot_path: PathBuf,
    elapsed_ms: u64,
    passed: bool,
}

#[derive(Debug, Error)]
pub enum BrowserQaError {
    #[error("browser QA request is invalid")]
    InvalidRequest,
    #[error("browser QA target is not one exact loopback HTTP URL")]
    InvalidTarget,
    #[error("browser QA process configuration is invalid")]
    InvalidConfig,
    #[error("browser QA path is not one exact canonical file or directory")]
    InvalidPath,
    #[error("browser QA adapter bundle identity differs")]
    AdapterBundleMismatch,
    #[error("browser QA Python package environment is invalid")]
    InvalidPythonEnvironment,
    #[error("browser QA Python package environment changed while being hashed")]
    PythonEnvironmentChanged,
    #[error(
        "browser QA Python package environment hash mismatch: expected {expected}, observed {actual}"
    )]
    PythonEnvironmentHashMismatch {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error(
        "browser QA admitted file hash mismatch at {path}: expected {expected}, observed {actual}"
    )]
    FileHashMismatch {
        path: PathBuf,
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("browser QA process pipe is unavailable")]
    MissingPipe,
    #[error("browser QA process output exceeded its bound")]
    OutputTooLarge,
    #[error("browser QA output reader panicked")]
    ReaderPanicked,
    #[error("browser QA process timed out; post-termination status {exit_status:?}")]
    TimedOut { exit_status: Option<i32> },
    #[error(
        "browser QA adapter failed {code}: {message}; stdout {stdout_sha256}, stderr {stderr_sha256}"
    )]
    Adapter {
        code: String,
        message: String,
        stdout_sha256: Sha256Digest,
        stderr_sha256: Sha256Digest,
    },
    #[error("browser QA wire response is invalid")]
    InvalidWire,
    #[error("browser QA runtime identity differs from its admitted profile")]
    RuntimeIdentityMismatch,
    #[error("browser QA final page escaped the exact loopback origin")]
    NetworkScopeViolation,
    #[error("browser QA screenshot is invalid")]
    InvalidScreenshot,
    #[error("browser QA screenshot changed while being admitted")]
    ScreenshotChanged,
    #[error("browser QA evidence digest differs from the verified bytes")]
    EvidenceDigestMismatch,
    #[error("browser QA cleanup failed: {0}")]
    Cleanup(io::Error),
    #[error("browser QA filesystem or process I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("browser QA JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("browser QA evidence failed: {0}")]
    Evidence(#[from] EvidenceError),
}

#[cfg(test)]
mod tests {
    use super::{
        BrowserQaAction, BrowserQaError, BrowserQaProcessConfig, BrowserQaRequest, BrowserQaRole,
        BrowserQaViewport, browser_qa_python_environment_sha256,
        playwright_qa_adapter_bundle_sha256, png_dimensions, retain_screenshot, url_evidence,
        validate_request,
    };
    use local_ai_core::Sha256Digest;
    use local_ai_store::EvidenceStore;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    use std::{fs, path::Path};
    #[cfg(windows)]
    fn symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) -> std::io::Result<()> {
        let link = link.as_ref();
        let target = link.parent().unwrap().join(target);
        let status = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(link)
            .arg(target.parent().unwrap())
            .output()?;
        if status.status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other("test junction creation failed"))
        }
    }

    fn request() -> BrowserQaRequest {
        BrowserQaRequest {
            version: 1,
            candidate_revision_sha256: Sha256Digest::hash(b"candidate"),
            requirements_sha256: Sha256Digest::hash(b"requirements"),
            target_url: "http://127.0.0.1:18080/index.html".into(),
            viewports: vec![
                BrowserQaViewport::Desktop,
                BrowserQaViewport::Mobile,
                BrowserQaViewport::MobileReducedMotion,
            ],
            actions: vec![BrowserQaAction::Click {
                role: BrowserQaRole::Button,
                name: "Run checks".into(),
            }],
            required_text: vec!["complete".into()],
            required_animations: vec!["orbit-pulse".into()],
            timeout_ms: 30_000,
        }
    }

    #[test]
    fn request_is_loopback_only_and_rejects_ambiguous_behavior() {
        validate_request(&request()).expect("exact loopback request");
        for target in [
            "https://example.com/index.html",
            "http://localhost:18080/index.html",
            "http://127.0.0.1/index.html",
            "http://127.0.0.1:18080/index.html?secret=value",
        ] {
            let mut invalid = request();
            invalid.target_url = target.into();
            assert!(matches!(
                validate_request(&invalid),
                Err(BrowserQaError::InvalidTarget)
            ));
        }

        let mut duplicate = request();
        duplicate.viewports.push(BrowserQaViewport::Desktop);
        assert!(matches!(
            validate_request(&duplicate),
            Err(BrowserQaError::InvalidRequest)
        ));

        let mut invalid_action = request();
        invalid_action.actions = vec![BrowserQaAction::Fill {
            role: BrowserQaRole::Button,
            name: "Run checks".into(),
            value: "unsafe shape".into(),
        }];
        assert!(matches!(
            validate_request(&invalid_action),
            Err(BrowserQaError::InvalidRequest)
        ));
    }

    #[test]
    fn url_evidence_redacts_query_and_fragment_while_binding_full_value() {
        let value = "http://127.0.0.1:18080/result?token=hidden#private";
        let evidence = url_evidence(value).expect("URL evidence");
        assert_eq!(evidence.display_url, "http://127.0.0.1:18080/result");
        assert!(evidence.query_redacted);
        assert!(evidence.fragment_redacted);
        assert_eq!(
            evidence.full_url_sha256,
            Sha256Digest::hash(value.as_bytes())
        );
    }

    fn png(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&[0; 32]);
        bytes
    }

    fn config(root: &Path) -> BrowserQaProcessConfig {
        BrowserQaProcessConfig {
            python_executable: root.join("python"),
            expected_python_sha256: Sha256Digest::hash(b"python"),
            python_environment_root: root.join("python-environment"),
            expected_python_environment_sha256: Sha256Digest::hash(b"python-environment"),
            adapter_script: root.join("adapter"),
            expected_adapter_script_sha256: Sha256Digest::hash(b"adapter"),
            browser_executable: root.join("browser"),
            runtime_state_root: root.join("runtime"),
            screenshot_staging_root: root.join("screenshots"),
            maximum_response_bytes: 1024,
            maximum_screenshot_bytes: 1024 * 1024,
            maximum_process_timeout_ms: 60_000,
            terminate_grace_ms: 1_000,
        }
    }

    #[test]
    fn screenshot_admission_is_exact_and_rejects_wrong_dimensions_or_symlinks() {
        let root = tempfile::tempdir().expect("root");
        let screenshot_root = root.path().join("screenshots");
        fs::create_dir(&screenshot_root).expect("screenshots");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let expected = screenshot_root.join("desktop.png");
        fs::write(&expected, png(1_440, 900)).expect("PNG");
        let receipt = retain_screenshot(
            &evidence,
            &config(root.path()),
            &screenshot_root,
            BrowserQaViewport::Desktop,
            &expected,
        )
        .expect("exact screenshot");
        assert_eq!(receipt.sha256, receipt.evidence_sha256);
        assert!(!expected.exists());

        fs::write(&expected, png(390, 844)).expect("wrong PNG");
        assert!(matches!(
            retain_screenshot(
                &evidence,
                &config(root.path()),
                &screenshot_root,
                BrowserQaViewport::Desktop,
                &expected,
            ),
            Err(BrowserQaError::InvalidScreenshot)
        ));
        fs::remove_file(&expected).expect("remove wrong PNG");
        let target = screenshot_root.join("target.png");
        fs::write(&target, png(1_440, 900)).expect("target PNG");
        symlink("target.png", &expected).expect("symlink");
        assert!(matches!(
            retain_screenshot(
                &evidence,
                &config(root.path()),
                &screenshot_root,
                BrowserQaViewport::Desktop,
                &expected,
            ),
            Err(BrowserQaError::InvalidScreenshot)
        ));
        assert_eq!(
            png_dimensions(&png(390, 844)).expect("PNG dimensions"),
            (390, 844)
        );
    }

    #[test]
    fn adapter_bundle_identity_changes_with_each_exact_input() {
        let python = Sha256Digest::hash(b"python");
        let environment = Sha256Digest::hash(b"environment");
        let adapter = Sha256Digest::hash(b"adapter");
        assert_ne!(
            playwright_qa_adapter_bundle_sha256(python, environment, adapter),
            playwright_qa_adapter_bundle_sha256(Sha256Digest::hash(b"other"), environment, adapter)
        );
        assert_ne!(
            playwright_qa_adapter_bundle_sha256(python, environment, adapter),
            playwright_qa_adapter_bundle_sha256(python, Sha256Digest::hash(b"other"), adapter)
        );
        assert_ne!(
            playwright_qa_adapter_bundle_sha256(python, environment, adapter),
            playwright_qa_adapter_bundle_sha256(python, environment, Sha256Digest::hash(b"other"))
        );
    }

    #[test]
    fn python_environment_identity_binds_paths_and_bytes_and_rejects_symlinks() {
        let root = tempfile::tempdir().expect("root");
        let environment = root.path().join("environment");
        fs::create_dir(&environment).expect("environment");
        fs::write(environment.join("module.py"), b"value = 1\n").expect("module");
        let first = browser_qa_python_environment_sha256(&environment).expect("first identity");
        fs::write(environment.join("module.py"), b"value = 2\n").expect("changed module");
        let second = browser_qa_python_environment_sha256(&environment).expect("second identity");
        assert_ne!(first, second);

        symlink("module.py", environment.join("alias.py")).expect("symlink");
        assert!(matches!(
            browser_qa_python_environment_sha256(&environment),
            Err(BrowserQaError::InvalidPythonEnvironment)
        ));
    }
}
