use crate::deepseek_v4::{EOS, ParseLimits};
use crate::{
    AdapterError, AdapterLimits, ColibriProcess, ColibriShutdownReceipt, ColibriStats,
    DeepSeekRequestError, DeepSeekV4RenderConfig, LaunchSpec, StderrSnapshot,
    parse_deepseek_v4_response, render_deepseek_v4_request,
};
use local_ai_core::{
    ArtifactManifest, ArtifactPromotionError, ArtifactPromotionReceipt, ArtifactProvider,
    ArtifactRepositoryType, ArtifactSnapshotReceipt, ContentPart, EgressPolicy, FinishReason,
    Locality, ModelAdapter, ModelIdentity, ModelIdentityError, ModelMessage, ModelRequest,
    ModelResponse, ModelRole, SamplingParameters, SamplingParametersError, Sha256Digest,
    TokenUsage, attest_promoted_artifact,
};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const DEEPSEEK_V4_MODEL: &str = "deepseek-ai/DeepSeek-V4-Flash-0731";
pub const DEEPSEEK_V4_MODEL_REVISION: &str = "7872f01b1d1fe23eabc4c98b48bffcef5a386062";
pub const COLIBRI_RUNTIME: &str = "JustVugg/colibri";
pub const COLIBRI_RUNTIME_REVISION: &str = "6546cdde7296f28771e2ba1a1d7c1d4b0cb550aa";
pub const COLIBRI_DEEPSEEK_V4_BINARY_BYTES: u64 = 362_224;
pub const COLIBRI_DEEPSEEK_V4_BINARY_SHA256: &str =
    "091370b030f6146344e227096e77cca6a2ab2aed4919859bdd95481a13cc2f60";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeepSeekV4ColibriLaunchProfile {
    pub program: PathBuf,
    pub model_root: PathBuf,
    pub ram_gib: u16,
    pub context_tokens: u32,
    pub max_generation_tokens: u32,
    pub omp_threads: u16,
    pub loader_lanes: u8,
    pub direct_reads: bool,
}

impl DeepSeekV4ColibriLaunchProfile {
    /// Build the empty-environment launch only for a still-attested artifact
    /// and the exact host-qualified Colibri binary.
    ///
    /// # Errors
    ///
    /// Returns [`DeepSeekV4LaunchError`] when resource bounds, artifact
    /// receipts, paths, sealed state, executable identity, or permissions do
    /// not match the pinned first-model profile.
    pub fn build_launch_spec(
        &self,
        manifest: &ArtifactManifest,
        snapshot: &ArtifactSnapshotReceipt,
        promotion: &ArtifactPromotionReceipt,
    ) -> Result<LaunchSpec, DeepSeekV4LaunchError> {
        self.validate_resources()?;
        validate_model_source(manifest)?;
        attest_promoted_artifact(&self.model_root, manifest, snapshot, promotion)?;
        validate_runtime_binary(&self.program)?;
        Ok(LaunchSpec {
            program: self.program.clone(),
            arguments: Vec::new(),
            environment: self.environment(),
            clear_environment: true,
            current_directory: None,
        })
    }

    fn validate_resources(&self) -> Result<(), DeepSeekV4LaunchError> {
        if !(16..=1024).contains(&self.ram_gib) {
            return Err(DeepSeekV4LaunchError::InvalidProfile(
                "ram_gib must be between 16 and 1024",
            ));
        }
        if !(2..=1_048_576).contains(&self.context_tokens) {
            return Err(DeepSeekV4LaunchError::InvalidProfile(
                "context_tokens must be between 2 and 1048576",
            ));
        }
        if self.max_generation_tokens == 0 || self.max_generation_tokens >= self.context_tokens {
            return Err(DeepSeekV4LaunchError::InvalidProfile(
                "max_generation_tokens must be nonzero and below context_tokens",
            ));
        }
        if !(1..=1024).contains(&self.omp_threads) {
            return Err(DeepSeekV4LaunchError::InvalidProfile(
                "omp_threads must be between 1 and 1024",
            ));
        }
        if !(1..=16).contains(&self.loader_lanes) {
            return Err(DeepSeekV4LaunchError::InvalidProfile(
                "loader_lanes must be between 1 and 16",
            ));
        }
        Ok(())
    }

    fn environment(&self) -> BTreeMap<OsString, OsString> {
        let mut environment = BTreeMap::new();
        insert_environment(&mut environment, "SERVE", "1");
        environment.insert(
            OsString::from("SNAP"),
            self.model_root.clone().into_os_string(),
        );
        insert_environment(&mut environment, "RAM_GB", self.ram_gib.to_string());
        insert_environment(&mut environment, "CTX", self.context_tokens.to_string());
        insert_environment(
            &mut environment,
            "NGEN",
            self.max_generation_tokens.to_string(),
        );
        insert_environment(&mut environment, "COLI_POLICY", "quality");
        insert_environment(&mut environment, "COLI_V4_SAVE_USAGE", "0");
        insert_environment(
            &mut environment,
            "COLI_V4_DIRECT",
            if self.direct_reads { "1" } else { "0" },
        );
        insert_environment(
            &mut environment,
            "V4_LOADER_LANES",
            self.loader_lanes.to_string(),
        );
        insert_environment(&mut environment, "V4_DRAFT", "0");
        insert_environment(&mut environment, "V4_MTP", "0");
        insert_environment(&mut environment, "PROF", "1");
        insert_environment(
            &mut environment,
            "OMP_NUM_THREADS",
            self.omp_threads.to_string(),
        );
        insert_environment(&mut environment, "OMP_WAIT_POLICY", "active");
        insert_environment(&mut environment, "GOMP_SPINCOUNT", "200000");
        insert_environment(&mut environment, "OMP_DYNAMIC", "FALSE");
        insert_environment(&mut environment, "OMP_PROC_BIND", "close");
        insert_environment(&mut environment, "OMP_PLACES", "cores");
        insert_environment(&mut environment, "LANG", "C.UTF-8");
        insert_environment(&mut environment, "LC_ALL", "C.UTF-8");
        insert_environment(&mut environment, "TZ", "UTC");
        environment
    }
}

fn insert_environment(
    environment: &mut BTreeMap<OsString, OsString>,
    name: &str,
    value: impl AsRef<OsStr>,
) {
    environment.insert(OsString::from(name), value.as_ref().to_os_string());
}

fn validate_model_source(manifest: &ArtifactManifest) -> Result<(), DeepSeekV4LaunchError> {
    manifest.validate()?;
    if manifest.source.provider != ArtifactProvider::HuggingFaceHub
        || manifest.source.repository_type != ArtifactRepositoryType::Model
        || manifest.source.repository != DEEPSEEK_V4_MODEL
        || manifest.source.immutable_revision != DEEPSEEK_V4_MODEL_REVISION
    {
        return Err(DeepSeekV4LaunchError::WrongModelArtifact);
    }
    Ok(())
}

fn validate_runtime_binary(program: &Path) -> Result<(), DeepSeekV4LaunchError> {
    if !program.is_absolute() {
        return Err(DeepSeekV4LaunchError::InvalidRuntimePath);
    }
    let canonical = fs::canonicalize(program)?;
    let metadata = fs::symlink_metadata(program)?;
    if canonical != program || !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(DeepSeekV4LaunchError::RuntimePathChanged {
            resolved: canonical,
        });
    }
    if metadata.len() != COLIBRI_DEEPSEEK_V4_BINARY_BYTES {
        return Err(DeepSeekV4LaunchError::RuntimeSizeMismatch {
            actual: metadata.len(),
        });
    }
    if metadata.nlink() != 1 || metadata.permissions().mode() & 0o111 == 0 {
        return Err(DeepSeekV4LaunchError::InvalidRuntimePermissions);
    }
    let bytes = fs::read(program)?;
    let observed = Sha256Digest::hash(&bytes).to_hex();
    if observed != COLIBRI_DEEPSEEK_V4_BINARY_SHA256 {
        return Err(DeepSeekV4LaunchError::RuntimeDigestMismatch { observed });
    }
    let after = fs::symlink_metadata(program)?;
    if metadata.dev() != after.dev()
        || metadata.ino() != after.ino()
        || metadata.len() != after.len()
        || metadata.mtime() != after.mtime()
        || metadata.mtime_nsec() != after.mtime_nsec()
        || metadata.ctime() != after.ctime()
        || metadata.ctime_nsec() != after.ctime_nsec()
    {
        return Err(DeepSeekV4LaunchError::RuntimeChangedDuringHash);
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum DeepSeekV4LaunchError {
    #[error("invalid DeepSeek V4 launch profile: {0}")]
    InvalidProfile(&'static str),
    #[error("launch manifest is not the pinned DeepSeek V4 Flash artifact")]
    WrongModelArtifact,
    #[error("Colibri runtime path must be absolute")]
    InvalidRuntimePath,
    #[error("Colibri runtime path is not canonical; it resolves to {resolved:?}")]
    RuntimePathChanged { resolved: PathBuf },
    #[error("Colibri runtime has {actual} bytes; expected {COLIBRI_DEEPSEEK_V4_BINARY_BYTES}")]
    RuntimeSizeMismatch { actual: u64 },
    #[error("Colibri runtime must be one executable, singly-linked regular file")]
    InvalidRuntimePermissions,
    #[error("Colibri runtime digest differs: observed {observed}")]
    RuntimeDigestMismatch { observed: String },
    #[error("Colibri runtime changed while its digest was calculated")]
    RuntimeChangedDuringHash,
    #[error(transparent)]
    Artifact(#[from] ArtifactPromotionError),
    #[error(transparent)]
    Intake(#[from] local_ai_core::IntakeError),
    #[error("DeepSeek V4 launch intake I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DeepSeekV4ColibriConfig {
    pub render: DeepSeekV4RenderConfig,
    pub parse: ParseLimits,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DeepSeekV4Inference {
    pub response: ModelResponse,
    pub telemetry: ColibriStats,
}

#[derive(Debug, Error)]
pub enum DeepSeekV4ColibriError {
    #[error(transparent)]
    Identity(#[from] ModelIdentityError),
    #[error("model identity is incompatible with this adapter: {0}")]
    IdentityContract(&'static str),
    #[error("invalid inference request: {0}")]
    InvalidRequest(&'static str),
    #[error("pinned Colibri DeepSeek V4 runtime supports greedy sampling only")]
    UnsupportedSampling,
    #[error("invalid runtime statistics: {0}")]
    InvalidStatistics(&'static str),
    #[error(transparent)]
    Sampling(#[from] SamplingParametersError),
    #[error(transparent)]
    Request(#[from] DeepSeekRequestError),
    #[error(transparent)]
    Transport(#[from] AdapterError),
}

/// Exact `DeepSeek` V4 Flash 0731 adapter over one persistent `Colibri` process.
pub struct DeepSeekV4ColibriAdapter {
    process: ColibriProcess,
    identity: ModelIdentity,
    config: DeepSeekV4ColibriConfig,
    last_telemetry: Option<ColibriStats>,
}

impl DeepSeekV4ColibriAdapter {
    /// Validate exact identity and start the pinned local runtime.
    ///
    /// # Errors
    ///
    /// Returns [`DeepSeekV4ColibriError`] when identity/configuration is
    /// incompatible or the process cannot reach its ready state.
    pub fn spawn(
        spec: &LaunchSpec,
        process_limits: AdapterLimits,
        identity: ModelIdentity,
        config: DeepSeekV4ColibriConfig,
    ) -> Result<Self, DeepSeekV4ColibriError> {
        validate_identity(&identity)?;
        validate_config(config)?;
        let process = ColibriProcess::spawn(spec, process_limits)?;
        Ok(Self {
            process,
            identity,
            config,
            last_telemetry: None,
        })
    }

    /// Run the typed render/process/parse path and retain runtime telemetry.
    ///
    /// # Errors
    ///
    /// Returns [`DeepSeekV4ColibriError`] when request rendering, process
    /// transport, completion parsing, tool validation, or statistics
    /// consistency fails. Interrupted requests are never retried.
    pub fn infer_detailed(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<DeepSeekV4Inference, DeepSeekV4ColibriError> {
        if request.max_output_tokens == 0 {
            return Err(DeepSeekV4ColibriError::InvalidRequest(
                "max_output_tokens must be nonzero",
            ));
        }
        if request.context_budget_tokens == 0 {
            return Err(DeepSeekV4ColibriError::InvalidRequest(
                "context_budget_tokens must be nonzero",
            ));
        }
        request.sampling.validate()?;
        if request.sampling != SamplingParameters::greedy() {
            return Err(DeepSeekV4ColibriError::UnsupportedSampling);
        }
        self.last_telemetry = None;
        let rendered = render_deepseek_v4_request(request, self.config.render)?;
        let outcome = self.process.generate_with_sampling(
            &request.request_id.to_string(),
            rendered.prompt.as_bytes(),
            request.max_output_tokens,
            request.sampling,
            cancelled,
        )?;
        validate_statistics(request, &outcome)?;
        let usage = TokenUsage {
            input_tokens: outcome.accepted_prompt_tokens,
            output_tokens: outcome.stats.completion_tokens,
        };
        let (message, finish_reason) = if outcome.cancelled {
            (
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: vec![ContentPart::Text(String::new())],
                    reasoning_content: None,
                    tool_calls: Vec::new(),
                },
                FinishReason::Cancelled,
            )
        } else {
            let completion = completion_with_runtime_eos(&outcome.text);
            let mut parsed = parse_deepseek_v4_response(&rendered, &completion, self.config.parse)?;
            let finish_reason = if outcome.stats.length_limited == Some(true) {
                parsed.message.tool_calls.clear();
                FinishReason::OutputLimit
            } else if !parsed.message.tool_calls.is_empty() {
                FinishReason::ToolCalls
            } else {
                FinishReason::Stop
            };
            (parsed.message, finish_reason)
        };
        let response = ModelResponse {
            request_id: request.request_id,
            model: self.identity.clone(),
            message,
            usage,
            finish_reason,
            incomplete_tool_calls: Vec::new(),
            retained_reasoning_sha256: None,
        };
        self.last_telemetry = Some(outcome.stats.clone());
        Ok(DeepSeekV4Inference {
            response,
            telemetry: outcome.stats,
        })
    }

    #[must_use]
    pub fn last_telemetry(&self) -> Option<&ColibriStats> {
        self.last_telemetry.as_ref()
    }

    #[must_use]
    pub fn stderr_snapshot(&self) -> StderrSnapshot {
        self.process.stderr_snapshot()
    }

    /// Return the owned runtime process identifier for host attestation.
    #[must_use]
    pub fn process_id(&self) -> u32 {
        self.process.process_id()
    }

    /// Check whether the owned runtime process is still alive.
    ///
    /// # Errors
    ///
    /// Returns [`DeepSeekV4ColibriError`] if the operating system cannot query
    /// the process state.
    pub fn is_running(&mut self) -> Result<bool, DeepSeekV4ColibriError> {
        self.process.is_running().map_err(Into::into)
    }

    pub fn stop(&mut self) {
        self.process.stop();
    }

    /// Stop the owned runtime and return its retained lifecycle receipt.
    #[must_use]
    pub fn stop_with_receipt(&mut self) -> ColibriShutdownReceipt {
        self.process.stop_with_receipt()
    }
}

impl ModelAdapter for DeepSeekV4ColibriAdapter {
    type Error = DeepSeekV4ColibriError;

    fn identity(&self) -> &ModelIdentity {
        &self.identity
    }

    fn infer(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        self.infer_detailed(request, cancelled)
            .map(|inference| inference.response)
    }
}

fn completion_with_runtime_eos(text: &str) -> std::borrow::Cow<'_, str> {
    if text.ends_with(EOS) {
        std::borrow::Cow::Borrowed(text)
    } else {
        std::borrow::Cow::Owned(format!("{text}{EOS}"))
    }
}

fn validate_identity(identity: &ModelIdentity) -> Result<(), DeepSeekV4ColibriError> {
    identity.validate()?;
    for (matches, message) in [
        (
            identity.model == DEEPSEEK_V4_MODEL,
            "model must be deepseek-ai/DeepSeek-V4-Flash-0731",
        ),
        (
            identity.model_revision == DEEPSEEK_V4_MODEL_REVISION,
            "model revision does not match the qualified encoder revision",
        ),
        (
            identity.runtime == COLIBRI_RUNTIME,
            "runtime must be JustVugg/colibri",
        ),
        (
            identity.runtime_revision == COLIBRI_RUNTIME_REVISION,
            "runtime revision does not match the pinned Colibri commit",
        ),
        (
            identity.locality == Locality::SameMachine,
            "runtime must declare same-machine locality",
        ),
        (
            identity.egress_policy == EgressPolicy::Offline,
            "runtime must declare offline egress policy",
        ),
        (
            !identity.multimodal_enabled,
            "the qualified first adapter is text-only",
        ),
    ] {
        if !matches {
            return Err(DeepSeekV4ColibriError::IdentityContract(message));
        }
    }
    Ok(())
}

fn validate_config(config: DeepSeekV4ColibriConfig) -> Result<(), DeepSeekV4ColibriError> {
    if config.render.max_prompt_bytes == 0 || config.render.max_prompt_bytes > 16 * 1024 * 1024 {
        return Err(DeepSeekV4ColibriError::InvalidRequest(
            "max_prompt_bytes must be between 1 and 16777216",
        ));
    }
    if config.parse.max_completion_bytes == 0 {
        return Err(DeepSeekV4ColibriError::InvalidRequest(
            "max_completion_bytes must be nonzero",
        ));
    }
    Ok(())
}

fn validate_statistics(
    request: &ModelRequest,
    outcome: &crate::GenerateOutcome,
) -> Result<(), DeepSeekV4ColibriError> {
    let Some(prompt_tokens) = outcome.stats.prompt_tokens else {
        return Err(DeepSeekV4ColibriError::InvalidStatistics(
            "pinned V4 runtime omitted DONE prompt tokens",
        ));
    };
    if prompt_tokens != outcome.accepted_prompt_tokens {
        return Err(DeepSeekV4ColibriError::InvalidStatistics(
            "ACCEPT and DONE prompt-token counts differ",
        ));
    }
    if prompt_tokens > u64::from(request.context_budget_tokens) {
        return Err(DeepSeekV4ColibriError::InvalidStatistics(
            "accepted prompt exceeds request context budget",
        ));
    }
    if outcome.stats.completion_tokens > u64::from(request.max_output_tokens) {
        return Err(DeepSeekV4ColibriError::InvalidStatistics(
            "completion tokens exceed requested output limit",
        ));
    }
    if outcome.stats.length_limited.is_none() {
        return Err(DeepSeekV4ColibriError::InvalidStatistics(
            "pinned V4 runtime omitted length-limited status",
        ));
    }
    let Some(prefix_reused) = outcome.stats.prefix_reused_tokens else {
        return Err(DeepSeekV4ColibriError::InvalidStatistics(
            "pinned V4 runtime omitted prefix-reuse count",
        ));
    };
    if prefix_reused > prompt_tokens {
        return Err(DeepSeekV4ColibriError::InvalidStatistics(
            "prefix-reuse count exceeds prompt tokens",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod launch_tests {
    use super::{DeepSeekV4ColibriLaunchProfile, DeepSeekV4LaunchError, validate_runtime_binary};
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::path::PathBuf;

    fn profile() -> DeepSeekV4ColibriLaunchProfile {
        DeepSeekV4ColibriLaunchProfile {
            program: PathBuf::from("/qualified/colibri/deepseek_v4"),
            model_root: PathBuf::from("/models/deepseek-v4"),
            ram_gib: 20,
            context_tokens: 4096,
            max_generation_tokens: 512,
            omp_threads: 12,
            loader_lanes: 3,
            direct_reads: true,
        }
    }

    #[test]
    fn baseline_environment_is_explicit_offline_quality_configuration() {
        let environment = profile().environment();
        for (name, value) in [
            ("SERVE", "1"),
            ("RAM_GB", "20"),
            ("CTX", "4096"),
            ("NGEN", "512"),
            ("COLI_POLICY", "quality"),
            ("COLI_V4_SAVE_USAGE", "0"),
            ("COLI_V4_DIRECT", "1"),
            ("V4_LOADER_LANES", "3"),
            ("V4_DRAFT", "0"),
            ("V4_MTP", "0"),
            ("OMP_NUM_THREADS", "12"),
        ] {
            assert_eq!(
                environment.get(OsStr::new(name)).map(OsString::as_os_str),
                Some(OsStr::new(value))
            );
        }
        assert_eq!(
            environment.get(OsStr::new("SNAP")).map(OsString::as_os_str),
            Some(OsStr::new("/models/deepseek-v4"))
        );
        assert!(!environment.contains_key(OsStr::new("HOME")));
        assert!(!environment.contains_key(OsStr::new("PATH")));
    }

    #[test]
    fn unsafe_resource_profiles_fail_before_artifact_or_binary_access() {
        let mut invalid = profile();
        invalid.ram_gib = 15;
        assert!(matches!(
            invalid.validate_resources(),
            Err(DeepSeekV4LaunchError::InvalidProfile(
                "ram_gib must be between 16 and 1024"
            ))
        ));

        invalid = profile();
        invalid.max_generation_tokens = invalid.context_tokens;
        assert!(matches!(
            invalid.validate_resources(),
            Err(DeepSeekV4LaunchError::InvalidProfile(
                "max_generation_tokens must be nonzero and below context_tokens"
            ))
        ));
    }

    #[test]
    fn non_pinned_runtime_binary_is_rejected() {
        let directory = tempfile::tempdir().expect("runtime fixture parent");
        let program = directory.path().join("deepseek_v4");
        fs::write(&program, b"not the pinned runtime").expect("runtime fixture");
        assert!(matches!(
            validate_runtime_binary(&program),
            Err(DeepSeekV4LaunchError::RuntimeSizeMismatch { .. })
        ));
    }
}
