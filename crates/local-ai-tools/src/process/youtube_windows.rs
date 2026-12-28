//! Native Windows launch beneath the original YouTube metadata provider protocol.
//! Full access is explicit; Job Object cleanup is retained without Linux sandbox claims.
use super::scoped_windows::{
    ScopedCapability, ScopedDirectory, ScopedDirectoryAccess, ScopedDirectoryBinding,
    ScopedInvocation, ScopedIo, ScopedNetwork, ScopedRequest,
};
use super::scoped_windows_execution::{ScopedWindowsLauncher, retain_scoped_result};
use super::youtube_protocol::{digest, failure, parse_metadata, parse_search};
use super::{
    PinnedExecutable, PinnedRuntimeTree, WindowsAccessMode, verify_pinned_executable,
    verify_runtime_tree,
};
use local_ai_core::Sha256Digest;
use local_ai_host::private_fs;
use local_ai_isolation::{BoundedChild, BoundedCommandSpec};
use local_ai_research::{
    AdapterFailure, YoutubeMetadata, YoutubeProvider, YoutubeSearchResult, valid_youtube_video_id,
    validate_youtube_query,
};
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use std::{collections::BTreeMap, ffi::OsString, path::PathBuf, sync::Mutex, time::Duration};

// The unchanged Python script prints a native Windows text line (CRLF).
// Controller release remains the original binary GO\n payload.
const READY: &[u8] = b"LOCAL_AI_YOUTUBE_READY\r\n";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsYoutubeProfile {
    pub version: u16,
    pub mode: WindowsAccessMode,
    pub python: PinnedExecutable,
    pub python_entry: PathBuf,
    pub adapter: PinnedExecutable,
    pub runtime_tree: PinnedRuntimeTree,
    pub fixed_environment: BTreeMap<String, String>,
    pub scratch_root: PathBuf,
    pub timeout_ms: u64,
    pub maximum_metadata_bytes: usize,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsYoutubeRuntimeReceipt {
    pub version: u16,
    pub profile: WindowsYoutubeProfile,
    pub configuration_sha256: Sha256Digest,
    pub execution_policy_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsYoutubeProcessReceipt {
    pub execution_host: String,
    pub mode: WindowsAccessMode,
    pub python: PinnedExecutable,
    pub arguments: Vec<String>,
    pub working_directory: PathBuf,
    pub process_id: u32,
    pub elapsed_ms: u64,
    pub termination: String,
    pub exit_code: Option<i32>,
    pub forced_kill: bool,
    pub descendant_job_termination_requested: bool,
    pub descendant_cleanup_error: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsYoutubeExecutionReceipt {
    pub version: u16,
    pub runtime: WindowsYoutubeRuntimeReceipt,
    pub operation: String,
    pub subject: String,
    pub limit: u16,
    pub preparation_error: Option<AdapterFailure>,
    pub process: WindowsYoutubeProcessReceipt,
    pub stdout_sha256: Sha256Digest,
    pub stdout_bytes: u64,
    pub stdout_complete: bool,
    pub stderr_sha256: Sha256Digest,
    pub stderr_bytes: u64,
    pub stderr_complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped_execution_sha256: Option<Sha256Digest>,
    pub integrity_sha256: Sha256Digest,
}
fn policy_digest(profile: &WindowsYoutubeProfile) -> Result<Sha256Digest, AdapterFailure> {
    digest(
        &json!({"version":1,"execution_host":"windows","mode":profile.mode,
        "python":profile.python,"adapter":profile.adapter,"runtime_tree":profile.runtime_tree,
        "fixed_environment":profile.fixed_environment,"scratch_root":profile.scratch_root,
        "timeout_ms":profile.timeout_ms,"metadata_bytes":profile.maximum_metadata_bytes,
        "process_custody":"native Windows Job Object; exact command descendants only",
        "host_access":if profile.mode==WindowsAccessMode::Full {"explicit Full mode; no cgroup, bubblewrap or network namespace confinement"}else{"Limited scoped helper required; no Full access fallback"},
        "network":"host network; fixed public YouTube metadata targets from pinned adapter; captions use bounded public reader",
        "python_flags":["-I","-B","-u","-X","utf8"],"readiness":"LOCAL_AI_YOUTUBE_READY CRLF; binary GO LF release",
        "plugins":false,"remote_components":false,"js_runtimes":false,"media_download":false}),
    )
}
fn validate_profile_definition(profile: &WindowsYoutubeProfile) -> Result<(), AdapterFailure> {
    if profile.version != 1
        || !(1000..=60000).contains(&profile.timeout_ms)
        || !(1024..=32 * 1024 * 1024).contains(&profile.maximum_metadata_bytes)
        || !profile.scratch_root.is_absolute()
        || !profile.python.path.is_absolute() || !profile.adapter.path.is_absolute() || !profile.runtime_tree.root.is_absolute()
        || profile.scratch_root.starts_with(&profile.runtime_tree.root)
        || profile.runtime_tree.root.starts_with(&profile.scratch_root)
        || !profile.python_entry.starts_with(&profile.runtime_tree.root)
        || profile.python_entry != profile.python.path
        || profile.fixed_environment.len() > 32
        || profile.fixed_environment.iter().any(|(key, value)| {
            key.is_empty()
                || key.len() > 128
                || (key.contains('=') || key.contains('\0'))
                || value.len() > 4096
                || value.contains('\0')
        })
    {
        return Err(failure("invalid bounded native Windows YouTube profile"));
    }
    Ok(())
}
fn validate_profile(profile: &WindowsYoutubeProfile) -> Result<(), AdapterFailure> {
    validate_profile_definition(profile)?;
    if !profile.scratch_root.is_dir() || !local_ai_host::is_canonical_path(&profile.scratch_root).map_err(failure)? {
        return Err(failure("YouTube scratch directory unavailable or changed"));
    }
    for binary in [&profile.python, &profile.adapter] {
        if !binary.path.is_absolute()
            || !local_ai_host::is_canonical_path(&binary.path).map_err(failure)?
        {
            return Err(failure("YouTube executable path must be canonical"));
        }
        verify_pinned_executable(binary).map_err(failure)?;
    }
    verify_runtime_tree(&profile.runtime_tree).map_err(failure)
}
impl WindowsYoutubeRuntimeReceipt {
    pub fn verify(&self) -> Result<(), AdapterFailure> {
        // Verify the retained declaration; actual resources are checked before
        // every metadata invocation, not while unrelated tools are assembled.
        validate_profile_definition(&self.profile)?;
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
        if self.version != 1
            || self.configuration_sha256 != digest(&self.profile)?
            || self.execution_policy_sha256 != policy_digest(&self.profile)?
            || self.integrity_sha256 != digest(&unsigned)?
        {
            return Err(failure("native Windows YouTube runtime identity changed"));
        }
        Ok(())
    }
}
pub struct WindowsYoutubeAdapter<'a> {
    profile: WindowsYoutubeProfile,
    evidence: &'a EvidenceStore,
    receipt: WindowsYoutubeRuntimeReceipt,
    last_execution: Mutex<Option<Sha256Digest>>,
    scoped_launcher: Option<Arc<dyn ScopedWindowsLauncher>>,
}
impl<'a> WindowsYoutubeAdapter<'a> {
    pub fn configured(profile: WindowsYoutubeProfile, evidence: &'a EvidenceStore) -> Result<Self, AdapterFailure> {
        validate_profile_definition(&profile)?;
        let mut receipt = WindowsYoutubeRuntimeReceipt { version: 1, configuration_sha256: digest(&profile)?,
            execution_policy_sha256: policy_digest(&profile)?, profile: profile.clone(), integrity_sha256: Sha256Digest::from_bytes([0;32]) };
        receipt.integrity_sha256 = digest(&receipt)?;
        Ok(Self { profile, evidence, receipt, last_execution: Mutex::new(None), scoped_launcher: None })
    }
    pub fn new(
        mut profile: WindowsYoutubeProfile,
        evidence: &'a EvidenceStore,
    ) -> Result<Self, AdapterFailure> {
        profile.python.path = profile.python.path.canonicalize().map_err(failure)?;
        profile.python_entry = profile.python_entry.canonicalize().map_err(failure)?;
        profile.adapter.path = profile.adapter.path.canonicalize().map_err(failure)?;
        profile.runtime_tree.root = profile.runtime_tree.root.canonicalize().map_err(failure)?;
        profile.scratch_root = profile.scratch_root.canonicalize().map_err(failure)?;
        validate_profile(&profile)?;
        Self::configured(profile, evidence)
    }
    pub fn with_scoped_launcher(mut self, launcher: Arc<dyn ScopedWindowsLauncher>) -> Self {
        self.scoped_launcher = Some(launcher);
        self
    }
    pub fn profile(&self) -> &WindowsYoutubeProfile {
        &self.profile
    }
    pub fn runtime_receipt(&self) -> &WindowsYoutubeRuntimeReceipt {
        &self.receipt
    }
    pub fn last_execution_evidence_sha256(&self) -> Result<Option<Sha256Digest>, AdapterFailure> {
        self.last_execution
            .lock()
            .map(|value| *value)
            .map_err(|_| failure("YouTube diagnostic state poisoned"))
    }
    fn run(
        &self,
        mode: &str,
        subject: &str,
        limit: u16,
    ) -> Result<(Value, Sha256Digest), AdapterFailure> {
        if self.profile.mode != WindowsAccessMode::Full && self.scoped_launcher.is_none() {
            return Err(AdapterFailure::new(
                "unsupported_access_mode",
                "Limited YouTube metadata is not wired to its isolated Windows helper yet; no process was run with Full access",
            ));
        }
        if self.profile.mode == WindowsAccessMode::Limited
            && crate::scoped_attempt::current().is_none()
        {
            return Err(failure(
                "Scoped YouTube extraction requires its actual controller request identity",
            ));
        }
        self.receipt.verify()?;
        validate_profile(&self.profile)?;
        let temporary = tempfile::Builder::new()
            .prefix("youtube-")
            .tempdir_in(&self.profile.scratch_root)
            .map_err(failure)?;
        private_fs::restrict(temporary.path()).map_err(failure)?;
        let working_directory = temporary.path().canonicalize().map_err(failure)?;
        let arguments = vec![
            "-I".to_owned(),
            "-B".into(),
            "-u".into(),
            "-X".into(),
            "utf8".into(),
            local_ai_host::shell_path(&self.profile.adapter.path)
                .map_err(failure)?
                .to_string_lossy()
                .into_owned(),
            mode.into(),
            subject.into(),
            limit.to_string(),
        ];
        let mut environment = self
            .profile
            .fixed_environment
            .iter()
            .map(|(key, value)| (OsString::from(key), OsString::from(value)))
            .collect::<BTreeMap<_, _>>();
        for key in ["HOME", "TEMP", "TMP"] {
            environment.insert(key.into(), working_directory.clone().into_os_string());
        }
        let (result, preparation_error, scoped_execution_sha256) = if self.profile.mode
            == WindowsAccessMode::Limited
        {
            let launcher = self
                .scoped_launcher
                .as_ref()
                .ok_or_else(|| failure("No scoped YouTube launcher is configured"))?;
            let authority = launcher.authority().clone();
            let request=self.evidence.put_bytes(&serde_json::to_vec(&json!({"schema":"local-ai.scoped-youtube-request.v1","operation":mode,"subject":subject,"limit":limit,"runtime_sha256":digest(&self.receipt)?})).map_err(failure)?).map_err(failure)?;
            let environment = environment
                .iter()
                .map(|(key, value)| {
                    Ok((
                        key.to_str()
                            .ok_or_else(|| failure("YouTube environment key is not Unicode"))?
                            .to_owned(),
                        value
                            .to_str()
                            .ok_or_else(|| failure("YouTube environment value is not Unicode"))?
                            .to_owned(),
                    ))
                })
                .collect::<Result<BTreeMap<_, _>, AdapterFailure>>()?;
            let capability = match mode {
                "search" => ScopedCapability::YoutubeSearch,
                "metadata" => ScopedCapability::YoutubeMetadata,
                _ => return Err(failure("Unsupported bounded YouTube operation")),
            };
            let invocation = ScopedInvocation::for_current_attempt(
                authority.clone(),
                ScopedRequest {
                    capability,
                    request_evidence_sha256: request.sha256,
                    program: self.profile.python.clone(),
                    runtime_read_execute: vec![self.profile.runtime_tree.clone()],
                    arguments: arguments.clone(),
                    environment,
                    working_directory: working_directory.clone(),
                    directories: vec![ScopedDirectory {
                        root: working_directory.clone(),
                        access: ScopedDirectoryAccess::ReadWrite,
                        binding: ScopedDirectoryBinding::ChatScratch {
                            desktop_binding_evidence_sha256: authority
                                .desktop_binding_evidence_sha256,
                            resource_name: "youtube-scratch".into(),
                        },
                    }],
                    network: ScopedNetwork::InternetClient,
                    egress_policy: local_ai_core::EgressPolicy::OwnerAuthorizedSession,
                    timeout_ms: self.profile.timeout_ms,
                    terminate_grace_ms: 1000,
                    io: ScopedIo::Bounded {
                        maximum_stdout_bytes: self.profile.maximum_metadata_bytes as u64,
                        maximum_stderr_bytes: 8192,
                        readiness_prefix: Some(READY.to_vec()),
                        release_stdin: Some(b"GO\n".to_vec()),
                    },
                },
            )
            .map_err(failure)?;
            let mut child = launcher.start_bounded(&invocation).map_err(failure)?;
            let preparation = (|| {
                child.wait_for_readiness().map_err(failure)?;
                child.release(b"GO\n").map_err(failure)
            })();
            let preparation_error = preparation.err();
            let completed = child
                .wait(&mut || preparation_error.is_some())
                .map_err(failure)?;
            let link =
                retain_scoped_result(self.evidence, &invocation, &completed).map_err(failure)?;
            (completed.process, preparation_error, Some(link))
        } else {
            let mut child = BoundedChild::spawn(&BoundedCommandSpec {
                program: self.profile.python.path.clone(),
                arguments: arguments.iter().map(OsString::from).collect(),
                environment,
                current_directory: working_directory.clone(),
                timeout: Duration::from_millis(self.profile.timeout_ms),
                terminate_grace: Duration::from_secs(1),
                readiness_timeout: Duration::from_secs(5),
                readiness_prefix: Some(READY.to_vec()),
                max_stdout_bytes: self.profile.maximum_metadata_bytes,
                max_stderr_bytes: 8192,
            })
            .map_err(failure)?;
            let preparation = (|| {
                child.wait_for_readiness().map_err(failure)?;
                child.release(b"GO\n").map_err(failure)
            })();
            let preparation_error = preparation.err();
            let result = child
                .wait(&mut || preparation_error.is_some())
                .map_err(failure)?;
            (result, preparation_error, None)
        };
        let output = result.stdout.retained_bytes();
        let errors = result.stderr.retained_bytes();
        let stdout = self.evidence.put_bytes(&output).map_err(failure)?;
        let stderr = self.evidence.put_bytes(&errors).map_err(failure)?;
        let mut execution = WindowsYoutubeExecutionReceipt {
            version: 1,
            runtime: self.receipt.clone(),
            operation: mode.into(),
            subject: subject.into(),
            limit,
            preparation_error: preparation_error.clone(),
            process: WindowsYoutubeProcessReceipt {
                execution_host: "windows".into(),
                mode: self.profile.mode,
                python: self.profile.python.clone(),
                arguments,
                working_directory,
                process_id: result.process_id,
                elapsed_ms: result.elapsed_ms,
                termination: match result.termination {
                    local_ai_isolation::BoundedCommandTermination::Completed => "completed",
                    local_ai_isolation::BoundedCommandTermination::Cancelled => "cancelled",
                    local_ai_isolation::BoundedCommandTermination::TimedOut => "timed_out",
                }
                .into(),
                exit_code: result.exit_code,
                forced_kill: result.forced_kill,
                descendant_job_termination_requested: result.process_group_kill_delivered,
                descendant_cleanup_error: result.process_group_kill_error.clone(),
            },
            stdout_sha256: stdout.sha256,
            stdout_bytes: result.stdout.total_bytes,
            stdout_complete: !result.stdout.truncated,
            stderr_sha256: stderr.sha256,
            stderr_bytes: result.stderr.total_bytes,
            stderr_complete: !result.stderr.truncated,
            scoped_execution_sha256,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        execution.integrity_sha256 = digest(&execution)?;
        let execution = self
            .evidence
            .put_bytes(&serde_json::to_vec(&execution).map_err(failure)?)
            .map_err(failure)?;
        *self
            .last_execution
            .lock()
            .map_err(|_| failure("YouTube diagnostic state poisoned"))? = Some(execution.sha256);
        if preparation_error.is_some()
            || !result.passed()
            || result.stdout.truncated
            || result.process_group_kill_error.is_some()
        {
            return Err(failure(format!(
                "YouTube metadata failed or exceeded its bound; execution evidence {}",
                execution.sha256
            )));
        }
        let body = output
            .strip_prefix(READY)
            .ok_or_else(|| failure("missing native YouTube readiness prefix"))?;
        Ok((
            serde_json::from_slice(body).map_err(failure)?,
            execution.sha256,
        ))
    }
}
impl YoutubeProvider for WindowsYoutubeAdapter<'_> {
    fn search(&self, query: &str, limit: u16) -> Result<YoutubeSearchResult, AdapterFailure> {
        if !validate_youtube_query(query, limit) {
            return Err(failure("invalid bounded YouTube query"));
        }
        let (value, sha) = self.run("search", query, limit)?;
        parse_search(value, sha, limit)
    }
    fn metadata(&self, id: &str) -> Result<YoutubeMetadata, AdapterFailure> {
        if !valid_youtube_video_id(id) {
            return Err(failure("invalid YouTube video identifier"));
        }
        let (value, sha) = self.run("metadata", id, 1)?;
        parse_metadata(value, sha, id)
    }
}

#[cfg(test)]
mod limited_admission_tests {
    use super::*;
    #[test]
    fn limited_youtube_constructor_keeps_pins_but_refuses_operation_before_process_or_network() {
        let t = tempfile::tempdir().unwrap();
        let runtime = t.path().join("runtime");
        let scratch = t.path().join("scratch");
        std::fs::create_dir(&runtime).unwrap();
        std::fs::create_dir(&scratch).unwrap();
        let python = runtime.join("python.exe");
        let adapter = runtime.join("adapter.exe");
        let cmd = local_ai_host::windows_text::system_directory()
            .unwrap()
            .join("cmd.exe");
        std::fs::copy(&cmd, &python).unwrap();
        std::fs::copy(&cmd, &adapter).unwrap();
        let pin = |name: &str, path: &std::path::Path| PinnedExecutable {
            name: name.into(),
            path: path.canonicalize().unwrap(),
            sha256: Sha256Digest::hash(&std::fs::read(path).unwrap()),
        };
        let profile = WindowsYoutubeProfile {
            version: 1,
            mode: WindowsAccessMode::Full,
            python: pin("python", &python),
            python_entry: python.canonicalize().unwrap(),
            adapter: pin("adapter", &adapter),
            runtime_tree: super::super::measure_runtime_tree(
                &runtime.canonicalize().unwrap(),
                super::super::RuntimeTreeLimits::default(),
            )
            .unwrap(),
            fixed_environment: BTreeMap::new(),
            scratch_root: scratch.canonicalize().unwrap(),
            timeout_ms: 1000,
            maximum_metadata_bytes: 1024,
        };
        let evidence = EvidenceStore::open(t.path().join("evidence")).unwrap();
        let full = WindowsYoutubeAdapter::new(profile.clone(), &evidence).unwrap();
        full.runtime_receipt().verify().unwrap();
        let mut unavailable = profile.clone();
        unavailable.python.sha256 = Sha256Digest::hash(b"wrong executable pin");
        let configured = WindowsYoutubeAdapter::configured(unavailable, &evidence).unwrap();
        configured.runtime_receipt().verify().unwrap();
        assert!(configured.search("bounded fixture query", 1).is_err());
        assert_eq!(configured.last_execution_evidence_sha256().unwrap(), None);
        assert_eq!(std::fs::read_dir(&scratch).unwrap().count(), 0);
        let mut limited = profile;
        limited.mode = WindowsAccessMode::Limited;
        let adapter = WindowsYoutubeAdapter::new(limited.clone(), &evidence).unwrap();
        adapter.runtime_receipt().verify().unwrap();
        let failure = adapter.search("bounded fixture query", 1).unwrap_err();
        assert_eq!(failure.code, "unsupported_access_mode");
        assert!(
            failure
                .message
                .contains("no process was run with Full access")
        );
        assert_eq!(std::fs::read_dir(&scratch).unwrap().count(), 0);
        assert_eq!(adapter.last_execution_evidence_sha256().unwrap(), None);
        limited.python.sha256 = Sha256Digest::hash(b"wrong executable pin");
        assert!(WindowsYoutubeAdapter::new(limited, &evidence).is_err());
    }
}
