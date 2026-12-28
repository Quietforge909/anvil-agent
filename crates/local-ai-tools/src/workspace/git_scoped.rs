//! Internal native Git binding. Full-access profiles never enter this path.
//! Actual effect scopes come from retained controller preparations/receipts;
//! a command string cannot authorize a new writable directory.
use super::types::{GitWorkspaceError, GitWorkspaceProfile};
use crate::{
    process::{
        PinnedRuntimeTree, WindowsAccessMode,
        scoped_windows::{
            ScopedCapability, ScopedDirectory, ScopedDirectoryAccess, ScopedDirectoryBinding,
            ScopedInvocation, ScopedIo, ScopedNetwork, ScopedRequest, ScopedRuntimeService,
        },
        scoped_windows_execution::{ScopedWindowsLauncher, retain_scoped_result},
        verify_runtime_tree,
    },
    scoped_attempt,
};
use local_ai_core::{EgressPolicy, Sha256Digest};
use local_ai_isolation::{BoundedCommandReceipt, BoundedCommandSpec};
use local_ai_store::EvidenceStore;
use std::{collections::BTreeMap, sync::Arc};

#[derive(Clone)]
pub struct WindowsGitScopedBinding {
    launcher: Arc<dyn ScopedWindowsLauncher>,
    service: ScopedRuntimeService,
    runtime: PinnedRuntimeTree,
    profile_sha256: Sha256Digest,
}
impl WindowsGitScopedBinding {
    pub(super) fn prepare(
        &self,
        profile: &GitWorkspaceProfile,
        phase: super::git_preparation::NativeGitPreparationPhase,
        candidate_id: local_ai_core::ActionId,
        candidate_path: std::path::PathBuf,
        git_admin_path: Option<std::path::PathBuf>,
        verification_bundle_sha256: Option<Sha256Digest>,
    ) -> Result<super::git_preparation::NativeGitPreparation, GitWorkspaceError> {
        Ok(super::git_preparation::NativeGitPreparation {
            version: 1,
            authority: self.launcher.authority().clone(),
            source_attempt: scoped_attempt::current(),
            workspace_profile_sha256: self.profile_sha256,
            phase,
            git_common_directory: super::git_preparation::resolve_source_common_directory(
                &profile.repository_root,
            )?,
            candidate_id: Some(candidate_id),
            candidate_path: Some(candidate_path),
            git_admin_path,
            verification_bundle_sha256,
        })
    }
    pub(super) fn execute_readonly(
        &self,
        profile: &GitWorkspaceProfile,
        evidence: &EvidenceStore,
        spec: &BoundedCommandSpec,
        phase: &str,
    ) -> Result<(BoundedCommandReceipt, Sha256Digest), GitWorkspaceError> {
        let preparation = super::git_preparation::NativeGitPreparation {
            version: 1,
            authority: self.launcher.authority().clone(),
            source_attempt: scoped_attempt::current(),
            workspace_profile_sha256: self.profile_sha256,
            phase: super::git_preparation::NativeGitPreparationPhase::ReadOnly,
            git_common_directory: super::git_preparation::resolve_source_common_directory(
                &profile.repository_root,
            )?,
            candidate_id: None,
            candidate_path: None,
            git_admin_path: None,
            verification_bundle_sha256: None,
        };
        let sha = preparation.retain(profile, evidence)?;
        self.execute(
            profile,
            evidence,
            spec,
            phase,
            preparation.directories(sha)?,
            &mut || false,
        )
    }
    pub fn new(
        profile: &GitWorkspaceProfile,
        launcher: Arc<dyn ScopedWindowsLauncher>,
        evidence: &EvidenceStore,
    ) -> Result<Self, GitWorkspaceError> {
        let runtime = profile
            .runtime_tree
            .clone()
            .ok_or(GitWorkspaceError::InvalidProfile(
                "Limited native Git requires its admitted runtime tree",
            ))?;
        let service =
            launcher
                .runtime_service()
                .cloned()
                .ok_or(GitWorkspaceError::InvalidProfile(
                    "missing actual Git runtime service",
                ))?;
        if profile.mode != WindowsAccessMode::Limited
            || profile.repository_root != launcher.authority().project_root
            || !profile.git.path.starts_with(&runtime.root)
            || service.service_name != "native.directory.runtime"
            || service.runtime_profile_evidence_sha256
                != launcher.authority().runtime_profile_evidence_sha256
        {
            return Err(GitWorkspaceError::InvalidProfile(
                "scoped Git runtime binding",
            ));
        }
        crate::verify_pinned_executable(&profile.git)?;
        verify_runtime_tree(&runtime).map_err(std::io::Error::other)?;
        let profile_sha256 = Sha256Digest::hash(&serde_json::to_vec(profile)?);
        let retained = evidence.verify(service.service_profile_sha256)?;
        let bytes = evidence.read_verified(retained.sha256, retained.bytes, 16 * 1024 * 1024)?;
        let accepted: crate::process::native_windows::NativeScopedRuntimeEvidence =
            serde_json::from_slice(&bytes)?;
        if service.service_profile_sha256 != service.runtime_profile_evidence_sha256
            || accepted.bound_tools["workspace_git"] != serde_json::to_value(profile)?
            || accepted.execution_host_id != launcher.authority().execution_host_id
            || accepted.conversation_id != launcher.authority().conversation_id
        {
            return Err(GitWorkspaceError::InvalidProfile(
                "scoped Git service profile",
            ));
        }
        Ok(Self {
            launcher,
            service,
            runtime,
            profile_sha256,
        })
    }
    pub(super) fn readonly_project(&self) -> ScopedDirectory {
        ScopedDirectory {
            root: self.launcher.authority().project_root.clone(),
            access: ScopedDirectoryAccess::ReadOnly,
            binding: ScopedDirectoryBinding::SelectedProject {
                desktop_binding_evidence_sha256: self
                    .launcher
                    .authority()
                    .desktop_binding_evidence_sha256,
            },
        }
    }
    pub(super) fn execute(
        &self,
        profile: &GitWorkspaceProfile,
        evidence: &EvidenceStore,
        spec: &BoundedCommandSpec,
        phase: &str,
        directories: Vec<ScopedDirectory>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(BoundedCommandReceipt, Sha256Digest), GitWorkspaceError> {
        if profile.mode != WindowsAccessMode::Limited
            || Sha256Digest::hash(&serde_json::to_vec(profile)?) != self.profile_sha256
            || spec.program != profile.git.path
            || spec.timeout.as_millis() == 0
            || spec.timeout.as_millis()
                > u128::from(
                    profile
                        .setup_timeout_ms
                        .max(profile.materialization_timeout_ms),
                )
            || spec.readiness_prefix.is_some()
            || spec.max_stdout_bytes == 0
            || spec.max_stderr_bytes == 0
            || spec.max_stdout_bytes > profile.maximum_output_bytes
            || spec.max_stderr_bytes > profile.maximum_output_bytes
            || phase.is_empty()
            || phase.len() > 128
            || !phase
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(GitWorkspaceError::InvalidProfile(
                "scoped Git command binding",
            ));
        }
        crate::verify_pinned_executable(&profile.git)?;
        let cwd = &spec.current_directory;
        let arguments = spec
            .arguments
            .iter()
            .map(|s| {
                s.to_str()
                    .map(str::to_owned)
                    .ok_or(GitWorkspaceError::InvalidProfile(
                        "non-Unicode scoped Git argument",
                    ))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let environment = spec
            .environment
            .iter()
            .map(|(key, value)| {
                Ok((
                    key.to_str()
                        .ok_or(GitWorkspaceError::InvalidProfile(
                            "non-Unicode scoped Git environment",
                        ))?
                        .to_owned(),
                    value
                        .to_str()
                        .ok_or(GitWorkspaceError::InvalidProfile(
                            "non-Unicode scoped Git environment",
                        ))?
                        .to_owned(),
                ))
            })
            .collect::<Result<BTreeMap<_, _>, GitWorkspaceError>>()?;
        let preparation=evidence.put_bytes(&serde_json::to_vec(&serde_json::json!({
            "schema":"local-ai.native-scoped-git-command.v1","workspace_profile_sha256":self.profile_sha256,
            "phase":phase,"working_directory":cwd,"arguments":arguments,"environment":environment,"directories":directories,
            "timeout_ms":spec.timeout.as_millis(),"terminate_grace_ms":spec.terminate_grace.as_millis(),
            "maximum_stdout_bytes":spec.max_stdout_bytes,"maximum_stderr_bytes":spec.max_stderr_bytes,
            "source_attempt":scoped_attempt::current(),"runtime_service":self.service,
        }))?)?;
        let request = ScopedRequest {
            capability: ScopedCapability::GitLocal,
            request_evidence_sha256: preparation.sha256,
            program: profile.git.clone(),
            runtime_read_execute: vec![self.runtime.clone()],
            arguments,
            environment,
            working_directory: cwd.to_path_buf(),
            directories,
            network: ScopedNetwork::Offline,
            egress_policy: EgressPolicy::Offline,
            timeout_ms: u64::try_from(spec.timeout.as_millis())
                .map_err(|_| GitWorkspaceError::InvalidProfile("scoped Git timeout overflow"))?,
            terminate_grace_ms: u64::try_from(spec.terminate_grace.as_millis())
                .map_err(|_| GitWorkspaceError::InvalidProfile("scoped Git grace overflow"))?,
            io: ScopedIo::Bounded {
                maximum_stdout_bytes: spec.max_stdout_bytes as u64,
                maximum_stderr_bytes: spec.max_stderr_bytes as u64,
                readiness_prefix: spec.readiness_prefix.clone(),
                release_stdin: None,
            },
        };
        let invocation = if scoped_attempt::current().is_some() {
            ScopedInvocation::for_current_attempt(self.launcher.authority().clone(), request)
        } else {
            ScopedInvocation::for_runtime_service(
                self.launcher.authority().clone(),
                self.service.clone(),
                request,
            )
        }
        .map_err(|e| std::io::Error::other(e.to_string()))?;
        let child = self.launcher.start_bounded(&invocation)?;
        let receipt = child.wait(cancelled)?;
        let proof = retain_scoped_result(evidence, &invocation, &receipt)?;
        Ok((receipt.process, proof))
    }
}
